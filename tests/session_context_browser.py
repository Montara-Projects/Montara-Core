"""N1: installed pilot, two tabs sharing cookies, no Engine or real media."""
import os
from pathlib import Path
import tempfile
import threading

from playwright.sync_api import sync_playwright, expect
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.pilot import PilotSettings
from pilot_browser_smoke import TestProxy
from test_oidc_http import TestIdP


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        idp = TestIdP(root)
        proxy = TestProxy(root/"test-ca.pem", root/"test-key.pem")
        idp.origin = proxy.origin
        idp.browser_enabled = True
        secret = root/"secret"
        secret.write_text(idp.secret)
        secret.chmod(0o600)
        settings = idp.settings(secret)
        media, workspace, artifacts, renderer, engine = [root/n for n in
            ("media", "workspace", "artifacts", "renderer", "engine")]
        for p in (media, workspace, artifacts, renderer, engine): p.mkdir()
        pilot = PilotSettings(idp.issuer, ("owner-a", "owner-b"), renderer, engine)
        core = build_core(Config(sqlite_path=root/"core.db", media_root=media,
            workspace_root=workspace, artifact_root=artifacts, oidc=settings, pilot=pilot))
        provider = OIDCProvider(settings, idp.secret, ssl_context=idp.context)
        auth = AuthenticationService(core.identity, provider, admitted={
            (idp.issuer, subject) for subject in pilot.allowed_subjects})
        server = create_authenticated_server(0, proxy.origin, core, auth, pilot=True)
        proxy.target = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        os.environ["NODE_EXTRA_CA_CERTS"] = str(root/"test-ca.pem")
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                shared = browser.new_context(ignore_https_errors=True)
                def choose(subject):
                    shared.add_cookies([{"name":"fixture-subject","value":subject,
                        "domain":"127.0.0.1","path":"/authorize","secure":True,"sameSite":"Lax"}])
                a = shared.new_page()
                # Suppress only the focus hint on A while forcing the adversarial
                # stale-tab scenario. The real product JS and POST remain intact.
                a.add_init_script("""for (const [target,type] of [[window,'focus'],
                    [window,'pageshow'],[document,'visibilitychange']])
                    target.addEventListener(type,e=>{if(window.qaStale) e.stopImmediatePropagation()},true);""")
                choose("owner-a")
                a.goto(proxy.origin+"/auth/login")
                expect(a.locator("#status")).to_have_text("Sesión activa.")
                owner_a = a.locator("#account").inner_text()
                a.locator("#name").fill("A only")
                a.locator("#create").click()
                expect(a.locator("#status")).to_have_text("Listo.")
                expect(a.locator("#projects option")).to_have_count(2)
                a.locator("#name").fill("Stale draft")
                a.evaluate("window.qaStale=true")
                old = a.evaluate("fetch('/api/me').then(r=>r.json()).then(x=>x.session_context)")
                b = shared.new_page()
                choose("owner-b")
                b.goto(proxy.origin+"/auth/login")
                expect(b.locator("#status")).to_have_text("Sesión activa.")
                owner_b = b.locator("#account").inner_text()
                assert owner_a != owner_b
                expect(a.locator("#account")).to_have_text(owner_a)
                # Same cookies now resolve B. A must neither create under B
                # nor replay the pending draft after receiving a 409.
                with a.expect_response(lambda r: r.url.endswith("/api/projects") and r.request.method=="POST") as response:
                    a.locator("#create").click()
                assert response.value.status == 409
                expect(a.locator("#account")).to_have_text(owner_b)
                expect(a.locator("#name")).to_have_value("")
                expect(a.locator("#project-id")).to_have_text("")
                expect(a.locator("#projects option")).to_have_count(1)
                expect(a.locator("#status")).to_contain_text("La sesión cambió")
                assert len(core.projects.list_projects(owner_a)) == 1
                assert core.projects.list_projects(owner_b) == []
                # Stale logout must not revoke B.
                stale = b.evaluate("""ctx=>fetch('/auth/logout',{method:'POST',
                    headers:{'Content-Type':'application/json'},body:JSON.stringify({session_context:ctx})})
                    .then(r=>r.status)""", old)
                assert stale == 409
                expect(b.locator("#account")).to_have_text(owner_b)
                a.locator("#name").fill("B confirmed")
                a.locator("#create").click()
                expect(a.locator("#status")).to_have_text("Listo.")
                assert len(core.projects.list_projects(owner_b)) == 1
                # Actual focus hint after another rotation, even to a known user.
                a.evaluate("window.qaStale=false")
                choose("owner-a")
                b.goto(proxy.origin+"/auth/login")
                expect(b.locator("#account")).to_have_text(owner_a)
                a.evaluate("window.dispatchEvent(new Event('focus'))")
                expect(a.locator("#account")).to_have_text(owner_a)
                expect(a.locator("#project-id")).to_have_text("")
                expect(a.locator("#projects option")).to_have_count(2)
                browser.close()
            print("N1_TWO_TABS=PASS; ZERO_STALE_WRITES=PASS; STALE_LOGOUT=PASS; FOCUS=PASS; RENDERS=0")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            proxy.close()
            idp.close()


if __name__ == "__main__":
    main()
