"""N1: installed pilot, two tabs sharing cookies, no Engine or real media."""
import os
import hashlib
import faulthandler
from contextlib import ExitStack
from unittest.mock import patch
from pathlib import Path
import tempfile
import threading

from playwright.sync_api import sync_playwright, expect
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.pilot import PilotSettings, FIXTURES
from test_fixture_bank import durable_snapshot, observe_fixture
from pilot_browser_smoke import TestProxy
from test_oidc_http import TestIdP


def phase(name):
    print("N1_PHASE="+name, flush=True)


def main():
    phase("setup")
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
        bank = root/"bank"
        bank.mkdir(mode=0o750)
        data = {name: ("test-only:"+name).encode() for name in FIXTURES}
        pins = tuple((name, hashlib.sha256(blob).hexdigest(), len(blob)) for name,blob in data.items())
        for name,blob in data.items():
            file = bank/name
            file.write_bytes(blob)
            file.chmod(0o440)
        patches = ExitStack()
        for name,value in (("montara_core.adapters.local_fixture.FIXTURE_PINS",pins),
                           ("montara_core.adapters.sqlite_media.FIXTURE_PINS",pins),
                           ("montara_core.adapters.local_fixture._BANK_OWNER",os.getuid())):
            patches.enter_context(patch(name,value))
        pilot = PilotSettings(idp.issuer, ("owner-a", "owner-b"), renderer, engine, fixture_bank_root=bank)
        core = build_core(Config(sqlite_path=root/"core.db", media_root=media,
            workspace_root=workspace, artifact_root=artifacts, oidc=settings, pilot=pilot))
        provider = OIDCProvider(settings, idp.secret, ssl_context=idp.context)
        auth = AuthenticationService(core.identity, provider, admitted={
            (idp.issuer, subject) for subject in pilot.allowed_subjects})
        server = create_authenticated_server(0, proxy.origin, core, auth, pilot=True)
        # Record the real HTTP dispatch and response in the test process.
        # No Playwright body round-trip or request interception; no mock reply.
        fixture_posts, fixture_responses = [], []
        handler = server.RequestHandlerClass
        dispatch, send_json = handler._dispatch, handler._json
        def track_dispatch(instance, method):
            if method == "POST" and instance.path.endswith("/fixture"):
                fixture_posts.append(instance.path)
            return dispatch(instance, method)
        def track_json(instance, status, payload):
            if instance.command == "POST" and instance.path.endswith("/fixture"):
                fixture_responses.append((instance.path,status,payload))
            return send_json(instance,status,payload)
        patches.enter_context(patch.object(handler,"_dispatch",track_dispatch))
        patches.enter_context(patch.object(handler,"_json",track_json))
        proxy.target = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        os.environ["NODE_EXTRA_CA_CERTS"] = str(root/"test-ca.pem")
        try:
            phase("browser-start")
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                shared = browser.new_context(ignore_https_errors=True)
                shared.set_default_timeout(10000)
                shared.set_default_navigation_timeout(15000)
                phase("first-login")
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
                phase("initial-rotation")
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
                phase("initial-stale-create-pass")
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
                phase("initial-explicit-b-pass")
                # Actual focus hint after another rotation, even to a known user.
                a.evaluate("window.qaStale=false")
                choose("owner-a")
                b.goto(proxy.origin+"/auth/login")
                expect(b.locator("#account")).to_have_text(owner_a)
                a.evaluate("window.dispatchEvent(new Event('focus'))")
                expect(a.locator("#account")).to_have_text(owner_a)
                expect(a.locator("#project-id")).to_have_text("")
                expect(a.locator("#projects option")).to_have_count(2)
                phase("initial-focus-pass")
                # Fixture-selected A -> B with actual shared cookie. Neither
                # service nor bank may be entered, even if owner would reject.
                roots = (bank, media, workspace, artifacts)
                project_a = core.projects.list_projects(owner_a)[0].id
                project_b = core.projects.list_projects(owner_b)[0].id
                def select(page,project):
                    page.locator("#projects").select_option(project)
                    expect(page.locator("#register")).to_be_enabled()
                    expect(page.locator("#register")).to_have_text("Preparar y registrar fixture autorizado")
                def stale_fixture(page,expected_owner,project):
                    before = durable_snapshot(core,roots)
                    count = len(fixture_posts)
                    phase("stale-snapshot-ok")
                    with observe_fixture(core) as (calls,sql):
                        phase("stale-click")
                        with page.expect_response(lambda r: r.url.endswith("/fixture") and r.request.method=="POST") as response:
                            page.locator("#register").click()
                        phase("stale-response")
                        assert response.value.status == 409
                        assert response.value.url.endswith("/"+project+"/fixture")
                        assert fixture_responses[count] == ("/api/projects/"+project+"/fixture",409,{"error":"session_changed"})
                        expect(page.locator("#account")).to_have_text(expected_owner)
                        expect(page.locator("#project-id")).to_have_text("")
                        expect(page.locator("#projects")).to_have_value("")
                        expect(page.locator("#register")).to_be_disabled()
                        expect(page.locator("#media li")).to_have_count(0)
                        expect(page.locator("#status")).to_contain_text("La sesión cambió")
                        expect(page.locator("#projects")).to_be_enabled()
                        assert all(c.call_count==0 for c in calls)
                        assert not any(s.upper().startswith("BEGIN IMMEDIATE") for s in sql)
                    assert durable_snapshot(core,roots)==before
                    assert len(fixture_posts)==len(fixture_responses)==count+1
                phase("select-fixture-a")
                select(a,project_a)
                a.evaluate("window.qaStale=true")
                choose("owner-b")
                b.goto(proxy.origin+"/auth/login")
                expect(b.locator("#status")).to_have_text("Sesión activa.")
                phase("stale-fixture-a-to-b")
                stale_fixture(a,owner_b,project_a)
                phase("stale-fixture-a-to-b-pass")
                # Rotate B to a new B session: owner would ACCEPT this exact
                # selected project, so the guard alone prevents persistence.
                select(a,project_b)
                choose("owner-b")
                b.goto(proxy.origin+"/auth/login")
                expect(b.locator("#status")).to_have_text("Sesión activa.")
                phase("stale-fixture-same-owner")
                stale_fixture(a,owner_b,project_b)
                phase("stale-fixture-same-owner-pass")
                assert len(fixture_posts)==2
                assert not (media/project_a).exists() and not (media/project_b).exists()
                select(a,project_b)
                phase("explicit-b-fixture")
                with observe_fixture(core) as (calls,sql):
                    with a.expect_response(lambda r: r.url.endswith("/fixture") and r.request.method=="POST") as response:
                        a.locator("#register").click()
                    assert response.value.status==200
                    expect(a.locator("#media li")).to_have_count(3)
                    expect(a.locator("#status")).to_have_text("Listo.")
                    assert calls[0].call_count==calls[1].call_count==calls[2].call_count==1
                assert len(fixture_posts)==len(fixture_responses)==3
                assert fixture_responses[-1][1]==200
                assert all((media/project_b/name).read_bytes()==blob for name,blob in data.items())
                assert not (media/project_a).exists()
                print("N1_FIXTURE_TWO_TABS=PASS; SAME_OWNER_ROTATION=PASS; NO_RETRY=PASS; ZERO_STALE_EFFECTS=PASS; EXPLICIT_B=PASS; RENDERS=0")
                browser.close()
            print("N1_TWO_TABS=PASS; ZERO_STALE_WRITES=PASS; STALE_LOGOUT=PASS; FOCUS=PASS; RENDERS=0")
        finally:
            phase("cleanup")
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            proxy.close()
            idp.close()
            patches.close()


if __name__ == "__main__":
    # Bound test harness itself, not the product. A stalled browser or cleanup
    # yields all thread stacks well before the job timeout; no false PASS.
    faulthandler.dump_traceback_later(90, exit=True)
    try:
        main()
    finally:
        faulthandler.cancel_dump_traceback_later()
