"""Managed installed pilot entrypoints; no implicit destination, no legacy downgrade."""
import argparse
from pathlib import Path
import runpy
import sys

app = Path(__file__).resolve().parent
def invocation(argv):
    if not argv or argv[0] not in ("credentials", "lifecycle"):
        raise SystemExit("entrypoint must be credentials or lifecycle")
    entry, *args = argv
    script = app / "companion_h3_3" / (entry + ".py")
    if args == ["--help"]:
        return script, args
    # Parse the common configuration ourselves, with no abbreviation or
    # legacy options. Only the accredited commands are delegated.
    p = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("state", "credential-profile", "ca", "issuer-ca", "service-name", "host", "port"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--service-port", default="443")
    p.add_argument("--pilot-endpoint")
    p.add_argument("--idle-profile", choices=("legacy", "attended"), default="legacy")
    p.add_argument("command")
    p.add_argument("rest", nargs=argparse.REMAINDER)
    a = p.parse_args(args)
    commands = ({"prepare", "complete", "recover", "abandon", "recovery-request", "resolve"}
                if entry == "credentials" else
                {"select", "register", "destination", "discover", "wait", "recover", "run-once"})
    if a.command not in commands or (a.idle_profile != "legacy" and
            (entry != "lifecycle" or a.command != "wait")):
        p.error("unsupported managed command")
    # Disallow passing any second configuration after the command. The only
    # optional switches there are the two pinned execution paths.
    if entry == "credentials" and a.rest:
        p.error("unexpected credential arguments")
    if entry == "lifecycle":
        if a.command == "run-once":
            if len(a.rest) != 4 or {a.rest[0], a.rest[2]} != {"--renderer", "--engine"}:
                p.error("explicit renderer and Engine required")
        elif any(x.startswith("-") for x in a.rest):
            p.error("unexpected lifecycle option")
    state = Path(a.state)
    profile = Path(a.credential_profile)
    # Managed profiles live outside code slots and historical scopes, in a
    # separate private child of the common installation root.
    if (not state.is_absolute() or state.name != "state" or state.resolve() != state or
            state.parent != app.parent.parent.parent):
        p.error("canonical shared state required")
    if (not profile.is_absolute() or profile.resolve() != profile or
            profile.parent != state.parent / "wan-profiles"):
        p.error("separate managed profile required")
    if a.command == "run-once":
        supplied = dict(zip(a.rest[::2], a.rest[1::2]))
        if (Path(supplied["--renderer"]) != state.parent / "checkouts/renderer" or
                Path(supplied["--engine"]) != state.parent / "checkouts/engine"):
            p.error("pinned installation checkouts required")
    options = []
    for key in ("state","credential_profile","ca","issuer_ca","service_name","host","port","service_port","pilot_endpoint"):
        value = getattr(a, key)
        if value is not None:
            options += ["--" + key.replace("_","-"), value]
    if entry == "lifecycle":
        options += ["--short-workspace", "--idle-profile", a.idle_profile]
    return script, [*options, a.command, *a.rest]

def main():
    script, args = invocation(sys.argv[1:])
    sys.path[:0] = [str(app/"companion_h3_3"), str(app/"companion_h3_2")]
    sys.argv = [str(script), *args]
    runpy.run_path(str(script), run_name="__main__")

if __name__ == "__main__":
    main()
