"""Invoke the exact existing client entrypoint, no settings or new authority."""
from pathlib import Path
import runpy
import sys

app=Path(__file__).resolve().parent
if len(sys.argv)<2 or sys.argv[1] not in ("pairing","lifecycle"):
    raise SystemExit("entrypoint must be pairing or lifecycle")
entry=sys.argv[1]
# Keep established sibling layout. Never import from cwd or a supplied path.
sys.path[:0]=[str(app/"companion_h3_3"),str(app/"companion_h3_2")]
script=app/"companion_h3_3"/(entry+".py")
sys.argv=[str(script),*sys.argv[2:]]
runpy.run_path(str(script),run_name="__main__")
