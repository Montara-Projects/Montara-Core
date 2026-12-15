"""Explicit attended launch only; no install, no silent fallback or WAN."""
import argparse
import hashlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import slot_runtime as slot

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("manifest-sha256","seal-sha256","config-sha256","approval"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--config",required=True,type=Path)
    a=parser.parse_args()
    slot.need(a.approval=="FER_APPROVED_H43_PHYSICAL_SESSION","separate physical authorization")
    adapter,worker=slot.preflight(a.manifest_sha256,seal_sha=a.seal_sha256)
    from physical import NativePhysical,private_file,run
    from composition import accepted_bridge
    config=a.config
    private_file(config)
    slot.need(config.parent==slot.ROOT/"h43-trust" and config.stat().st_size<=65536 and
              slot.sha(config)==a.config_sha256,"private approved configuration")
    accepted=accepted_bridge(slot.APP/"h41")
    value=slot.read(config)
    if value.get("service_mode")=="persistent-v1":
        caps=slot.read(slot.SLOT/"manifest.json")["compatibility"]["capabilities"]
        slot.need("song.full.v1" in caps,"song requires separately approved sealed release")
    p=NativePhysical(accepted,root=slot.ROOT,config=value)
    if sys.platform=="darwin":
        from mac_browser import open_local
        run(p,accepted,adapter,worker,slot.APP/"h41",slot.APP/"companion_h4_2",browser_open=open_local)
    else:
        run(p,accepted,adapter,worker,slot.APP/"h41",slot.APP/"companion_h4_2")

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
