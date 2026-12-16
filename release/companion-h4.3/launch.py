"""Explicit attended launch only; no install, no silent fallback or WAN."""
import argparse
import hashlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import slot_runtime as slot

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("manifest-sha256","seal-sha256","approval"):
        parser.add_argument("--"+name,required=True)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config",type=Path)
    mode.add_argument("--maintenance-plan",type=Path)
    parser.add_argument("--config-sha256")
    parser.add_argument("--plan-sha256")
    a=parser.parse_args()
    if a.maintenance_plan is not None:
        slot.need(a.approval=="FER_APPROVED_H44_LEAF_7D_MAINTENANCE" and
                  a.plan_sha256 is not None and a.config_sha256 is None,
                  "separate first-leaf maintenance authorization")
        slot.preflight(a.manifest_sha256,seal_sha=a.seal_sha256,maintenance_only=True)
        from renew_leaf import attended
        attended(slot.ROOT,a.maintenance_plan,a.plan_sha256,
                 {"manifest_sha256":a.manifest_sha256,"seal_sha256":a.seal_sha256})
        return
    slot.need(a.approval=="FER_APPROVED_H43_PHYSICAL_SESSION" and
              a.config_sha256 is not None and a.plan_sha256 is None,"separate physical authorization")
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
