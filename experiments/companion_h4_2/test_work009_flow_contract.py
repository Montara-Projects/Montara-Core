"""WORK009 close-v2 exact native outcome, no AV, I/O or Core mutations."""
from test_work009_browser import *
from preview import PreviewSession

def active(clock,*,offset=3,authority_changed=False,advance=False):
    p=PreviewSession.__new__(PreviewSession)
    p.clock=lambda:clock[0]
    p.integrated=True;p.last_authorized=None;p._last_closed=None
    authority={"scope":{"fixture":True},"snapshot":{"fixture":1},"sources":[{"fixture":2}]}
    p._active={"id":"a"*64,"deadline":90,"checked":0,"blobs":{"r":b"abc"},
               "offsets":{"r":offset},"authority":authority,"request":{"fixture":3}}
    def reread(_):
        if advance:clock[0]=90
        return {} if authority_changed else authority
    p.authority=reread
    return p,authority

def main():
    key="a"*64
    def close(p,qualify=True):
        return p.dispatch("preview-close",{"session":key,"qualify":qualify})
    p,a=active([0]);assert close(p)==("preview-closed",{"outcome":"qualified"})
    assert p.closed and p.last_authorized==a
    # A duplicate cannot requalify a previously closed session.
    assert close(p)==("preview-closed",{"outcome":"unqualified"}) and p.last_authorized is None
    for p,q in [(active([90])[0],True),(active([0],offset=2)[0],True),
                (active([0])[0],False),(active([0],advance=True)[0],True)]:
        assert close(p,q)==("preview-closed",{"outcome":"unqualified"})
        assert p.closed and p.last_authorized is None
    p,_=active([0],authority_changed=True)
    try:close(p)
    except Exception:pass
    else:raise AssertionError("changed authority accepted")
    assert p.closed and p.last_authorized is None
    p,_=active([0])
    try:p.dispatch("preview-close",{"session":"b"*64,"qualify":True})
    except Exception:pass
    else:raise AssertionError("foreign session accepted")
    assert p.closed and p.last_authorized is None
    p,a=active([0])
    assert p.dispatch("preview-close",{"session":key})==("preview-closed",{})
    assert p.closed and p.last_authorized==a
    print("WORK009_FLOW_CLOSE_AUTHORITY=PASS QUALIFIED EXPIRED PARTIAL DECLINED CLOCK_ADVANCE DUPLICATE AUTHORITY_CHANGED FOREIGN_SESSION LEGACY_SHAPE AV=0",flush=True)
if __name__=="__main__":main()
