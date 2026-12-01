"""Deterministic bounded-admission invariants; no TLS or Engine."""
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import unittest

from montara_core.application.ports import StorageError
from montara_core.bootstrap.remote_channel import RemoteLimits, _Admission


class BoundedAdmissionTests(unittest.TestCase):
    def wait_pending(self,a,n):
        end=time.monotonic()+2
        while time.monotonic()<end:
            if a.snapshot()["dispatch_waiting"]==n:
                return
            time.sleep(.005)
        self.fail("pending ticket not observed")

    def test_fifo_duplicate_no_barging_and_exception_release(self):
        a=_Admission(RemoteLimits(dispatch_wait=1))
        order=[]
        def execute(peer,fail=False):
            with a.dispatch(time.monotonic()+3,peer) as ok:
                self.assertTrue(ok)
                order.append(peer)
                if fail:
                    raise RuntimeError("controlled failure")
        with ThreadPoolExecutor(max_workers=3) as pool:
            with a.dispatch(time.monotonic()+3,"a") as ok:
                self.assertTrue(ok)
                b=pool.submit(execute,"b",True)
                self.wait_pending(a,1)
                with a.dispatch(time.monotonic()+3,"b") as duplicate:
                    self.assertFalse(duplicate)
                c=pool.submit(execute,"c")
                self.wait_pending(a,2)
                d=pool.submit(execute,"d")
                self.wait_pending(a,3)
            with self.assertRaises(RuntimeError):
                b.result(timeout=3)
            c.result(timeout=3)
            d.result(timeout=3)
        self.assertEqual(order,["b","c","d"])
        self.assertEqual(a.snapshot()["dispatch_duplicate"],1)
        self.assertEqual(a.snapshot()["dispatch_active"],0)
        self.assertEqual(a.snapshot()["dispatch_waiting"],0)
        self.assertEqual(a.snapshot()["dispatch_started"],a.snapshot()["dispatch_finished"])

    def test_timeout_and_network_deadline_do_not_admit_late_ticket(self):
        a=_Admission(RemoteLimits(dispatch_wait=.2))
        def attempt(peer,deadline):
            with a.dispatch(deadline,peer) as ok:
                return ok
        with ThreadPoolExecutor(max_workers=2) as pool:
            with a.dispatch(time.monotonic()+3,"a") as ok:
                self.assertTrue(ok)
                b=pool.submit(attempt,"b",time.monotonic()+.08)
                c=pool.submit(attempt,"c",time.monotonic()+3)
                self.assertFalse(b.result(timeout=2))
                self.assertFalse(c.result(timeout=2))
                self.assertEqual(a.snapshot()["dispatch_started"],1)
            self.assertTrue(pool.submit(attempt,"b",time.monotonic()+3).result(timeout=2))
        self.assertEqual(a.snapshot()["dispatch_wait_timeouts"],2)
        self.assertEqual(a.snapshot()["dispatch_waiting"],0)
        self.assertEqual(a.snapshot()["dispatch_started"],2)

    def test_default_fail_fast_and_hard_wait_bound(self):
        a=_Admission(RemoteLimits())
        with a.dispatch(time.monotonic()+2,"a") as ok:
            self.assertTrue(ok)
            with a.dispatch(time.monotonic()+2,"b") as second:
                self.assertFalse(second)
        self.assertEqual(a.snapshot()["dispatch_waited"],0)
        for wait in (-1,1.001,True,float("nan"),float("inf")):
            with self.assertRaises(StorageError):
                RemoteLimits(dispatch_wait=wait)
