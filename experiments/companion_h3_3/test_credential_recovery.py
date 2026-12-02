"""H3.9c focal: expired historical intent, durable fence and new mTLS activation.

Reuse the H3.9b synthetic TLS peer, without running its already accredited
tests. Old historical confirmation outcomes are fixtures, not a Core test.
Only successor activation uses real TLS; no WAN dial, Core, Engine or AV.
"""
import json
import io
import sys
from contextlib import redirect_stdout
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

import test_credentials as prior
from client import (ChannelError, LifecycleClient, RemoteService, _ServiceConnection,
                    remote_service_option, validate_remote_endpoint)
from credentials import sha
from lifecycle import installation_lock, private, read, write
from pairing import persist_scope


@unittest.skipUnless(prior.HAS_CRYPTO,"focal gate supplies pinned cryptography")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        # Composition, not subclass discovery: no duplicate H3.9b tests.
        self.lab=prior.CredentialTests("test_real_csr_install_rotation_and_lost_ack")
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.current=self.lab.now
        self.lab.now-=86400+900
        # A historically issued CA, still valid for today's successor.
        # Only synthetic scratch, never changing the OS clock.
        self.lab.client_ca=self.lab.ca("historical-client-ca")
        self.profile=self.lab.profile()

    def historical_intent(self,*,active=False):
        p=self.profile
        invite=self.lab.invitation()
        packet=p.prepare(invite)
        bundle=self.lab.approve(packet,invite)
        folder=p.install(bundle)
        fp=bundle["certificate_sha256"]
        write(folder,"confirm-intent.json",{"certificate_sha256":fp})
        if active:
            # Previously acknowledged generation represented by immutable
            # journal fixtures; no repeat of the H3.9b real activation gate.
            persist_scope(folder.path,invite["scope"],fp)
            write(folder,"active.json",{"scope":invite["scope"],"certificate_sha256":fp})
        return invite,bundle,folder

    def snapshot(self,folder):
        return {name:(folder.path/name).read_bytes() for name in
                ("request.json","request.pem","device.key","device.crt","ready.json",
                 "issued.json","confirm-intent.json","confirmation.secret")}

    def status(self,folder,bundle,outcome):
        req=read(folder,"request.json")
        return {"scope":req["scope"],"certificate_sha256":bundle["certificate_sha256"],
                "previous_fingerprint":req["previous"],"state":outcome,"expires_at":bundle["expires_at"]}

    def finish(self,profile,invite,packet):
        bundle=self.lab.approve(packet,invite)
        folder=profile.install(bundle)
        self.lab.authorize(packet,bundle)
        with self.lab.server() as port:
            self.assertEqual(profile.confirm(invite,"127.0.0.1",port,consent=True),folder.path)
        self.assertEqual(profile.selected(),(folder.path,self.lab.scope))
        return folder

    def test_expired_initial_recovery_crash_and_abandon_fence(self):
        p=self.profile
        with installation_lock(p.state):
            invite,bundle,old=self.historical_intent()
            status=self.status(old,bundle,"unconfirmed")
            before=self.snapshot(old)
            with self.assertRaises(ChannelError):
                p.resolve_recovery(status,self.lab.invitation(),consent=True)
            self.assertFalse((old.path/"recovery.json").exists())
            self.lab.now=self.current-301
            self.assertLess(bundle["expires_at"],self.lab.now)
            query=p.recovery_request()
            self.assertEqual(query,{"invitation_sha256":sha(invite["invitation"].encode("ascii")),
                "certificate_sha256":bundle["certificate_sha256"],"scope":self.lab.scope,"consent":True})
            self.assertNotIn(invite["invitation"],json.dumps(query))
            successor=self.lab.invitation()
            for bad in ({**status,"state":"pending"},{**status,"state":"revoked"},
                        {**status,"certificate_sha256":"0"*64},{**status,"previous_fingerprint":"1"*64},
                        {**status,"expires_at":status["expires_at"]+1},
                        {**status,"scope":{**self.lab.scope,"device":str(uuid4())}}):
                with self.assertRaises(ChannelError):
                    p.resolve_recovery(bad,successor,consent=True)
            with self.assertRaises(ChannelError):
                p.resolve_recovery(status,successor,consent=False)
            with self.assertRaises(ChannelError):
                p.resolve_recovery(status,self.lab.invitation({**self.lab.scope,"device":str(uuid4())}),consent=True)
            with self.assertRaises(ChannelError):
                p.prepare(successor)
            self.assertFalse((old.path/"recovery.json").exists())
            # Loss of process after immutable resolution, before any new CSR.
            with patch.object(p,"prepare",side_effect=RuntimeError("injected interruption")):
                with self.assertRaisesRegex(RuntimeError,"injected interruption"):
                    p.resolve_recovery(status,successor,consent=True)
            self.assertTrue((old.path/"recovery.json").exists())
            self.assertFalse((old.path/"active.json").exists())
        fresh=self.lab.profile()
        with installation_lock(fresh.state):
            self.assertEqual(fresh.recovery_request(),query)
            with self.assertRaises(ChannelError):
                fresh.selected()
            packet=fresh.resolve_recovery(status,successor,consent=True)
            self.assertEqual(fresh.resolve_recovery(status,successor,consent=True),packet)
            fresh.abandon_unconfirmed(consent=True)
            with self.assertRaises(ChannelError):
                fresh.selected()
            with self.assertRaises(ChannelError):
                fresh.prepare(successor)
            with self.assertRaises(ChannelError):
                fresh.prepare(self.lab.invitation({**self.lab.scope,"device":str(uuid4())}))
            # Owner explicitly issued a fresh recovery invitation after TTL.
            self.lab.now+=301
            third=self.lab.invitation()
            packet=fresh.resolve_recovery(status,third,consent=True)
            self.assertEqual(read(private(fresh.root.path/"g00000003"),"request.json")["previous"],None)
            self.assertEqual(self.snapshot(old),before)
            # New certificate is issued at real current time for TLS.
            self.finish(fresh,third,packet)
            self.assertEqual(self.snapshot(old),before)
        self.assertEqual(self.lab.authority["confirm_calls"],1)
        print("H39C_INITIAL_EXPIRED_RECOVERY=PASS; CRASH_FENCE=PASS; ABANDON_FENCE=PASS; SAME_DEVICE=PASS; REAL_NEW_TLS=PASS",flush=True)

    def test_expired_rotation_confirmed_anchor(self):
        self.rotation("confirmed")

    def test_expired_rotation_unconfirmed_anchor(self):
        self.rotation("unconfirmed")

    def rotation(self,outcome):
        p=self.profile
        with installation_lock(p.state):
            _,first,old_active=self.historical_intent(active=True)
            self.lab.now+=1
            _,candidate,old=self.historical_intent()
            status=self.status(old,candidate,outcome)
            snapshot=self.snapshot(old)
            active_key=(old_active.path/"device.key").read_bytes()
            self.lab.now=self.current
            self.assertLess(candidate["expires_at"],self.lab.now)
            self.lab.authority["active"]=candidate["certificate_sha256"] if outcome=="confirmed" else first["certificate_sha256"]
            successor=self.lab.invitation()
            packet=p.resolve_recovery(status,successor,consent=True)
            anchor=candidate["certificate_sha256"] if outcome=="confirmed" else first["certificate_sha256"]
            self.assertEqual(read(private(p.root.path/"g00000003"),"request.json")["previous"],anchor)
            self.assertFalse((old.path/"active.json").exists())
        reopened=self.lab.profile()
        with installation_lock(reopened.state):
            with self.assertRaises(ChannelError):
                reopened.selected()
            # A conflicting pasted status cannot rewrite the resolution.
            other="unconfirmed" if outcome=="confirmed" else "confirmed"
            with self.assertRaises(ChannelError):
                reopened.resolve_recovery({**status,"state":other},successor,consent=True)
            self.assertEqual(reopened.prepare(successor),packet)
            self.finish(reopened,successor,packet)
            self.assertEqual(self.snapshot(old),snapshot)
            self.assertEqual((old_active.path/"device.key").read_bytes(),active_key)
        self.assertEqual(self.lab.authority["confirm_calls"],1)
        if outcome=="confirmed":
            self.managed_wait_fence(reopened)
        print("H39C_ROTATION_"+outcome.upper()+"=PASS; PREDECESSOR=PASS; NO_FALLBACK=PASS; REAL_NEW_TLS=PASS",flush=True)

    def managed_wait_fence(self,profile):
        # Reuse the newly active TLS credential. During idle sleep (outside
        # the lock) prepare a successor. Old wait must stop BEFORE another
        # network discover, not merely before recording its response.
        import lifecycle
        calls=[]
        original=LifecycleClient.discover
        def observed(client):
            calls.append(1)
            return original(client)
        def rotate_while_idle(_):
            with installation_lock(profile.state):
                profile.prepare(self.lab.invitation())
        with self.lab.server() as port:
            argv=["lifecycle.py","--state",str(self.lab.state),"--credential-profile",str(self.lab.profile_dir),
                  "--ca",str(self.lab.server_ca[2]),"--issuer-ca",str(self.lab.client_ca[2]),
                  "--service-name",prior.SERVICE.name,"--host","127.0.0.1","--port",str(port),
                  "--idle-profile","attended","wait"]
            with patch.object(sys,"argv",argv),redirect_stdout(io.StringIO()), \
                 patch.object(LifecycleClient,"discover",observed),patch("lifecycle.time.sleep",side_effect=rotate_while_idle):
                with self.assertRaises(ChannelError):
                    lifecycle.main()
        self.assertEqual(calls,[1])
        print("H39C_MANAGED_IDLE_FENCE=PASS; STALE_DISCOVER=0",flush=True)

    def test_pilot_route_keeps_profile_identity(self):
        with installation_lock(self.profile.state):
            self.profile.prepare(self.lab.invitation())
            config=self.profile.configuration()
            # No socket created. Numeric address is solely a parser fixture.
            service=RemoteService(prior.SERVICE.name,443,("11.22.33.44",5443))
            self.assertEqual(self.lab.profile(service).configuration(),config)


class PilotRouteTests(unittest.TestCase):
    def test_explicit_numeric_route_and_logical_authority(self):
        # Pure policy and socket double; NEVER contact this address.
        host="11.22.33.44"
        service=remote_service_option("companion.montara.test",8443,host+":5443")
        self.assertEqual(service.pilot_endpoint,(host,5443))
        self.assertEqual(service.authority,"companion.montara.test:8443")
        validate_remote_endpoint(host,5443,service=service)
        for h,p in ((host,443),("11.22.33.45",5443),("127.0.0.1",5443)):
            with self.assertRaises(ChannelError):
                validate_remote_endpoint(h,p,service=service)
        with self.assertRaises(ChannelError):
            validate_remote_endpoint(host,5443)
        for h in ("localhost","example.com","::1","10.0.0.1","127.0.0.1","172.16.0.1",
                  "192.168.0.1","100.64.0.1","169.254.1.1","192.0.2.1","198.18.0.1",
                  "198.51.100.1","203.0.113.1","224.0.0.1","240.0.0.1","0.0.0.0",
                  "11.022.33.44","https://11.22.33.44"):
            with self.subTest(h=h),self.assertRaises(ChannelError):
                RemoteService("companion.montara.test",443,(h,5443))
        for value in ("11.22.33.44:0","11.22.33.44:65536","11.22.33.44:05443",
                      "11.22.33.44","11.22.33.44:443:1"):
            with self.assertRaises(ChannelError):
                remote_service_option("companion.montara.test",443,value)
        with self.assertRaises(ChannelError):
            remote_service_option(None,None,host+":5443")
        validate_remote_endpoint("127.0.0.1",443,service=RemoteService("companion.montara.test"))
        validate_remote_endpoint("192.168.0.1",443)
        context=MagicMock()
        tls=context.wrap_socket.return_value
        tls.getpeercert.return_value={"subjectAltName":(("DNS",service.name),)}
        with patch("client.socket.socket") as socket_factory,patch("client.socket.getaddrinfo",side_effect=AssertionError("DNS prohibited")):
            raw=socket_factory.return_value
            conn=_ServiceConnection(host,5443,service,context=context,timeout=5)
            conn.connect()
            raw.connect.assert_called_once_with((host,5443))
            context.wrap_socket.assert_called_once_with(raw,server_hostname=service.name)
            self.assertIs(conn.sock,tls)
            conn.close()
            tls.getpeercert.return_value={"subjectAltName":(("DNS","other.montara.test"),)}
            with self.assertRaises(ChannelError):
                _ServiceConnection(host,5443,service,context=context,timeout=5).connect()
        print("H39C_PILOT_PINNED_DIAL=PASS; LOGICAL_SNI_HOST=PASS; PRIVATE_DEFAULT=PASS; REAL_PUBLIC_DIALS=0",flush=True)


if __name__=="__main__":
    unittest.main()
