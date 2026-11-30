"""Local ceremony and custody negatives; no render or server duplicate."""
import hashlib
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock,patch
from uuid import uuid4

from client import ChannelClient,ChannelError,validate_endpoint,READ_CAPS
from pairing import PairingClient,persist_scope,load_scope,SCOPE_FILE


class PairTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()/"pair"
        if os.name=="nt":
            from native_fs import make_private
            make_private(self.root)
        else:
            self.root.mkdir(mode=0o700)
        self.cert=self.root/"device.crt"
        self.key=self.root/"device.key"
        from local import Root,exclusive
        with Root(self.root).open() as fd,exclusive(fd,"device.key") as out:
            out.write(b"test only")
        self.cert.write_text(ssl.DER_cert_to_PEM_cert(b"fake certificate"),encoding="ascii")
        self.scope={k:str(uuid4()) for k in ("owner","project","device")}
        self.scope.update(origin="https://lab.invalid",environment="isolated")
        self.fingerprint=hashlib.sha256(b"fake certificate").hexdigest()
        self.challenge={"code":"a"*43,"fingerprint":self.fingerprint,"expires_at":123456789}
        self.approval={"confirmation":"b"*43,"scope":self.scope}
        ctx=MagicMock(check_hostname=True,verify_mode=ssl.CERT_REQUIRED)
        self.ctx=patch("client.ssl.create_default_context",return_value=ctx)
        self.ctx.start()
        self.addCleanup(self.ctx.stop)
        self.pair=PairingClient("127.0.0.1",443,self.cert,self.cert,self.key)

    def start(self):
        with patch.object(self.pair,"_exchange",return_value=self.challenge) as ex:
            self.assertEqual(self.pair.start(),self.challenge)
            ex.assert_called_once_with("pair-start",{})

    def confirm(self,approval):
        return self.pair.confirm(approval,expected_project=self.scope["project"],
                expected_origin=self.scope["origin"],expected_environment=self.scope["environment"])

    def test_explicit_private_endpoint(self):
        validate_endpoint("10.3.2.1",443,True)
        for h in ("10.3.2.1","example.invalid","https://10.3.2.1","8.8.8.8","169.254.1.1"):
            with self.assertRaises(ChannelError):
                validate_endpoint(h,443,False)
        for h in ("example.invalid","8.8.8.8","169.254.1.1"):
            with self.assertRaises(ChannelError):
                validate_endpoint(h,443,True)

    def test_pairing_rejects_wrong_fingerprint(self):
        with patch.object(self.pair,"_exchange",return_value={**self.challenge,"fingerprint":"0"*64}):
            with self.assertRaises(ChannelError):
                self.pair.start()
        self.assertIsNone(self.pair.pending)

    def test_scope_check_before_confirmation(self):
        self.start()
        with patch.object(self.pair,"_exchange") as ex:
            with self.assertRaises(ChannelError):
                self.confirm({**self.approval,"scope":{**self.scope,"project":str(uuid4())}})
            with self.assertRaises(ChannelError):
                self.confirm({**self.approval,"cookie":"forbidden"})
            ex.assert_not_called()

    def test_success_reuses_hello_then_persists_scope(self):
        self.start()
        with patch.object(self.pair,"_exchange",return_value={"scope":self.scope}) as ex:
            with patch("pairing.ChannelClient") as cls:
                cls.return_value.negotiated=frozenset(READ_CAPS)
                self.assertEqual(self.confirm(self.approval),self.scope)
                cls.return_value.hello.assert_called_once_with(READ_CAPS)
            ex.assert_called_once_with("pair-confirm",{"code":"a"*43,"confirmation":"b"*43})
        persist_scope(self.root,self.scope,self.fingerprint)
        self.assertEqual(load_scope(self.root,self.cert),self.scope)
        raw=(self.root/SCOPE_FILE).read_bytes()
        self.assertNotIn(b"a"*43,raw)
        self.assertNotIn(b"b"*43,raw)
        with self.assertRaises(FileExistsError):
            persist_scope(self.root,{**self.scope,"device":str(uuid4())},self.fingerprint)
        self.assertEqual((self.root/SCOPE_FILE).read_bytes(),raw)

    def test_no_retry_on_ambiguous_confirm(self):
        self.start()
        with patch.object(self.pair,"_exchange",side_effect=ChannelError("unavailable")) as ex:
            with self.assertRaises(ChannelError):
                self.confirm(self.approval)
            with self.assertRaises(ChannelError):
                self.confirm(self.approval)
            ex.assert_called_once()
        self.assertFalse((self.root/SCOPE_FILE).exists())

    def test_confirm_scope_mismatch(self):
        self.start()
        with patch.object(self.pair,"_exchange",return_value={"scope":{**self.scope,"owner":str(uuid4())}}):
            with self.assertRaises(ChannelError):
                self.confirm(self.approval)
        self.assertFalse((self.root/SCOPE_FILE).exists())

    def test_certificate_binding_on_restart(self):
        persist_scope(self.root,self.scope,self.fingerprint)
        self.cert.write_text(ssl.DER_cert_to_PEM_cert(b"different"),encoding="ascii")
        with self.assertRaises(ChannelError):
            load_scope(self.root,self.cert)

    def test_transport_operation_partition(self):
        with self.assertRaises(ChannelError):
            self.pair._exchange("hello",{})
        client=ChannelClient("127.0.0.1",443,self.cert,self.cert,self.key,self.scope)
        with self.assertRaises(ChannelError):
            client._exchange("pair-start",{})
