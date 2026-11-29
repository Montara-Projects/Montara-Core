"""Client contract without a duplicate Core server or AV."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from uuid import uuid4
import os

from montara_core.domain.execution import stage_semantics
from client import ChannelClient, ChannelError, ResponseLost, EXPORT_CAPS, READ_CAPS, private_key


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.key = root / "device.key"
        self.key.touch(mode=0o600)
        self.scope = {k:str(uuid4()) for k in ("owner","project","device")}
        self.scope.update(origin="https://h3.invalid", environment="isolated")
        self.ref = {k:str(uuid4()) for k in ("job_id","id","task_id")}
        self.ref["generation"] = 1
        ctx = MagicMock()
        import ssl
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        with patch("client.ssl.create_default_context",return_value=ctx):
            self.client=ChannelClient("localhost",12345,root/"ca",root/"cert",self.key,self.scope)

    def test_private_key_mode_symlink(self):
        self.assertEqual(private_key(self.key),self.key)
        self.key.chmod(0o644)
        with self.assertRaises(ChannelError):
            private_key(self.key)
        self.key.chmod(0o600)
        alias=self.key.with_name("link")
        alias.symlink_to(self.key)
        with self.assertRaises(ChannelError):
            private_key(alias)

    def test_nonloopback_rejected(self):
        with self.assertRaises(ChannelError):
            ChannelClient("example.invalid",443,"ca","cert",self.key,self.scope)

    def test_operation_capability_separation(self):
        with patch.object(self.client,"_exchange",return_value={
                "protocol":1,"capabilities":list(READ_CAPS),"scope":self.scope}):
            self.client.hello(READ_CAPS)
        with patch.object(self.client,"_exchange") as exchange:
            with self.assertRaises(ChannelError):
                self.client.issue_execution(self.ref,"delivery")
            exchange.assert_not_called()
        with patch.object(self.client,"_exchange",return_value={"grant":"a"*43}):
            self.assertEqual(self.client.issue_receipt(self.ref,"delivery"),"a"*43)

    def test_wrong_scope_invalidates_negotiation(self):
        self.client.negotiated=frozenset(EXPORT_CAPS)
        with patch.object(self.client,"_exchange",return_value={
                "protocol":1,"capabilities":list(EXPORT_CAPS),
                "scope":{**self.scope,"device":str(uuid4())}}):
            with self.assertRaises(ChannelError):
                self.client.hello(EXPORT_CAPS)
        self.assertFalse(self.client.negotiated)

    def test_manifest_rejects_paths_and_media_before_io(self):
        self.client.negotiated=frozenset(EXPORT_CAPS)
        manifest={"schema":2,"job_id":self.ref["job_id"],"task_id":self.ref["task_id"],
            "attempt_id":self.ref["id"],"generation":1,"recipe_revision_id":str(uuid4()),
            "snapshot_sha256":"a"*64,"stage_semantics":stage_semantics(),
            "candidate":{"sha256":"b"*64,"size_bytes":100,"engine_version":"2.6.20",
                        "engine_revision":stage_semantics()["engine_revision"]}}
        with patch.object(self.client,"_exchange") as exchange:
            for changed in ({**manifest,"path":"/local/secret"},
                    {**manifest,"candidate":{**manifest["candidate"],"bytes":"base64"}},
                    {**manifest,"candidate":{**manifest["candidate"],"sha256":"not-a-digest"}}):
                with self.assertRaises(ChannelError):
                    self.client.commit(self.ref,"a"*43,"b"*64,changed,str(uuid4()))
            exchange.assert_not_called()
            self.client.commit(self.ref,"a"*43,"b"*64,manifest,str(uuid4()))
            exchange.assert_called_once()

    def test_redirect_never_followed(self):
        conn=MagicMock()
        conn.getresponse.return_value.status=302
        with patch("client.http.client.HTTPSConnection",return_value=conn) as create:
            with self.assertRaises(ChannelError):
                self.client._exchange("hello",{})
            create.assert_called_once()
            conn.request.assert_called_once()
            conn.close.assert_called_once()

    def test_response_limit_and_duplicate_json(self):
        conn=MagicMock()
        response=conn.getresponse.return_value
        response.status=200
        for raw,length in ((b'{}',"65537"),(b'{"a":1,"a":2}',"13")):
            response.getheader.side_effect=lambda key,default=None: {
                "Content-Type":"application/json","Content-Length":length}.get(key,default)
            response.read.return_value=raw
            with patch("client.http.client.HTTPSConnection",return_value=conn):
                with self.assertRaises(ChannelError):
                    self.client._exchange("hello",{})

    def test_lost_response_not_read_or_retried(self):
        conn=MagicMock()
        conn.getresponse.return_value.status=200
        with patch("client.http.client.HTTPSConnection",return_value=conn):
            with self.assertRaises(ResponseLost):
                self.client._exchange("commit",{},discard_response=True)
        conn.getresponse.return_value.read.assert_not_called()
        conn.request.assert_called_once()
        conn.close.assert_called_once()

if __name__=="__main__":
    unittest.main()
