"""Isolated loopback mTLS composition. Never a public pilot endpoint."""
import ssl
from urllib.parse import urlsplit
from http.server import HTTPServer
from montara_core.api.channel import channel_handler
from montara_core.application.ports import StorageError
from montara_core.bootstrap.remote_channel import create_remote_channel_server, RemoteLimits


class ChannelServer(HTTPServer):
    def get_request(self):
        raw,address=super().get_request()
        raw.settimeout(5)
        try:
            return self.tls.wrap_socket(raw,server_side=True),address
        except BaseException:
            raw.close()
            raise

    def handle_error(self,request,client_address):
        # Do not leak TLS or request details into logs.
        pass


def create_channel_server(core,certfile,keyfile,cafile,port=0,*,authority=None):
    if authority is not None:
        try:
            if (core.pairing is None or not isinstance(authority,str) or len(authority)>256
                or any(ord(c)<33 or ord(c)>126 for c in authority)):
                raise ValueError()
            parsed=urlsplit("https://"+authority)
            if (parsed.netloc!=authority or not parsed.hostname or parsed.port is None
                or parsed.username is not None or parsed.password is not None or parsed.port==0):
                raise ValueError()
        except ValueError:
            raise StorageError("invalid isolated channel authority") from None
    if core.channel is None:
        raise StorageError("channel not enabled")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    context.load_cert_chain(certfile,keyfile)
    context.load_verify_locations(cafile=cafile)
    server=ChannelServer(("127.0.0.1",port),None)
    server.tls=context
    server.RequestHandlerClass=channel_handler(core.channel,authority or "127.0.0.1:"+str(server.server_port))
    return server
