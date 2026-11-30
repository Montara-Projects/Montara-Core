"""Isolated loopback mTLS composition. Never a public pilot endpoint."""
import ssl
from http.server import HTTPServer
from montara_core.api.channel import channel_handler
from montara_core.application.ports import StorageError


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


def create_channel_server(core,certfile,keyfile,cafile,port=0):
    if core.channel is None:
        raise StorageError("channel not enabled")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    context.load_cert_chain(certfile,keyfile)
    context.load_verify_locations(cafile=cafile)
    server=ChannelServer(("127.0.0.1",port),None)
    server.tls=context
    server.RequestHandlerClass=channel_handler(core.channel,"127.0.0.1:"+str(server.server_port))
    return server
