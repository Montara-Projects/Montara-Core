"""Bounded, isolated, native-client-only HTTPS metadata endpoint."""
import hashlib
import http.client
import json
import re
from http.server import BaseHTTPRequestHandler
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied, ChannelReplay, MAX_BODY
from montara_core.domain.jobs import JobNotFound, TransitionError
from montara_core.domain.projects import InvalidValue


def unique_object(pairs):
    obj={}
    for key,value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key]=value
    return obj


def reject_constant(value):
    raise ValueError("nonfinite JSON")


def channel_handler(channel, authority, *, remote_admission=None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.0"

        def log_message(self,*args):
            pass

        def parse_request(self):
            if remote_admission is None:
                return super().parse_request()
            # Bound the total header block, not only individual lines.
            original = self.rfile
            class HeaderReader:
                remaining = 8192
                def readline(reader, size=-1):
                    limit = reader.remaining + 1
                    if size >= 0:
                        limit = min(limit, size)
                    line = original.readline(limit)
                    reader.remaining -= len(line)
                    if reader.remaining < 0:
                        raise http.client.LineTooLong("header block")
                    return line
            self.rfile = HeaderReader()
            try:
                accepted = super().parse_request()
            finally:
                self.rfile = original
            if not accepted:
                return False
            # http.server normalizes a leading // in the request target.
            # Do not let normalization turn an ambiguous target into an operation.
            parts=self.requestline.split()
            if (len(self.raw_requestline)>2048 or len(parts)!=3 or parts[1]!=self.path
                    or self.request_version not in ("HTTP/1.0","HTTP/1.1")
                    or self.headers.defects or any(
                        any(ord(c)<32 or ord(c)>126 for c in value)
                        for value in self.headers.values())):
                self._reply(400,{"error":"invalid_request"})
                return False
            hosts=self.headers.get_all("Host")
            if (hosts is None or len(hosts)!=1 or hosts[0] not in authority
                    or any(key.lower() not in ("host","content-type","content-length","accept",
                                              "accept-encoding","connection") for key in self.headers.keys())):
                self._reply(403,{"error":"transport_denied"})
                return False
            if not self.connection.montara_peer_admitted:
                self._reply(429,{"error":"admission_limit"})
                return False
            return True

        def _reply(self,status,value):
            data=json.dumps(value,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
            if len(data)>MAX_BODY:
                status,data=500,b'{"error":"response_limit"}'
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Connection","close")
            self.end_headers()
            self.close_connection=True
            self.wfile.write(data)

        def send_error(self,code,message=None,explain=None):
            self._reply(code,{"error":"invalid_http"})

        def do_POST(self):
            try:
                hosts=self.headers.get_all("Host")
                valid_host=(hosts==[authority] if remote_admission is None
                            else hosts is not None and len(hosts)==1 and hosts[0] in authority)
                if (not valid_host or
                    any(name in self.headers for name in ("Origin","Cookie","Authorization","Referer",
                    "Forwarded","X-Forwarded-Host","X-Forwarded-For","X-Forwarded-Proto",
                    "Transfer-Encoding","Expect","Sec-Fetch-Site"))):
                    return self._reply(403,{"error":"transport_denied"})
                match=re.fullmatch(r"/companion/v1/([a-z-]{1,32})",self.path)
                if not match:
                    return self._reply(404,{"error":"not_found"})
                lengths=self.headers.get_all("Content-Length")
                if (self.headers.get_all("Content-Type")!=["application/json"] or not lengths
                    or len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,5}",lengths[0])):
                    return self._reply(400,{"error":"invalid_request"})
                size=int(lengths[0])
                if not 0<size<=MAX_BODY:
                    return self._reply(413,{"error":"body_limit"})
                raw=self.rfile.read(size)
                if len(raw)!=size:
                    return self._reply(400,{"error":"invalid_request"})
                body=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_object,parse_constant=reject_constant)
                cert=self.connection.getpeercert(binary_form=True)
                if not cert:
                    return self._reply(403,{"error":"peer_denied"})
                fingerprint=hashlib.sha256(cert).hexdigest()
                if remote_admission is None:
                    result=channel.dispatch(fingerprint,match[1],body)
                else:
                    # Bounded optional FIFO wait, before any domain effect.
                    with remote_admission.dispatch(self.connection.montara_deadline,fingerprint) as admitted:
                        if not admitted:
                            return self._reply(503,{"error":"admission_busy"})
                        result=channel.dispatch(fingerprint,match[1],body)
            except ChannelReplay:
                return self._reply(409,{"error":"replay"})
            except (ChannelDenied,JobNotFound):
                return self._reply(403,{"error":"authority_denied"})
            except TransitionError:
                return self._reply(409,{"error":"transition_denied"})
            except (InvalidValue,ValueError,TypeError,RecursionError):
                return self._reply(400,{"error":"invalid_request"})
            except StorageError:
                return self._reply(409,{"error":"storage_rejected"})
            except OSError:
                self.close_connection=True
                return
            self._reply(200,result)

        def do_GET(self):
            self._reply(405,{"error":"method_denied"})
        do_OPTIONS=do_HEAD=do_PUT=do_DELETE=do_PATCH=do_GET
    return Handler
