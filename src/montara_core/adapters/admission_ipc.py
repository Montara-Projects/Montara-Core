"""Bounded client of the existing root window supervisor (Linux only)."""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied

SOCKET_PATH = Path("/run/montara-h44-admission/admission.sock")
MAX_FRAME = 4096
TIMEOUT = {"admit":5.0, "confirm":3.0, "retire":5.0}
EXPECTED = {"admit":"pending", "confirm":"active", "retire":"retired"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite JSON")


class SupervisorIPC:
    def __init__(self):
        self._custody()

    @staticmethod
    def _custody():
        try:
            parent = SOCKET_PATH.parent
            d, s = parent.lstat(), SOCKET_PATH.lstat()
            if (os.geteuid() == 0 or not hasattr(socket,"SO_PEERCRED") or
                    SOCKET_PATH.resolve(strict=True) != SOCKET_PATH or
                    not stat.S_ISDIR(d.st_mode) or d.st_uid != 0 or d.st_gid != os.getegid() or
                    stat.S_IMODE(d.st_mode) != 0o710 or
                    not stat.S_ISSOCK(s.st_mode) or s.st_uid != 0 or s.st_gid != os.getegid() or
                    stat.S_IMODE(s.st_mode) != 0o660):
                raise ValueError()
        except (OSError,ValueError,RuntimeError):
            raise StorageError("supervisor custody denied") from None

    def call(self, operation, event, *, deadline=None):
        # Deadline includes lock wait, custody, connect, writes, response and EOF.
        # No retry or response recovery on an uncertain effect.
        if operation not in EXPECTED:
            raise StorageError("supervisor operation denied")
        until = min(time.monotonic()+TIMEOUT[operation],
                    deadline if deadline is not None else float("inf"))
        try:
            self._custody()
            data = json.dumps({"schema":1,"op":operation,"event":event},ensure_ascii=True,
                              separators=(",",":"),allow_nan=False).encode("utf-8")
            if not 1 <= len(data) <= MAX_FRAME:
                raise ValueError()
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                def remaining():
                    left = until-time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    conn.settimeout(left)
                def receive(size):
                    out = bytearray()
                    while len(out)<size:
                        remaining()
                        chunk = conn.recv(size-len(out))
                        if not chunk:
                            raise ValueError()
                        out.extend(chunk)
                    return bytes(out)
                remaining()
                conn.connect(str(SOCKET_PATH))
                pid,uid,_ = struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                if pid <= 0 or uid != 0:
                    raise ValueError()
                remaining()
                conn.sendall(struct.pack("!I",len(data))+data)
                conn.shutdown(socket.SHUT_WR)
                size = struct.unpack("!I",receive(4))[0]
                if not 1 <= size <= MAX_FRAME:
                    raise ValueError()
                answer = json.loads(receive(size).decode("utf-8"),object_pairs_hook=unique,
                                    parse_constant=reject_constant)
                remaining()
                if conn.recv(1) or time.monotonic() >= until:
                    raise ValueError()
            if type(answer) is not dict or set(answer)!={"schema","status"} or type(answer["schema"]) is not int or answer["schema"]!=1:
                raise ValueError()
            if answer["status"]=="denied":
                raise ChannelDenied("supervisor denied")
            if answer["status"]!=EXPECTED[operation]:
                raise ValueError()
            return answer["status"]
        except (OSError,ValueError,TypeError,RuntimeError,struct.error) as error:
            if isinstance(error,ChannelDenied):
                raise
            raise StorageError("supervisor outcome uncertain; preserve") from None
