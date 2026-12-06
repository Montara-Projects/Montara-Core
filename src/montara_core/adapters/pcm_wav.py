"""Physical RIFF PCM validation for the experimental frame/MIX boundary.

No conversion, external decoder or interpretation of float as integer.
Classic RIFF/WAVE and WAVE_FORMAT_EXTENSIBLE only; reject other containers.
"""
from array import array
import math
import struct
import sys


def pcm_master_info(path, *, observe=lambda: None):
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(12)
        if len(header) != 12 or header[:4] != b"RIFF" or header[8:] != b"WAVE":
            raise ValueError("Expected RIFF WAVE")
        if struct.unpack_from("<I", header, 4)[0] + 8 != size:
            raise ValueError("RIFF size mismatch")
        fmt = data = None
        while stream.tell() < size:
            observe()
            h = stream.read(8)
            if len(h) != 8:
                raise ValueError("Truncated WAV chunk")
            kind, length = struct.unpack("<4sI", h)
            start = stream.tell()
            next_chunk = start + length + (length & 1)
            if next_chunk > size:
                raise ValueError("Truncated WAV chunk payload")
            if kind == b"fmt ":
                if fmt is not None or not 16 <= length <= 128:
                    raise ValueError("Invalid WAV format chunk")
                fmt = stream.read(length)
            elif kind == b"data":
                if data is not None:
                    raise ValueError("Multiple WAV data chunks")
                data = (start, length)
            stream.seek(next_chunk)
        if fmt is None or data is None:
            raise ValueError("Missing WAV format/data")
        tag, channels, rate, byte_rate, align, bits = struct.unpack_from("<HHIIHH", fmt)
        if tag == 0xfffe:
            if (len(fmt) < 40 or struct.unpack_from("<H", fmt, 16)[0] < 22
                    or struct.unpack_from("<H", fmt, 18)[0] != bits
                    or fmt[28:40] != bytes.fromhex("00001000800000aa00389b71")):
                raise ValueError("Unsupported extensible WAV subtype")
            tag = struct.unpack_from("<I", fmt, 24)[0]
        codec = {(1, 16): "pcm_s16le", (1, 24): "pcm_s24le", (3, 32): "pcm_f32le"}.get((tag,bits))
        width = bits // 8
        offset, length = data
        if (codec is None or channels not in (1,2) or rate != 48000
                or align != channels * width or byte_rate != rate * align
                or length <= 0 or length % align):
            raise ValueError("Unsupported PCM master format")
        stream.seek(offset)
        remaining = length
        while remaining:
            observe()
            n = min(65536 * align, remaining)
            block = stream.read(n)
            if len(block) != n:
                raise ValueError("Truncated PCM")
            if tag == 3:
                values = array("f")
                values.frombytes(block)
                if sys.byteorder != "little":
                    values.byteswap()
                if any(not math.isfinite(x) or abs(x) > 1 for x in values):
                    raise ValueError("Nonfinite or clipped float PCM")
            remaining -= n
        return dict(sample_rate=rate, channels=channels, frames=length//align,
                    sample_width=width, codec=codec)
