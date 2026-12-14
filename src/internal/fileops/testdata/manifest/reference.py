"""Independent, deterministic archive vectors. Requires Python and Rust b3sum."""
import io
import stat
import struct
import subprocess
import zipfile
from pathlib import Path


def digest(data):
    raw = subprocess.run(["b3sum"], input=data, capture_output=True, check=True)
    return bytes.fromhex(raw.stdout.split()[0].decode("ascii"))


def encode(codec, *, subset=False, wrong_body=False, wrong_plan=False, nanos=123456789):
    items = {"docs": None, "docs/empty": None, "docs/β.txt": b"abc", "zero": b""}
    metadata = bytearray()
    records = bytearray()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, value in items.items():
            body = value or b""
            directory = value is None
            raw = name.encode()
            entry = struct.pack("<BBHQqI", 2 if directory else 1, 1, len(raw),
                                len(body), 981173107, nanos) + raw
            metadata.extend(entry)
            records.extend(entry)
            records.extend(bytes(32) if directory else digest(body))
            header = zipfile.ZipInfo(name + ("/" if directory else ""), (2001, 2, 3, 4, 5, 7))
            header.create_system = 3
            mode = (stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600)
            header.external_attr = (mode << 16) | (16 if directory else 0)
            header.extra = struct.pack("<HHBI", 0x5455, 5, 1, 981173107)
            header.compress_type = zipfile.ZIP_STORED if directory else codec
            # A legal archive with a different body and matching ZIP CRC.
            archive.writestr(header, b"xyz" if wrong_body and body else body)
    prefix = struct.pack("<8sBBBBIQ", b"PCNGAR31", 1, 1, int(codec != 0), int(subset), 4, 3)
    if wrong_plan:
        metadata[24] ^= 1
    head = prefix + digest(b"PCNG 3.1 plan\0" + prefix + metadata)
    tail = struct.pack("<8sQQ", b"PCNGEND1", len(buf.getvalue()), len(records))
    return head + buf.getvalue() + records + tail + digest(b"PCNG 3.1 registry\0" + head + records + tail)


if __name__ == "__main__":
    for filename, contents in {
        "store.bin": encode(zipfile.ZIP_STORED),
        "deflate.bin": encode(zipfile.ZIP_DEFLATED, subset=True),
        "different-body.bin": encode(zipfile.ZIP_STORED, wrong_body=True),
        "different-plan.bin": encode(zipfile.ZIP_STORED, wrong_plan=True),
        "platform-store.bin": encode(zipfile.ZIP_STORED, nanos=123456000),
        "platform-deflate.bin": encode(zipfile.ZIP_DEFLATED, subset=True, nanos=123456000),
    }.items():
        Path(__file__).with_name(filename).write_bytes(contents)
