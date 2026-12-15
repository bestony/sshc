"""Validate the complete download set, including each binary's target header."""

import hashlib
import stat
import struct
import sys
import tarfile
import zipfile
from pathlib import Path


def verify(directory, version):
    entries = {}
    for line in (directory / "checksums.txt").read_text().splitlines():
        digest, name = line.split()
        if name in entries:
            raise ValueError(f"duplicate checksum: {name}")
        entries[name] = digest
    expected = []
    license_text = Path("LICENSE").read_bytes()
    for os_name in ("linux", "darwin", "windows"):
        for arch in ("amd64", "arm64"):
            windows = os_name == "windows"
            ext = "zip" if windows else "tar.gz"
            name = f"sshc_{version}_{os_name}_{arch}.{ext}"
            path = directory / name
            expected.append(name)
            if entries.get(name) != hashlib.sha256(path.read_bytes()).hexdigest():
                raise ValueError(f"checksum mismatch: {name}")
            if windows:
                with zipfile.ZipFile(path) as archive:
                    info = archive.getinfo("sshc.exe")
                    if not stat.S_ISREG(info.external_attr >> 16):
                        raise ValueError(f"expected regular sshc.exe in {name}")
                    data = archive.read(info)
                    license_data = archive.read("LICENSE")
                offset = struct.unpack_from("<I", data, 60)[0]
                machine = 0x8664 if arch == "amd64" else 0xaa64
                valid = (data.startswith(b"MZ") and
                         data[offset:offset + 6] == b"PE\0\0" + struct.pack("<H", machine))
            else:
                with tarfile.open(path) as archive:
                    member = archive.getmember("sshc")
                    if not member.isfile() or not member.mode & 0o111:
                        raise ValueError(f"expected executable sshc in {name}")
                    data = archive.extractfile(member).read(32)
                    license_data = archive.extractfile("LICENSE").read()
                if os_name == "linux":
                    machine = 62 if arch == "amd64" else 183
                    valid = data.startswith(b"\x7fELF\x02\x01") and data[18:20] == struct.pack("<H", machine)
                else:
                    machine = 0x01000007 if arch == "amd64" else 0x0100000c
                    valid = data.startswith(struct.pack("<II", 0xfeedfacf, machine))
            if not valid or license_data != license_text:
                raise ValueError(f"wrong binary target or license: {name}")
    if set(entries) != set(expected):
        raise ValueError("unexpected files in checksums.txt")
    return [directory / name for name in [*expected, "checksums.txt"]]


if __name__ == "__main__":
    verify(Path(sys.argv[1]), sys.argv[2])
