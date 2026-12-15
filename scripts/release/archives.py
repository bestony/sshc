"""Validate the complete download set, including each binary's target header."""

import argparse
import hashlib
import os
import subprocess
from datetime import datetime, timezone
import stat
import struct
import tarfile
import zipfile
from pathlib import Path
from tempfile import NamedTemporaryFile

import sbom


def read_checksums(directory):
    entries = {}
    for line in (directory / "checksums.txt").read_text().splitlines():
        digest, name = line.split()
        if name in entries:
            raise ValueError(f"duplicate checksum: {name}")
        entries[name] = digest
    return entries


def archives(directory, version):
    license_text = Path("LICENSE").read_bytes()
    for os_name in ("linux", "darwin", "windows"):
        for arch in ("amd64", "arm64"):
            windows = os_name == "windows"
            ext = "zip" if windows else "tar.gz"
            name = f"sshc_{version}_{os_name}_{arch}.{ext}"
            path = directory / name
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
                    data = archive.extractfile(member).read()
                    license_data = archive.extractfile("LICENSE").read()
                if os_name == "linux":
                    machine = 62 if arch == "amd64" else 183
                    valid = data.startswith(b"\x7fELF\x02\x01") and data[18:20] == struct.pack("<H", machine)
                else:
                    machine = 0x01000007 if arch == "amd64" else 0x0100000c
                    valid = data.startswith(struct.pack("<II", 0xfeedfacf, machine))
            if not valid or license_data != license_text:
                raise ValueError(f"wrong binary target or license: {name}")
            yield path, data


def process(directory, version, created=None):
    entries = read_checksums(directory)
    original = {}
    complete = {}
    documents = {}
    for path, binary in archives(directory, version):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if entries.get(path.name) != digest:
            raise ValueError(f"checksum mismatch: {path.name}")
        original[path.name] = complete[path.name] = digest
        sidecar = path.with_name(path.name + ".spdx.json")
        if created is not None:
            content = sbom.document(path.name, digest, version, binary, created)
            documents[sidecar] = content
        else:
            content = sidecar.read_bytes()
        complete[sidecar.name] = hashlib.sha256(content).hexdigest()
        if created is None:
            if entries.get(sidecar.name) != complete[sidecar.name]:
                raise ValueError(f"checksum mismatch: {sidecar.name}")
            sbom.validate(sidecar, path.name, digest)

    if created is not None and entries in (original, complete):
        for path, content in documents.items():
            path.write_bytes(content)
        with NamedTemporaryFile(dir=directory, delete=False) as temp:
            for name, digest in complete.items():
                temp.write(f"{digest}  {name}\n".encode("utf-8"))
        os.replace(temp.name, directory / "checksums.txt")
    elif entries != complete:
        raise ValueError("unexpected entries in checksums.txt")
    return [directory / name for name in [*complete, "checksums.txt"]]


def verify(directory, version):
    return process(directory, version)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    created = None
    if args.generate:
        timestamp = subprocess.check_output(["git", "show", "-s", "--format=%ct", "HEAD"])
        created = datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    process(args.directory, args.version, created)
