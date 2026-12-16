"""Validate the complete download set, including binaries, completions, deb/rpm packages, and Homebrew cask."""

import argparse
import gzip
import hashlib
import io
import lzma
import os
import stat
import struct
import subprocess
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import sbom

ARCHIVE_COMPLETIONS = (
    ("completions/sshc.bash", "bash completion V2 for sshc"),
    ("completions/_sshc", "#compdef sshc"),
    ("completions/sshc.fish", "# fish completion for sshc"),
    ("completions/sshc.ps1", "Register-ArgumentCompleter -CommandName 'sshc'"),
)

LINUX_PACKAGE_SPECS = {
    "deb": {
        "license": "/usr/share/doc/sshc/LICENSE",
        "completions": {
            "/usr/share/bash-completion/completions/sshc": "completions/sshc.bash",
            "/usr/share/zsh/vendor-completions/_sshc": "completions/_sshc",
            "/usr/share/fish/vendor_completions.d/sshc.fish": "completions/sshc.fish",
        },
    },
    "rpm": {
        "license": "/usr/share/licenses/sshc/LICENSE",
        "completions": {
            "/usr/share/bash-completion/completions/sshc": "completions/sshc.bash",
            "/usr/share/zsh/site-functions/_sshc": "completions/_sshc",
            "/usr/share/fish/vendor_completions.d/sshc.fish": "completions/sshc.fish",
        },
    },
}

HOMEBREW_CASK_REQUIRED_LINES = (
    'binary "sshc"',
    'bash_completion "completions/sshc.bash"',
    'zsh_completion "completions/_sshc"',
    'fish_completion "completions/sshc.fish"',
)

INSTALL_SCRIPTS = (
    ("install.sh", True, '#!/bin/sh\n', 'main "$@"'),
    ("install.ps1", False, 'function Invoke-SshcInstaller', 'Invoke-SshcInstaller -RawArgs $args -ScriptPath $PSCommandPath'),
)


def read_checksums(directory):
    entries = {}
    for line in (directory / "checksums.txt").read_text().splitlines():
        digest, name = line.split()
        if name in entries:
            raise ValueError(f"duplicate checksum: {name}")
        entries[name] = digest
    return entries


def _validate_elf(data, arch):
    machine = 62 if arch == "amd64" else 183
    return data.startswith(b"\x7fELF\x02\x01") and data[18:20] == struct.pack("<H", machine)


def _validate_completion_bytes(label, data, marker):
    if not data:
        raise ValueError(f"empty completion script: {label}")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"completion script has UTF-8 BOM: {label}")
    if b"\r" in data:
        raise ValueError(f"completion script uses CR/CRLF: {label}")
    if b"\x1b" in data:
        raise ValueError(f"completion script contains ANSI escapes: {label}")
    text = data.decode("utf-8")
    if marker not in text:
        raise ValueError(f"completion script missing marker {marker!r}: {label}")


def _validate_install_script(name, data, require_lf, required_header, required_footer):
    if not data:
        raise ValueError(f"empty install script: {name}")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"install script has UTF-8 BOM: {name}")
    if require_lf and b"\r" in data:
        raise ValueError(f"install script uses CR/CRLF: {name}")
    text = data.decode("utf-8")
    if required_header not in text:
        raise ValueError(f"install script missing expected header {required_header!r}: {name}")
    non_empty = [line.strip() for line in text.splitlines() if line.strip()]
    if not non_empty or non_empty[-1] != required_footer:
        raise ValueError(f"install script last executable line must be {required_footer!r}: {name}")


def _normalize_pkg_path(raw):
    cleaned = raw.lstrip(".")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


def read_deb_entries(path):
    raw = path.read_bytes()
    if not raw.startswith(b"!<arch>\n"):
        raise ValueError(f"invalid deb ar header: {path.name}")
    pos = 8
    data_tar = None
    while pos < len(raw):
        if pos + 60 > len(raw):
            raise ValueError(f"truncated deb ar member header: {path.name}")
        hdr = raw[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise ValueError(f"corrupt deb ar header trailer: {path.name}")
        name = hdr[0:16].decode("ascii").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        payload = raw[pos : pos + size]
        if len(payload) != size:
            raise ValueError(f"truncated deb ar member payload: {path.name}")
        pos += size + (size % 2)
        if name.startswith("data.tar"):
            data_tar = payload
            break
    if data_tar is None:
        raise ValueError(f"deb missing data.tar archive: {path.name}")

    entries = {}
    with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:*") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            entries[_normalize_pkg_path(member.name)] = (
                member.mode & 0o7777,
                archive.extractfile(member).read(),
            )
    return entries


def read_rpm_entries(path):
    raw = path.read_bytes()
    if len(raw) < 96 or not raw.startswith(b"\xed\xab\xee\xdb"):
        raise ValueError(f"invalid rpm lead: {path.name}")
    pos = 96
    for idx in range(2):
        if pos + 16 > len(raw) or raw[pos : pos + 8] != b"\x8e\xad\xe8\x01\x00\x00\x00\x00":
            raise ValueError(f"invalid rpm header #{idx}: {path.name}")
        nindex, hsize = struct.unpack(">II", raw[pos + 8 : pos + 16])
        pos += 16 + nindex * 16 + hsize
        if idx == 0 and pos % 8:
            pos += 8 - (pos % 8)

    payload = raw[pos:]
    if payload.startswith(b"\x1f\x8b"):
        cpio = gzip.decompress(payload)
    elif payload.startswith(b"\xfd7zXZ\x00"):
        cpio = lzma.decompress(payload)
    elif payload.startswith((b"070701", b"070702")):
        cpio = payload
    else:
        raise ValueError(f"unsupported rpm payload compression: {path.name}")

    entries = {}
    off = 0
    while off < len(cpio):
        if off + 110 > len(cpio):
            raise ValueError(f"truncated rpm cpio header: {path.name}")
        magic = cpio[off : off + 6]
        if magic not in (b"070701", b"070702"):
            raise ValueError(f"invalid rpm cpio magic {magic!r}: {path.name}")
        mode = int(cpio[off + 14 : off + 22], 16)
        filesize = int(cpio[off + 54 : off + 62], 16)
        namesize = int(cpio[off + 94 : off + 102], 16)
        name_start = off + 110
        name_end = name_start + namesize
        if name_end > len(cpio):
            raise ValueError(f"truncated rpm cpio name: {path.name}")
        name = cpio[name_start:name_end].rstrip(b"\x00").decode("utf-8")
        data_off = ((name_end + 3) // 4) * 4
        data_end = data_off + filesize
        if data_end > len(cpio):
            raise ValueError(f"truncated rpm cpio data: {path.name}")
        if name == "TRAILER!!!":
            break
        if stat.S_ISREG(mode):
            entries[_normalize_pkg_path(name)] = (mode & 0o7777, cpio[data_off:data_end])
        off = ((data_end + 3) // 4) * 4
    else:
        raise ValueError(f"rpm cpio missing TRAILER!!!: {path.name}")
    return entries


def find_homebrew_cask(directory):
    candidates = [
        directory / "homebrew" / "Casks" / "sshc.rb",
        directory / "homebrew" / "sshc.rb",
        directory / "Casks" / "sshc.rb",
    ]
    found = [p for p in candidates if p.is_file()]
    if not found:
        found = sorted(p for p in directory.rglob("sshc.rb") if p.is_file())
    if len(found) != 1:
        raise ValueError(f"expected exactly one Homebrew cask sshc.rb under {directory}, found {len(found)}")
    return found[0]


def verify_homebrew_cask(directory):
    cask_path = find_homebrew_cask(directory)
    raw = cask_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"Homebrew cask contains UTF-8 BOM: {cask_path}")
    text = raw.decode("utf-8")
    for required in HOMEBREW_CASK_REQUIRED_LINES:
        if required not in text:
            raise ValueError(f"Homebrew cask {cask_path.name} missing required stanza: {required}")
    return cask_path


def archives(directory, version, license_path=Path("LICENSE")):
    license_text = Path(license_path).read_bytes()
    reference_completions = None
    for os_name in ("linux", "darwin", "windows"):
        for arch in ("amd64", "arm64"):
            windows = os_name == "windows"
            ext = "zip" if windows else "tar.gz"
            name = f"sshc_{version}_{os_name}_{arch}.{ext}"
            path = directory / name
            archive_completions = {}
            if windows:
                with zipfile.ZipFile(path) as archive:
                    info = archive.getinfo("sshc.exe")
                    if not stat.S_ISREG(info.external_attr >> 16):
                        raise ValueError(f"expected regular sshc.exe in {name}")
                    data = archive.read(info)
                    license_data = archive.read("LICENSE")
                    for comp_rel, marker in ARCHIVE_COMPLETIONS:
                        comp_info = archive.getinfo(comp_rel)
                        if not stat.S_ISREG(comp_info.external_attr >> 16):
                            raise ValueError(f"expected regular {comp_rel} in {name}")
                        comp_data = archive.read(comp_info)
                        _validate_completion_bytes(f"{name}:{comp_rel}", comp_data, marker)
                        archive_completions[comp_rel] = comp_data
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
                    for comp_rel, marker in ARCHIVE_COMPLETIONS:
                        comp_member = archive.getmember(comp_rel)
                        if not comp_member.isfile():
                            raise ValueError(f"expected regular {comp_rel} in {name}")
                        comp_data = archive.extractfile(comp_member).read()
                        _validate_completion_bytes(f"{name}:{comp_rel}", comp_data, marker)
                        archive_completions[comp_rel] = comp_data
                if os_name == "linux":
                    valid = _validate_elf(data, arch)
                else:
                    machine = 0x01000007 if arch == "amd64" else 0x0100000c
                    valid = data.startswith(struct.pack("<II", 0xfeedfacf, machine))
            if not valid or license_data != license_text:
                raise ValueError(f"wrong binary target or license: {name}")
            if reference_completions is None:
                reference_completions = archive_completions
            elif archive_completions != reference_completions:
                raise ValueError(f"completion scripts differ across archives: {name}")
            yield path, data, reference_completions


def verify_linux_packages(directory, version, license_text, expected_completions):
    digests = {}
    for fmt, spec in LINUX_PACKAGE_SPECS.items():
        reader = read_deb_entries if fmt == "deb" else read_rpm_entries
        for arch in ("amd64", "arm64"):
            name = f"sshc_{version}_linux_{arch}.{fmt}"
            path = directory / name
            if not path.is_file():
                raise ValueError(f"missing Linux package: {name}")
            entries = reader(path)
            if "/usr/bin/sshc" not in entries:
                raise ValueError(f"missing /usr/bin/sshc in {name}")
            bin_mode, bin_data = entries["/usr/bin/sshc"]
            if not (bin_mode & 0o111) or not _validate_elf(bin_data, arch):
                raise ValueError(f"wrong binary mode or ELF target in {name}")

            lic_path = spec["license"]
            if lic_path not in entries or entries[lic_path][1] != license_text:
                raise ValueError(f"missing or wrong license {lic_path} in {name}")

            for pkg_comp_path, archive_comp_key in spec["completions"].items():
                if pkg_comp_path not in entries:
                    raise ValueError(f"missing completion {pkg_comp_path} in {name}")
                comp_mode, comp_data = entries[pkg_comp_path]
                if (comp_mode & 0o444) != 0o444:
                    raise ValueError(f"unexpected completion mode {oct(comp_mode)} for {pkg_comp_path} in {name}")
                if comp_data != expected_completions[archive_comp_key]:
                    raise ValueError(f"completion content mismatch for {pkg_comp_path} in {name}")

            digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def process(directory, version, created=None, license_path=Path("LICENSE"), install_dir=None):
    entries = read_checksums(directory)
    license_file = Path(license_path)
    license_text = license_file.read_bytes()
    if install_dir is None:
        install_dir = license_file.resolve().parent / "scripts" / "install"
    else:
        install_dir = Path(install_dir)
    original = {}
    complete = {}
    documents = {}
    expected_completions = None

    for path, binary, comp_map in archives(directory, version, license_path=license_file):
        expected_completions = comp_map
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

    pkg_digests = verify_linux_packages(directory, version, license_text, expected_completions)
    for name, digest in pkg_digests.items():
        if entries.get(name) != digest:
            raise ValueError(f"checksum mismatch: {name}")
        original[name] = complete[name] = digest

    for script_name, require_lf, req_header, req_footer in INSTALL_SCRIPTS:
        src_path = install_dir / script_name
        if not src_path.is_file():
            raise ValueError(f"missing source install script: {src_path}")
        src_bytes = src_path.read_bytes()
        _validate_install_script(script_name, src_bytes, require_lf, req_header, req_footer)
        dist_script = directory / script_name
        if created is not None:
            content = src_bytes
            documents[dist_script] = content
        else:
            if not dist_script.is_file():
                raise ValueError(f"missing release install script: {script_name}")
            content = dist_script.read_bytes()
            _validate_install_script(script_name, content, require_lf, req_header, req_footer)
            if content != src_bytes:
                raise ValueError(f"release install script differs from source: {script_name}")
        digest = hashlib.sha256(content).hexdigest()
        complete[script_name] = digest
        if created is None and entries.get(script_name) != digest:
            raise ValueError(f"checksum mismatch: {script_name}")

    verify_homebrew_cask(directory)

    if created is not None and entries in (original, complete):
        for path, content in documents.items():
            path.write_bytes(content)
            if path.name == "install.sh":
                os.chmod(path, 0o755)
        with NamedTemporaryFile(dir=directory, delete=False) as temp:
            for name, digest in complete.items():
                temp.write(f"{digest}  {name}\n".encode("utf-8"))
        os.replace(temp.name, directory / "checksums.txt")
    elif entries != complete:
        raise ValueError("unexpected entries in checksums.txt")
    return [directory / name for name in [*complete, "checksums.txt"]]


def verify(directory, version, license_path=Path("LICENSE"), install_dir=None):
    return process(directory, version, license_path=license_path, install_dir=install_dir)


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
