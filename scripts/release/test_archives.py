"""Unit tests for release completion generation and archive/deb/rpm/Homebrew verification."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

import archives
import gen_completions


def _fake_elf(arch: str) -> bytes:
    machine = 62 if arch == "amd64" else 183
    return b"\x7fELF\x02\x01" + b"\x00" * 12 + struct.pack("<H", machine) + b"\x00" * 44


def _fake_macho(arch: str) -> bytes:
    cpu = 0x01000007 if arch == "amd64" else 0x0100000c
    return struct.pack("<II", 0xfeedfacf, cpu) + b"\x00" * 56


def _fake_pe(arch: str) -> bytes:
    machine = 0x8664 if arch == "amd64" else 0xaa64
    offset = 0x40
    header = bytearray(offset + 6)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 60, offset)
    header[offset : offset + 6] = b"PE\0\0" + struct.pack("<H", machine)
    return bytes(header)


def _sample_completions() -> dict[str, bytes]:
    return {
        "completions/sshc.bash": b"# bash completion V2 for sshc\n__start_sshc() { :; }\n",
        "completions/_sshc": b"#compdef sshc\n_sshc() { :; }\n",
        "completions/sshc.fish": b"# fish completion for sshc\ncomplete -c sshc\n",
        "completions/sshc.ps1": b"Register-ArgumentCompleter -CommandName 'sshc' -ScriptBlock {}\n",
    }


def _build_deb(path: Path, files: dict[str, tuple[int, bytes]]) -> None:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        for rel, (mode, content) in files.items():
            info = tarfile.TarInfo(name="." + rel if rel.startswith("/") else "./" + rel)
            info.mode = mode
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    data_tar = tar_buf.getvalue()

    def ar_member(name: str, payload: bytes) -> bytes:
        hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{0o100644:<8o}{len(payload):<10}`\n".encode("ascii")
        pad = b"\n" if len(payload) % 2 else b""
        return hdr + payload + pad

    path.write_bytes(
        b"!<arch>\n"
        + ar_member("debian-binary", b"2.0\n")
        + ar_member("control.tar.gz", b"")
        + ar_member("data.tar.gz", data_tar)
    )


def _build_rpm(path: Path, files: dict[str, tuple[int, bytes]]) -> None:
    lead = b"\xed\xab\xee\xdb" + b"\x00" * 92
    empty_hdr = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", 0, 0)

    cpio = bytearray()

    def add_cpio(name: str, mode: int, data: bytes) -> None:
        name_bytes = name.encode("utf-8") + b"\x00"
        hdr = (
            "070701"
            f"{0:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_bytes):08x}{0:08x}"
        ).encode("ascii")
        cpio.extend(hdr)
        cpio.extend(name_bytes)
        while len(cpio) % 4:
            cpio.append(0)
        cpio.extend(data)
        while len(cpio) % 4:
            cpio.append(0)

    for rel, (mode, content) in files.items():
        add_cpio("." + rel if rel.startswith("/") else "./" + rel, stat.S_IFREG | mode, content)
    add_cpio("TRAILER!!!", 0, b"")

    payload = gzip.compress(bytes(cpio))
    path.write_bytes(lead + empty_hdr + empty_hdr + payload)


def _build_release_fixture(base: Path, version: str = "1.2.3") -> tuple[Path, Path, dict[str, bytes]]:
    dist = base / "dist"
    dist.mkdir()
    license_file = base / "LICENSE"
    license_bytes = b"GNU GENERAL PUBLIC LICENSE Version 3\n"
    license_file.write_bytes(license_bytes)
    completions = _sample_completions()

    checksums = []
    for os_name in ("linux", "darwin", "windows"):
        for arch in ("amd64", "arm64"):
            if os_name == "windows":
                name = f"sshc_{version}_{os_name}_{arch}.zip"
                archive_path = dist / name
                with zipfile.ZipFile(archive_path, "w") as zf:
                    bi = zipfile.ZipInfo("sshc.exe")
                    bi.external_attr = (stat.S_IFREG | 0o755) << 16
                    zf.writestr(bi, _fake_pe(arch))
                    li = zipfile.ZipInfo("LICENSE")
                    li.external_attr = (stat.S_IFREG | 0o644) << 16
                    zf.writestr(li, license_bytes)
                    for comp_rel, comp_bytes in completions.items():
                        ci = zipfile.ZipInfo(comp_rel)
                        ci.external_attr = (stat.S_IFREG | 0o644) << 16
                        zf.writestr(ci, comp_bytes)
            else:
                name = f"sshc_{version}_{os_name}_{arch}.tar.gz"
                archive_path = dist / name
                bin_bytes = _fake_elf(arch) if os_name == "linux" else _fake_macho(arch)
                with tarfile.open(archive_path, "w:gz") as tf:
                    for item_name, mode, data in [
                        ("sshc", 0o755, bin_bytes),
                        ("LICENSE", 0o644, license_bytes),
                        *[(k, 0o644, v) for k, v in completions.items()],
                    ]:
                        ti = tarfile.TarInfo(name=item_name)
                        ti.mode = mode
                        ti.size = len(data)
                        tf.addfile(ti, io.BytesIO(data))
            checksums.append((hashlib.sha256(archive_path.read_bytes()).hexdigest(), name))

    for arch in ("amd64", "arm64"):
        deb_name = f"sshc_{version}_linux_{arch}.deb"
        deb_path = dist / deb_name
        _build_deb(
            deb_path,
            {
                "/usr/bin/sshc": (0o755, _fake_elf(arch)),
                "/usr/share/doc/sshc/LICENSE": (0o644, license_bytes),
                "/usr/share/bash-completion/completions/sshc": (0o644, completions["completions/sshc.bash"]),
                "/usr/share/zsh/vendor-completions/_sshc": (0o644, completions["completions/_sshc"]),
                "/usr/share/fish/vendor_completions.d/sshc.fish": (0o644, completions["completions/sshc.fish"]),
            },
        )
        checksums.append((hashlib.sha256(deb_path.read_bytes()).hexdigest(), deb_name))

        rpm_name = f"sshc_{version}_linux_{arch}.rpm"
        rpm_path = dist / rpm_name
        _build_rpm(
            rpm_path,
            {
                "/usr/bin/sshc": (0o755, _fake_elf(arch)),
                "/usr/share/licenses/sshc/LICENSE": (0o644, license_bytes),
                "/usr/share/bash-completion/completions/sshc": (0o644, completions["completions/sshc.bash"]),
                "/usr/share/zsh/site-functions/_sshc": (0o644, completions["completions/_sshc"]),
                "/usr/share/fish/vendor_completions.d/sshc.fish": (0o644, completions["completions/sshc.fish"]),
            },
        )
        checksums.append((hashlib.sha256(rpm_path.read_bytes()).hexdigest(), rpm_name))

    cask_dir = dist / "homebrew" / "Casks"
    cask_dir.mkdir(parents=True)
    (cask_dir / "sshc.rb").write_text(
        'cask "sshc" do\n'
        '  version "1.2.3"\n'
        '  binary "sshc"\n'
        '  bash_completion "completions/sshc.bash"\n'
        '  zsh_completion "completions/_sshc"\n'
        '  fish_completion "completions/sshc.fish"\n'
        'end\n',
        encoding="utf-8",
    )

    install_dir = base / "scripts" / "install"
    install_dir.mkdir(parents=True)
    (install_dir / "install.sh").write_bytes(
        b'#!/bin/sh\nmain() {\n  :\n}\nmain "$@"\n'
    )
    (install_dir / "install.ps1").write_bytes(
        b"function Invoke-SshcInstaller {\n  param($RawArgs, $ScriptPath)\n}\n"
        b"Invoke-SshcInstaller -RawArgs $args -ScriptPath $PSCommandPath\n"
    )

    (dist / "checksums.txt").write_bytes(
        "".join(f"{digest}  {name}\n" for digest, name in checksums).encode("utf-8")
    )
    return dist, license_file, completions


class ReleasePackagingTest(unittest.TestCase):
    def test_gen_completions_real_binary(self):
        repo_root = Path(__file__).resolve().parents[2]
        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "completions"
            written = gen_completions.generate(out_dir, repo_root=repo_root)
            self.assertEqual(
                [p.name for p in written],
                ["sshc.bash", "_sshc", "sshc.fish", "sshc.ps1"],
            )
            for (shell, filename, marker), path in zip(gen_completions.SHELL_OUTPUTS, written):
                raw = path.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), shell)
                self.assertNotIn(b"\r", raw, shell)
                self.assertNotIn(b"\x1b", raw, shell)
                self.assertIn(marker, raw.decode("utf-8"), shell)

    def test_verify_full_release_set_and_negative_cases(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dist, license_file, completions = _build_release_fixture(base)

            def fake_doc(archive, digest, version, binary, created):
                return f'{{"archive":"{archive}","sha256":"{digest}"}}\n'.encode("utf-8")

            with patch.object(archives.sbom, "document", side_effect=fake_doc), patch.object(
                archives.sbom, "validate", return_value=None
            ):
                assets = archives.process(dist, "1.2.3", created="2026-12-16T00:00:00Z", license_path=license_file)
                self.assertEqual(len(assets), 19)
                verified = archives.verify(dist, "1.2.3", license_path=license_file)
                self.assertEqual(len(verified), 19)
                self.assertEqual(len(archives.read_checksums(dist)), 18)

                # Missing install.sh or install.ps1 must fail.
                sh_path = dist / "install.sh"
                sh_backup = sh_path.read_bytes()
                ps1_path = dist / "install.ps1"
                ps1_backup = ps1_path.read_bytes()
                manifest_saved = (dist / "checksums.txt").read_bytes()

                sh_path.unlink()
                with self.assertRaisesRegex(ValueError, "missing release install script: install.sh"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                sh_path.write_bytes(sh_backup)

                # CRLF in install.sh must fail.
                crlf_sh = sh_backup.replace(b"\n", b"\r\n")
                sh_path.write_bytes(crlf_sh)
                entries = archives.read_checksums(dist)
                entries["install.sh"] = hashlib.sha256(crlf_sh).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaisesRegex(ValueError, "CR/CRLF: install.sh"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                sh_path.write_bytes(sh_backup)
                (dist / "checksums.txt").write_bytes(manifest_saved)

                # BOM in install.ps1 must fail.
                bom_ps1 = b"\xef\xbb\xbf" + ps1_backup
                ps1_path.write_bytes(bom_ps1)
                entries = archives.read_checksums(dist)
                entries["install.ps1"] = hashlib.sha256(bom_ps1).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaisesRegex(ValueError, "UTF-8 BOM: install.ps1"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                ps1_path.write_bytes(ps1_backup)
                (dist / "checksums.txt").write_bytes(manifest_saved)

                # Tampered install.ps1 diverging from source must fail even if checksum updated.
                tampered_ps1 = b"# tampered\n" + ps1_backup
                ps1_path.write_bytes(tampered_ps1)
                entries = archives.read_checksums(dist)
                entries["install.ps1"] = hashlib.sha256(tampered_ps1).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaisesRegex(ValueError, "differs from source: install.ps1"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                ps1_path.write_bytes(ps1_backup)
                (dist / "checksums.txt").write_bytes(manifest_saved)

                # Missing fish completion in deb must fail.
                deb_path = dist / "sshc_1.2.3_linux_amd64.deb"
                deb_backup = deb_path.read_bytes()
                manifest_backup = (dist / "checksums.txt").read_bytes()
                _build_deb(
                    deb_path,
                    {
                        "/usr/bin/sshc": (0o755, _fake_elf("amd64")),
                        "/usr/share/doc/sshc/LICENSE": (0o644, license_file.read_bytes()),
                        "/usr/share/bash-completion/completions/sshc": (0o644, completions["completions/sshc.bash"]),
                        "/usr/share/zsh/vendor-completions/_sshc": (0o644, completions["completions/_sshc"]),
                    },
                )
                entries = archives.read_checksums(dist)
                entries[deb_path.name] = hashlib.sha256(deb_path.read_bytes()).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaisesRegex(ValueError, "missing completion .*sshc.fish"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                deb_path.write_bytes(deb_backup)
                (dist / "checksums.txt").write_bytes(manifest_backup)

                # Wrong zsh path in rpm (vendor-completions instead of site-functions) must fail.
                rpm_path = dist / "sshc_1.2.3_linux_arm64.rpm"
                rpm_backup = rpm_path.read_bytes()
                _build_rpm(
                    rpm_path,
                    {
                        "/usr/bin/sshc": (0o755, _fake_elf("arm64")),
                        "/usr/share/licenses/sshc/LICENSE": (0o644, license_file.read_bytes()),
                        "/usr/share/bash-completion/completions/sshc": (0o644, completions["completions/sshc.bash"]),
                        "/usr/share/zsh/vendor-completions/_sshc": (0o644, completions["completions/_sshc"]),
                        "/usr/share/fish/vendor_completions.d/sshc.fish": (0o644, completions["completions/sshc.fish"]),
                    },
                )
                entries = archives.read_checksums(dist)
                entries[rpm_path.name] = hashlib.sha256(rpm_path.read_bytes()).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaisesRegex(ValueError, "site-functions/_sshc"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                rpm_path.write_bytes(rpm_backup)
                (dist / "checksums.txt").write_bytes(manifest_backup)

                # Incomplete Homebrew cask missing fish_completion must fail.
                cask_path = dist / "homebrew" / "Casks" / "sshc.rb"
                cask_backup = cask_path.read_bytes()
                cask_path.write_text(
                    'cask "sshc" do\n'
                    '  binary "sshc"\n'
                    '  bash_completion "completions/sshc.bash"\n'
                    '  zsh_completion "completions/_sshc"\n'
                    'end\n',
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(ValueError, "fish_completion"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                cask_path.write_bytes(cask_backup)

                # Missing Homebrew cask must fail.
                cask_path.unlink()
                with self.assertRaisesRegex(ValueError, "Homebrew cask"):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                cask_path.write_bytes(cask_backup)

                # Missing completion file inside binary archive must fail.
                tar_path = dist / "sshc_1.2.3_linux_amd64.tar.gz"
                tar_backup = tar_path.read_bytes()
                with tarfile.open(tar_path, "w:gz") as tf:
                    for item_name, mode, data in [
                        ("sshc", 0o755, _fake_elf("amd64")),
                        ("LICENSE", 0o644, license_file.read_bytes()),
                        ("completions/sshc.bash", 0o644, completions["completions/sshc.bash"]),
                        ("completions/_sshc", 0o644, completions["completions/_sshc"]),
                        ("completions/sshc.ps1", 0o644, completions["completions/sshc.ps1"]),
                    ]:
                        ti = tarfile.TarInfo(name=item_name)
                        ti.mode = mode
                        ti.size = len(data)
                        tf.addfile(ti, io.BytesIO(data))
                entries = archives.read_checksums(dist)
                entries[tar_path.name] = hashlib.sha256(tar_path.read_bytes()).hexdigest()
                (dist / "checksums.txt").write_bytes(
                    "".join(f"{v}  {k}\n" for k, v in entries.items()).encode("utf-8")
                )
                with self.assertRaises(KeyError):
                    archives.verify(dist, "1.2.3", license_path=license_file)
                tar_path.write_bytes(tar_backup)
                (dist / "checksums.txt").write_bytes(manifest_backup)


if __name__ == "__main__":
    unittest.main()
