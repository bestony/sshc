"""Exercise the publish entry point on damaged copies of the PR snapshot."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from archives import find_homebrew_cask, process, read_checksums, verify
from test_publish import exercise_retry


def check_snapshot(source, version):
    script = Path(__file__).with_name("publish.py").resolve()
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        directory = base / "dist"
        directory.mkdir()
        for path in verify(source, version):
            shutil.copyfile(path, directory / path.name)
        src_cask = find_homebrew_cask(source)
        rel_cask = src_cask.relative_to(source)
        dst_cask = directory / rel_cask
        dst_cask.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_cask, dst_cask)
        cask_original = dst_cask.read_bytes()

        manifest = directory / "checksums.txt"
        original = manifest.read_bytes()
        first, second, *_ = sorted(directory.glob("*.spdx.json"))
        content = first.read_bytes()
        created = json.loads(content)["creationInfo"]["created"]
        def rebuild():
            process(directory, version, created)
            return verify(directory, version)
        exercise_retry(base, rebuild)
        first.write_bytes(content)
        # The conflict test changes the remote digest only.
        if manifest.read_bytes() != original:
            raise AssertionError("regeneration changed the manifest")
        # With gh absent from PATH, accidentally reaching the network boundary is observable.
        notes = base / "notes.md"
        notes.write_text("test", encoding="utf-8")

        deb_pkg = next(directory.glob("*_linux_amd64.deb"))
        deb_original = deb_pkg.read_bytes()
        rpm_pkg = next(directory.glob("*_linux_amd64.rpm"))
        rpm_original = rpm_pkg.read_bytes()
        install_sh = directory / "install.sh"
        install_sh_original = install_sh.read_bytes()
        install_ps1 = directory / "install.ps1"
        install_ps1_original = install_ps1.read_bytes()

        for case in ("missing", "invalid-json", "invalid-spdx", "swap", "duplicate", "missing-entry",
                     "changed-byte", "crlf", "bom", "missing-deb", "corrupt-deb", "missing-rpm",
                     "corrupt-rpm", "missing-cask", "incomplete-cask",
                     "missing-install-sh", "changed-install-sh", "crlf-install-sh",
                     "missing-install-ps1", "bom-install-ps1"):
            manifest.write_bytes(original)
            first.write_bytes(content)
            deb_pkg.write_bytes(deb_original)
            rpm_pkg.write_bytes(rpm_original)
            dst_cask.write_bytes(cask_original)
            install_sh.write_bytes(install_sh_original)
            install_ps1.write_bytes(install_ps1_original)
            entries = read_checksums(directory)
            if case == "missing":
                first.unlink()
            elif case == "duplicate":
                manifest.write_bytes(original + original.splitlines(keepends=True)[0])
            elif case == "missing-entry":
                manifest.write_bytes(b"".join(original.splitlines(keepends=True)[1:]))
            elif case == "missing-deb":
                deb_pkg.unlink()
            elif case == "corrupt-deb":
                broken = b"not-a-deb"
                deb_pkg.write_bytes(broken)
                entries[deb_pkg.name] = hashlib.sha256(broken).hexdigest()
                manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            elif case == "missing-rpm":
                rpm_pkg.unlink()
            elif case == "corrupt-rpm":
                broken = b"not-an-rpm"
                rpm_pkg.write_bytes(broken)
                entries[rpm_pkg.name] = hashlib.sha256(broken).hexdigest()
                manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            elif case == "missing-cask":
                dst_cask.unlink()
            elif case == "incomplete-cask":
                dst_cask.write_text('cask "sshc" do\n  binary "sshc"\nend\n', encoding="utf-8")
            elif case == "missing-install-sh":
                install_sh.unlink()
            elif case == "changed-install-sh":
                tampered = install_sh_original + b"\n# tampered\n"
                install_sh.write_bytes(tampered)
                entries["install.sh"] = hashlib.sha256(tampered).hexdigest()
                manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            elif case == "crlf-install-sh":
                crlf_sh = install_sh_original.replace(b"\n", b"\r\n")
                install_sh.write_bytes(crlf_sh)
                entries["install.sh"] = hashlib.sha256(crlf_sh).hexdigest()
                manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            elif case == "missing-install-ps1":
                install_ps1.unlink()
            elif case == "bom-install-ps1":
                bom_ps1 = b"\xef\xbb\xbf" + install_ps1_original
                install_ps1.write_bytes(bom_ps1)
                entries["install.ps1"] = hashlib.sha256(bom_ps1).hexdigest()
                manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            else:
                changed = {"invalid-json": b"{", "invalid-spdx": b"{}", "swap": second.read_bytes(),
                           "changed-byte": content + b" ", "crlf": content.replace(b"\n", b"\r\n"),
                           "bom": b"\xef\xbb\xbf" + content}[case]
                first.write_bytes(changed)
                if case in ("swap", "invalid-json", "invalid-spdx"):
                    entries[first.name] = hashlib.sha256(changed).hexdigest()
                    manifest.write_bytes("".join(f"{v}  {k}\n" for k, v in entries.items()).encode())
            # Verification runs before publish() receives the tag.
            result = subprocess.run([sys.executable, script, "v" + version, notes, directory],
                                    capture_output=True, text=True, env=dict(os.environ, PATH=str(base)))
            if result.returncode == 0 or "'gh'" in result.stderr or "invalid tag:" in result.stderr:
                raise AssertionError(f"{case}: expected local verification failure: {result.stderr}")


if __name__ == "__main__":
    check_snapshot(Path(sys.argv[1]), sys.argv[2])
