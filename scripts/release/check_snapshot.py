"""Exercise the publish entry point on damaged copies of the PR snapshot."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from archives import process, read_checksums, verify
from test_publish import exercise_retry


def check_snapshot(source, version):
    script = Path(__file__).with_name("publish.py").resolve()
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        directory = base / "dist"
        directory.mkdir()
        for path in verify(source, version):
            shutil.copyfile(path, directory / path.name)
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
        for case in ("missing", "invalid-json", "invalid-spdx", "swap", "duplicate", "missing-entry",
                     "changed-byte", "crlf", "bom"):
            manifest.write_bytes(original)
            first.write_bytes(content)
            entries = read_checksums(directory)
            if case == "missing":
                first.unlink()
            elif case == "duplicate":
                manifest.write_bytes(original + original.splitlines(keepends=True)[0])
            elif case == "missing-entry":
                manifest.write_bytes(b"".join(original.splitlines(keepends=True)[1:]))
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
