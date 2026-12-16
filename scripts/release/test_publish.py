import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest

from publish import publish


def exercise_retry(base, build):
    """Run against regenerated assets; the snapshot check supplies the real build."""
    release = {}
    creates = 0
    publications = 0
    interrupted = False

    def run(command, tag, *args, check=True):
        nonlocal creates, publications, interrupted
        if command == "view":
            if not release:
                return CompletedProcess([], 1, "", "release not found")
            return CompletedProcess([], 0, json.dumps(release), "")
        if command == "create":
            creates += 1
            release.update(tagName=tag, body="更新", isDraft=True, assets=[])
        elif command == "upload":
            if release["assets"] and release["assets"][-1]["name"].endswith(".spdx.json") and not interrupted:
                interrupted = True
                raise ConnectionError()
            path = Path(args[0])
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            release["assets"].append({"name": path.name, "digest": "sha256:" + digest})
        elif command == "edit" and args == ("--draft=false",):
            publications += 1
            release["isDraft"] = False
        else:
            raise AssertionError((command, args))

    checks = unittest.TestCase()
    notes = base / "notes.md"
    notes.write_text("更新", encoding="utf-8")
    with checks.assertRaises(ConnectionError):
        publish("v1.0.0", notes, build(), run)
    checks.assertTrue(release["isDraft"])
    checks.assertTrue(release["assets"][-1]["name"].endswith(".spdx.json"))
    paths = build()
    publish("v1.0.0", notes, paths, run)
    publish("v1.0.0", notes, build(), run)
    checks.assertFalse(release["isDraft"])
    checks.assertEqual((len(release["assets"]), creates, publications), (len(paths), 1, 1))
    next(a for a in release["assets"] if a["name"].endswith(".spdx.json"))["digest"] = "conflict"
    before = json.dumps(release)
    with checks.assertRaisesRegex(ValueError, "conflicts"):
        publish("v1.0.0", notes, paths, run)
    checks.assertEqual(json.dumps(release), before)


class PublishTest(unittest.TestCase):
    def test_interruption_retry_and_public_conflict(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)

            def build():
                paths = []
                for i in range(6):
                    archive = base / f"archive-{i}.zip"
                    paths.extend([archive, base / (archive.name + ".spdx.json")])
                for pkg in ("pkg-amd64.deb", "pkg-arm64.deb", "pkg-amd64.rpm", "pkg-arm64.rpm", "install.sh", "install.ps1"):
                    paths.append(base / pkg)
                paths.append(base / "checksums.txt")
                for path in paths:
                    path.write_bytes(path.name.encode())
                return paths

            exercise_retry(base, build)
