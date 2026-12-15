import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest

from publish import publish


class PublishTest(unittest.TestCase):
    def test_interruption_retry_and_public_conflict(self):
        release = {}
        created = 0
        interrupted = False

        def run(command, tag, *args, check=True):
            nonlocal created, interrupted
            if command == "view":
                if not release:
                    return CompletedProcess([], 1, "", "release not found")
                return CompletedProcess([], 0, json.dumps(release), "")
            if command == "create":
                created += 1
                release.update(tagName=tag, body="更新", isDraft=True, assets=[])
            elif command == "upload":
                if len(release["assets"]) == 2 and not interrupted:
                    interrupted = True
                    raise ConnectionError()
                path = Path(args[0])
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                release["assets"].append({"name": path.name, "digest": "sha256:" + digest})
            elif command == "edit":
                self.assertEqual(args, ("--draft=false",))
                release["isDraft"] = False
            else:
                self.fail(command)

        with TemporaryDirectory() as directory:
            base = Path(directory)
            notes = base / "notes.md"
            notes.write_text("更新", encoding="utf-8")
            paths = [base / str(i) for i in range(6)] + [base / "checksums.txt"]
            for p in paths:
                p.write_bytes(p.name.encode())
            with self.assertRaises(ConnectionError):
                publish("v1.0.0", notes, paths, run)
            self.assertTrue(release["isDraft"])
            publish("v1.0.0", notes, paths, run)
            publish("v1.0.0", notes, paths, run)
            self.assertFalse(release["isDraft"])
            self.assertEqual(len(release["assets"]), 7)
            self.assertEqual(created, 1)
            paths[0].write_bytes(b"conflict")
            with self.assertRaisesRegex(ValueError, "conflicts"):
                publish("v1.0.0", notes, paths, run)
