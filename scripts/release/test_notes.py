import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from notes import notes


class NotesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "CHANGELOG.md")

    def test_markdown_and_encodings(self):
        body = "English / 更新\n\n- Fixed\n\n```md\n## [1.2.3]\n```"
        for newline in ("\n", "\r\n"):
            for bom in (b"", b"\xef\xbb\xbf"):
                source = f"## [Unreleased]\nnext\n## [1.2.3]\n\n{body}\n\n## [1.2.2]\nold"
                data = bom + source.replace("\n", newline).encode()
                self.path.write_bytes(data)
                self.assertEqual(notes(self.path, "v1.2.3"), body)
                self.assertEqual(self.path.read_bytes(), data)

    def test_invalid_sections(self):
        for body in ("## [1.0.1]", "## [1.0.0]\n \t", "## [1.0.0]\nx\n## [1.0.0]\ny"):
            self.path.write_text(body)
            result = subprocess.run([sys.executable, Path(__file__).with_name("notes.py"),
                                     "v1.0.0", self.path], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(str(self.path), result.stderr)
            self.assertIn("v1.0.0", result.stderr)
            self.assertEqual(result.stdout, "")
