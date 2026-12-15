import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from sbom import document, validate


class BuildInfoTest(unittest.TestCase):
    def test_platform_modules_and_versioned_replacement(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "go.mod").write_text("""module example.org/app
go 1.24
require example.org/feature v1.0.0
replace example.org/feature v1.0.0 => example.org/fork v1.2.3
""")
            vendor = base / "vendor"
            feature = vendor / "example.org/feature"
            feature.mkdir(parents=True)
            (feature / "feature.go").write_text("package feature\n")
            (vendor / "modules.txt").write_text("""# example.org/feature v1.0.0 => example.org/fork v1.2.3
## explicit; go 1.24
example.org/feature
""")
            (base / "main.go").write_text("package main\nfunc main() {}\n")
            (base / "feature_windows.go").write_text('package main\nimport _ "example.org/feature"\n')
            for target in ("windows", "linux"):
                executable = base / "binary"
                subprocess.run(["go", "build", "-mod=vendor", "-o", executable, "."], cwd=base,
                               env=dict(os.environ, GOOS=target, GOARCH="amd64", CGO_ENABLED="0",
                                        GOWORK="off"), check=True)
                name = f"fixture-{target}.zip"
                binary = executable.read_bytes()
                digest = hashlib.sha256(b"synthetic archive").hexdigest()
                args = (name, digest, "1.0.0", binary, "2026-01-01T00:00:00Z")
                data = document(*args)
                self.assertEqual(data, document(*args))
                path = base / (name + ".spdx.json")
                path.write_bytes(data)
                validate(path, name, digest)
                doc = json.loads(data)
                deps = doc["packages"][1:]
                expected = [("example.org/fork", "v1.2.3")] if target == "windows" else []
                self.assertEqual([(p["name"], p["versionInfo"]) for p in deps], expected)
                self.assertEqual(doc["relationships"], [
                    {"spdxElementId": "SPDXRef-Archive", "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": p["SPDXID"]} for p in deps])
