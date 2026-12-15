"""Report and check the third-party Go licenses shipped with sshc."""

import csv
import io
import subprocess
import sys

ALLOWED = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MIT"}

# Module ownership also distinguishes nested modules from the application's packages.
packages = subprocess.check_output(
    ["go", "list", "-deps", "-f",
     "{{if .Module}}{{if not .Module.Main}}{{.ImportPath}}{{end}}{{end}}",
     "./cmd/sshc"],
    text=True,
).split()
if sys.platform == "win32":
    ALLOWED.discard("BSD-3-Clause")

if not packages:
    print("No third-party Go packages.")
    sys.exit(0)

report = subprocess.check_output(["go-licenses", "report", *packages], text=True)
if not report.strip():
    sys.exit("go-licenses returned an empty report for third-party packages")

print(report, end="")
failed = False
for library, url, license_name in csv.reader(io.StringIO(report)):
    if license_name not in ALLOWED:
        print(f"{library}: license {license_name!r} requires review", file=sys.stderr)
        failed = True
sys.exit(int(failed))
