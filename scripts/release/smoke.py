"""Run help from the native archive without ssh on PATH."""

import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

system = {"win32": "windows", "linux": "linux", "darwin": "darwin"}[sys.platform]
arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64",
        "aarch64": "arm64"}[platform.machine().lower()]
archive, = Path("dist").glob(f"sshc_*_{system}_{arch}.*")
with tempfile.TemporaryDirectory() as tmp:
    if system == "windows":
        with zipfile.ZipFile(archive) as package:
            binary = Path(package.extract("sshc.exe", tmp))
    else:
        with tarfile.open(archive) as package:
            package.extract("sshc", tmp, filter="data")
        binary = Path(tmp, "sshc")
    env = dict(os.environ, PATH="", HOME=tmp, USERPROFILE=tmp)
    for lang, usage in (("en", "Usage"), ("zh-CN", "用法")):
        args = [binary, "--help", "--lang", lang]
        output = subprocess.check_output(args, env=env).decode("utf-8")
        if usage not in output:
            raise ValueError(f"missing {lang} help")
        payload = json.loads(subprocess.check_output([*args, "--json"], env=env))
        if payload["name"] != "sshc" or "--help" not in payload["flags"]:
            raise ValueError(f"unexpected JSON help: {payload}")
