"""Run help from the native archive without ssh on PATH."""

import hashlib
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
directory = Path("dist")
for line in (directory / "checksums.txt").read_text().splitlines():
    digest, name = line.split()
    if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
        raise ValueError(f"damaged download: {name}")
ext = "zip" if system == "windows" else "tar.gz"
archive, = directory.glob(f"sshc_*_{system}_{arch}.{ext}")
with tempfile.TemporaryDirectory() as tmp:
    if system == "windows":
        with zipfile.ZipFile(archive) as package:
            binary = Path(package.extract("sshc.exe", tmp))
            names = set(package.namelist())
    else:
        with tarfile.open(archive) as package:
            package.extract("sshc", tmp, filter="data")
            names = set(package.getnames())
        binary = Path(tmp, "sshc")
    for comp in ("completions/sshc.bash", "completions/_sshc", "completions/sshc.fish", "completions/sshc.ps1"):
        if comp not in names:
            raise ValueError(f"missing bundled completion {comp} in {archive.name}")
    env = dict(os.environ, PATH="", HOME=tmp, USERPROFILE=tmp)
    fish_script = subprocess.check_output([binary, "completion", "fish"], env=env).decode("utf-8")
    if "complete -c sshc" not in fish_script:
        raise ValueError("unexpected sshc completion fish output")
    for lang, usage in (("en", "Usage"), ("zh-CN", "用法")):
        args = [binary, "--help", "--lang", lang]
        output = subprocess.check_output(args, env=env).decode("utf-8")
        if usage not in output:
            raise ValueError(f"missing {lang} help")
        payload = json.loads(subprocess.check_output([*args, "--json"], env=env))
        data = payload.get("data") or {}
        if (
            payload.get("schema") != "sshc/v1"
            or payload.get("command") != "help"
            or payload.get("ok") is not True
            or data.get("name") != "sshc"
            or "--help" not in data.get("flags", [])
            or not isinstance(payload.get("warnings"), list)
        ):
            raise ValueError(f"unexpected JSON help: {payload}")
