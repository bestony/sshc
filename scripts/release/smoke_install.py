"""Cross-platform end-to-end smoke tests for install.sh and install.ps1 against dist/."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading


REPO_ROOT = Path(__file__).resolve().parents[2]
DIST_DIR = REPO_ROOT / "dist"


def _host_target() -> tuple[str, str, str]:
    os_name = {"win32": "windows", "linux": "linux", "darwin": "darwin"}[sys.platform]
    arch = {
        "amd64": "amd64",
        "x86_64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }[platform.machine().lower()]
    ext = "zip" if os_name == "windows" else "tar.gz"
    return os_name, arch, ext


def _load_dist_artifacts(os_name: str, arch: str, ext: str) -> tuple[bytes, bytes, bytes, str]:
    archive_matches = list(DIST_DIR.glob(f"sshc_*_{os_name}_{arch}.{ext}"))
    if len(archive_matches) != 1:
        raise RuntimeError(f"Expected 1 snapshot archive for {os_name}/{arch}, found {archive_matches}")
    archive_path = archive_matches[0]
    prefix = "sshc_"
    suffix = f"_{os_name}_{arch}.{ext}"
    snap_ver = archive_path.name[len(prefix) : -len(suffix)]
    archive_bytes = archive_path.read_bytes()
    install_sh = (DIST_DIR / "install.sh").read_bytes()
    install_ps1 = (DIST_DIR / "install.ps1").read_bytes()
    return archive_bytes, install_sh, install_ps1, snap_ver


class _SmokeServer:
    def __init__(self, os_name: str, arch: str, ext: str, archive_bytes: bytes, install_sh: bytes, install_ps1: bytes):
        self.os_name = os_name
        self.arch = arch
        self.ext = ext
        self.archive_bytes = archive_bytes
        self.tampered_bytes = bytes([archive_bytes[0] ^ 0xFF]) + archive_bytes[1:]
        self.archive_sha = hashlib.sha256(archive_bytes).hexdigest()
        self.install_sh = install_sh
        self.install_ps1 = install_ps1
        self.latest = "1.2.0"
        self.versions = {"1.0.0", "1.2.0"}
        self.requests: list[tuple[str, str]] = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _serve(self, send_body: bool):
                outer.requests.append((self.command, self.path))
                path = self.path
                tampered = False
                if path.startswith("/tampered/"):
                    tampered = True
                    path = path[len("/tampered") :]

                if path == "/releases/latest":
                    loc = f"{'/tampered' if tampered else ''}/releases/tag/v{outer.latest}"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.end_headers()
                    return
                if path == f"/releases/tag/v{outer.latest}":
                    self.send_response(200)
                    self.end_headers()
                    return
                if path == "/releases/latest/download/install.sh":
                    self._send_bytes(outer.install_sh, send_body)
                    return
                if path == "/releases/latest/download/install.ps1":
                    self._send_bytes(outer.install_ps1, send_body)
                    return

                dl_prefix = "/releases/download/v"
                if path.startswith(dl_prefix):
                    rest = path[len(dl_prefix) :]
                    if "/" in rest:
                        ver, fname = rest.split("/", 1)
                        if ver in outer.versions:
                            expected_archive = f"sshc_{ver}_{outer.os_name}_{outer.arch}.{outer.ext}"
                            if fname == "checksums.txt":
                                manifest = f"{outer.archive_sha}  {expected_archive}\n".encode("utf-8")
                                self._send_bytes(manifest, send_body)
                                return
                            if fname == expected_archive:
                                payload = outer.tampered_bytes if tampered else outer.archive_bytes
                                self._send_bytes(payload, send_body)
                                return
                self.send_response(404)
                self.end_headers()

            def _send_bytes(self, data: bytes, send_body: bool):
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if send_body:
                    self.wfile.write(data)

            def do_HEAD(self):
                self._serve(send_body=False)

            def do_GET(self):
                self._serve(send_body=True)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.tampered_base = f"{self.base_url}/tampered"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _unix_env(home: Path, base_url: str, shell_path: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp = home / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": str(home),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "SHELL": shell_path,
        "TMPDIR": str(tmp),
        "SSHC_DOWNLOAD_BASE": base_url,
        "NO_COLOR": "1",
    }
    if extra:
        env.update(extra)
    return env


def _run_unix_smoke(os_name: str, srv: _SmokeServer, snap_ver: str) -> None:
    install_sh_path = DIST_DIR / "install.sh"
    install_sh_bytes = install_sh_path.read_bytes()

    if os_name == "linux":
        sc = shutil.which("shellcheck")
        _assert(sc is not None, "shellcheck is required on Linux smoke runner")
        res = subprocess.run([sc, "-s", "sh", str(install_sh_path)], capture_output=True, text=True)
        _assert(res.returncode == 0, f"shellcheck -s sh failed:\n{res.stdout}\n{res.stderr}")

        # AC #1: dash, bash, zsh, busybox ash on Ubuntu
        shells = [
            ("dash", [shutil.which("dash")], "/bin/dash", "-l"),
            ("bash", [shutil.which("bash")], "/bin/bash", "-i"),
            ("zsh", [shutil.which("zsh")], "/bin/zsh", "-i"),
            ("busybox-ash", [shutil.which("busybox"), "sh"], "/bin/sh", "-l"),
        ]
        for label, cmd_prefix, login_shell, login_flag in shells:
            _assert(cmd_prefix[0] is not None, f"missing shell for {label} smoke test")
            with TemporaryDirectory() as td:
                home = Path(td)
                env = _unix_env(home, srv.base_url, login_shell)
                res = subprocess.run(cmd_prefix, input=install_sh_bytes, capture_output=True, env=env)
                _assert(res.returncode == 0, f"{label} install failed: {res.stderr.decode()}")
                check = subprocess.run(
                    [*cmd_prefix, login_flag, "-c", "sshc version"],
                    capture_output=True,
                    text=True,
                    env=env,
                )
                _assert(check.returncode == 0, f"{label} login sshc version failed: {check.stderr}")
                _assert(f"sshc {snap_ver}" in check.stdout, f"{label} version output mismatch: {check.stdout!r}")

    if os_name == "darwin":
        # AC #2: macOS zsh & bash idempotency (3x), completion, and man -w sshc
        for sh_name, rc_name in (("zsh", ".zshrc"), ("bash", ".bash_profile")):
            sh_path = shutil.which(sh_name)
            _assert(sh_path is not None, f"missing {sh_name} on macOS")
            with TemporaryDirectory() as td:
                home = Path(td)
                env = _unix_env(home, srv.base_url, sh_path)
                for i in range(3):
                    args = [sh_path, "-s", "--", "--force"] if i > 0 else [sh_path]
                    res = subprocess.run(args, input=install_sh_bytes, capture_output=True, env=env)
                    _assert(res.returncode == 0, f"macOS {sh_name} run #{i+1} failed: {res.stderr.decode()}")
                rc_text = (home / rc_name).read_text(encoding="utf-8")
                _assert(rc_text.count("# >>> sshc installer >>>") == 1, f"{rc_name} has duplicate marker blocks")
                _assert(rc_text.count("# <<< sshc installer <<<") == 1, f"{rc_name} has duplicate end markers")

                # Verify new shell can run sshc, find man page, and complete subcommands.
                probe_cmd = (
                    'sshc version && man -w sshc && sshc __complete "" | grep -q "^version"'
                )
                if sh_name == "zsh":
                    # Also verify zsh loads _sshc after compinit via our marked block.
                    zsh_probe = (
                        'autoload -Uz compinit && compinit -u -d "$HOME/.zcompdump" && '
                        'source "$HOME/.zshrc" && '
                        '(( $+functions[_sshc] )) && '
                        'sshc version && man -w sshc && sshc __complete "" | grep -q "^version"'
                    )
                    res = subprocess.run([sh_path, "-c", zsh_probe], capture_output=True, text=True, env=env)
                else:
                    res = subprocess.run([sh_path, "-l", "-c", probe_cmd], capture_output=True, text=True, env=env)
                _assert(res.returncode == 0, f"macOS {sh_name} post-install probe failed:\n{res.stdout}\n{res.stderr}")
                _assert(f"sshc {snap_ver}" in res.stdout, f"macOS {sh_name} missing version: {res.stdout!r}")

    # AC #5: 1-byte tamper -> exit 1, stderr starts with checksum mismatch, no leftovers
    with TemporaryDirectory() as td:
        home = Path(td)
        rc = home / ".bashrc"
        rc.write_bytes(b"# keep untouched\n")
        env = _unix_env(home, srv.tampered_base, "/bin/bash")
        res = subprocess.run(["/bin/sh"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(res.returncode == 1, f"tampered install expected exit 1, got {res.returncode}")
        err = res.stderr.decode()
        _assert(err.startswith("checksum mismatch"), f"tampered stderr must start with checksum mismatch: {err!r}")
        _assert(not (home / ".local" / "bin" / "sshc").exists(), "tampered install left binary behind")
        _assert(rc.read_bytes() == b"# keep untouched\n", "tampered install modified rc file")
        _assert(list((home / "tmp").glob("sshc-install.*")) == [], "tampered install leaked temp dir")

    # AC #6: --version 9.9.9 -> 1; --version abc -> 2; unsupported --arch -> 1
    with TemporaryDirectory() as td:
        home = Path(td)
        env = _unix_env(home, srv.base_url, "/bin/bash")
        r999 = subprocess.run(["/bin/sh", "-s", "--", "--version", "9.9.9"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(r999.returncode == 1, f"--version 9.9.9 expected 1, got {r999.returncode}")
        rabc = subprocess.run(["/bin/sh", "-s", "--", "--version", "abc"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(rabc.returncode == 2, f"--version abc expected 2, got {rabc.returncode}")
        rarch = subprocess.run(["/bin/sh", "-s", "--", "--arch", "386"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(rarch.returncode == 1, f"--arch 386 expected 1, got {rarch.returncode}")

    # AC #7: upgrade old -> latest, same-version zero-download skip, uninstall preserves user data
    with TemporaryDirectory() as td:
        home = Path(td)
        ssh_cfg = home / ".ssh" / "config"
        ssh_cfg.parent.mkdir(parents=True)
        ssh_cfg.write_bytes(b"Host demo\n  HostName 192.0.2.1\n")
        app_cfg = home / ".config" / "sshc" / "config.toml"
        app_cfg.parent.mkdir(parents=True)
        app_cfg.write_bytes(b'lang = "en"\n')

        env = _unix_env(home, srv.base_url, "/bin/bash")
        r1 = subprocess.run(["/bin/sh", "-s", "--", "--version", "1.0.0"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(r1.returncode == 0, f"1.0.0 install failed: {r1.stderr.decode()}")

        r2 = subprocess.run(["/bin/sh"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(r2.returncode == 0, f"upgrade to 1.2.0 failed: {r2.stderr.decode()}")
        rec = json.loads((home / ".local" / "state" / "sshc" / "install.json").read_text(encoding="utf-8"))
        _assert(rec["version"] == "1.2.0", f"expected upgraded version 1.2.0, got {rec['version']}")

        srv.requests.clear()
        r3 = subprocess.run(["/bin/sh"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(r3.returncode == 0, f"same-version rerun failed: {r3.stderr.decode()}")
        _assert("already up to date" in r3.stdout.decode(), f"missing up-to-date message: {r3.stdout.decode()!r}")
        _assert(not any("/releases/download/" in p for _, p in srv.requests), f"unexpected download on up-to-date rerun: {srv.requests}")

        ru = subprocess.run(["/bin/sh", "-s", "--", "--uninstall"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(ru.returncode == 0, f"uninstall failed: {ru.stderr.decode()}")
        _assert(not (home / ".local" / "bin" / "sshc").exists(), "binary still present after uninstall")
        _assert(not (home / ".local" / "state" / "sshc" / "install.json").exists(), "install.json still present after uninstall")
        _assert(not (home / ".local" / "share" / "man" / "man1" / "sshc.1").exists(), "man page still present after uninstall")
        _assert(ssh_cfg.read_bytes() == b"Host demo\n  HostName 192.0.2.1\n", "~/.ssh/config changed during uninstall")
        _assert(app_cfg.read_bytes() == b'lang = "en"\n', "~/.config/sshc/config.toml changed during uninstall")

    # AC #8: non-installer sshc on PATH exits 1 without --force and writes nothing
    with TemporaryDirectory() as td:
        home = Path(td)
        ext_bin_dir = home / "ext-bin"
        ext_bin_dir.mkdir()
        decoy = ext_bin_dir / "sshc"
        decoy.write_text("#!/bin/sh\necho external\n", encoding="utf-8")
        decoy.chmod(0o755)
        srv.requests.clear()
        env = _unix_env(home, srv.base_url, "/bin/bash", {"PATH": f"{ext_bin_dir}:/usr/bin:/bin"})
        rc = subprocess.run(["/bin/sh"], input=install_sh_bytes, capture_output=True, env=env)
        _assert(rc.returncode == 1, f"PATH conflict expected exit 1, got {rc.returncode}")
        _assert(srv.requests == [], f"PATH conflict should not make network requests: {srv.requests}")
        _assert(not (home / ".local" / "bin" / "sshc").exists(), "PATH conflict wrote binary")


def _run_windows_smoke(srv: _SmokeServer, snap_ver: str) -> None:
    import winreg

    def read_reg_path(root, subkey):
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            try:
                return winreg.QueryValueEx(k, "Path")
            except FileNotFoundError:
                return None, None

    def write_reg_path(root, subkey, value, kind):
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
            if value is None:
                try:
                    winreg.DeleteValue(k, "Path")
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(k, "Path", 0, kind, value)

    orig_user_path, orig_user_kind = read_reg_path(winreg.HKEY_CURRENT_USER, "Environment")
    orig_sys_path, orig_sys_kind = read_reg_path(
        winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    )

    ps_shells = []
    for name in ("powershell.exe", "pwsh.exe"):
        found = shutil.which(name)
        if found:
            ps_shells.append((name, found))
    _assert(len(ps_shells) >= 1, "No PowerShell executable found on Windows runner")

    def clean_ps_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
        src = base_env if base_env is not None else os.environ
        return {
            k: v
            for k, v in src.items()
            if k.lower() not in ("psmodulepath", "psexecutionpolicypreference")
        }

    def run_ps(exe: str, command: str, env: dict[str, str] | None = None, check: bool = False) -> subprocess.CompletedProcess:
        res = subprocess.run(
            [exe, "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            env=clean_ps_env(env),
        )
        if check and res.returncode != 0:
            raise AssertionError(
                f"PowerShell command failed ({exe}, rc={res.returncode}): {command}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
            )
        return res

    def get_current_user_policy(exe: str) -> str:
        res = run_ps(exe, "(Get-ExecutionPolicy -Scope CurrentUser).ToString()", check=True)
        return res.stdout.strip()

    def set_current_user_policy(exe: str, policy: str, env: dict[str, str] | None = None) -> None:
        run_ps(exe, f"Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy {policy} -Force", env=env, check=True)

    orig_policies = {name: get_current_user_policy(exe) for name, exe in ps_shells}
    profile_backups: dict[Path, bytes | None] = {}
    for _, exe in ps_shells:
        prof = run_ps(exe, "$PROFILE.CurrentUserAllHosts", check=True).stdout.strip()
        if prof:
            p = Path(prof)
            profile_backups[p] = p.read_bytes() if p.is_file() else None

    try:
        # Ensure HKCU\Environment Path contains unexpanded %USERPROFILE%\bin
        seed_path = r"%USERPROFILE%\bin"
        if orig_user_path:
            seed_path = orig_user_path + ";" + seed_path
        write_reg_path(winreg.HKEY_CURRENT_USER, "Environment", seed_path, winreg.REG_EXPAND_SZ)

        script_url = f"{srv.base_url}/releases/latest/download/install.ps1"

        # AC #3 & #4: Restricted under PS 5.1 & PS 7 via irm | iex, then RemoteSigned
        for sh_name, exe in ps_shells:
            with TemporaryDirectory() as td:
                home = Path(td)
                (home / "Documents" / "PowerShell").mkdir(parents=True, exist_ok=True)
                (home / "Documents" / "WindowsPowerShell").mkdir(parents=True, exist_ok=True)
                local_app = home / "LocalAppData"
                local_app.mkdir()
                env = clean_ps_env(dict(os.environ))
                env.update(
                    {
                        "USERPROFILE": str(home),
                        "HOME": str(home),
                        "LOCALAPPDATA": str(local_app),
                        "SSHC_DOWNLOAD_BASE": srv.base_url,
                        "NO_COLOR": "1",
                    }
                )
                env.pop("XDG_STATE_HOME", None)

                prof_str = run_ps(exe, "$PROFILE.CurrentUserAllHosts", env=env, check=True).stdout.strip()
                if not prof_str:
                    sub = "PowerShell" if sh_name.lower().startswith("pwsh") else "WindowsPowerShell"
                    prof_str = str(home / "Documents" / sub / "profile.ps1")
                prof_path = Path(prof_str)
                if prof_path.is_file():
                    prof_path.unlink()

                set_current_user_policy(exe, "Restricted", env=env)
                before_list = run_ps(exe, "Get-ExecutionPolicy -List | Out-String", env=env, check=True).stdout
                cmd = f"irm '{script_url}' | iex; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}; sshc version"
                res = run_ps(exe, cmd, env=env)
                _assert(res.returncode == 0, f"{sh_name} Restricted irm|iex failed:\n{res.stdout}\n{res.stderr}")
                _assert(f"sshc {snap_ver}" in res.stdout, f"{sh_name} same-window sshc version failed: {res.stdout!r}")
                _assert(
                    "Set-ExecutionPolicy -Scope CurrentUser RemoteSigned" in res.stdout,
                    f"{sh_name} missing policy hint\npolicy:\n{before_list}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
                )
                _assert(not prof_path.exists(), f"{sh_name} modified $PROFILE ({prof_path}) under Restricted")

                after_list = run_ps(exe, "Get-ExecutionPolicy -List | Out-String", env=env, check=True).stdout
                _assert(before_list == after_list, f"{sh_name} execution policy changed!\n{before_list}\nvs\n{after_list}")

                # Verify unexpanded %USERPROFILE%\bin preserved and system PATH untouched
                cur_user_path, cur_user_kind = read_reg_path(winreg.HKEY_CURRENT_USER, "Environment")
                _assert(r"%USERPROFILE%\bin" in (cur_user_path or ""), f"unexpanded %USERPROFILE%\\bin lost: {cur_user_path!r}")
                _assert(cur_user_kind == winreg.REG_EXPAND_SZ, f"HKCU Path kind changed to {cur_user_kind}")
                cur_sys_path, cur_sys_kind = read_reg_path(
                    winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
                )
                _assert((cur_sys_path, cur_sys_kind) == (orig_sys_path, orig_sys_kind), "System PATH was modified")

                # Verify install.json written to %USERPROFILE%\.local\state\sshc\install.json (NOT AppData)
                rec_path = home / ".local" / "state" / "sshc" / "install.json"
                _assert(rec_path.is_file(), f"install.json missing at {rec_path}")
                _assert(not (local_app / "sshc" / "install.json").exists(), "install.json must not be written to LOCALAPPDATA")

                # Switch to RemoteSigned and rerun -> profile block added & completion works (no re-download needed)
                set_current_user_policy(exe, "RemoteSigned", env=env)
                srv.requests.clear()
                cmd_rs = f"irm '{script_url}' | iex; exit $LASTEXITCODE"
                res_rs = run_ps(exe, cmd_rs, env=env)
                _assert(res_rs.returncode == 0, f"{sh_name} RemoteSigned failed:\n{res_rs.stdout}\n{res_rs.stderr}")
                _assert(
                    prof_path.is_file(),
                    f"{sh_name} did not create $PROFILE ({prof_path}) under RemoteSigned\nstdout:\n{res_rs.stdout}\nstderr:\n{res_rs.stderr}",
                )
                prof_text = prof_path.read_text(encoding="utf-8")
                _assert(prof_text.count("# >>> sshc installer >>>") == 1, f"{sh_name} profile marker count != 1")
                _assert(not any("/releases/download/" in p for _, p in srv.requests), f"{sh_name} RemoteSigned same-ver downloaded: {srv.requests}")

                # Verify completion in new session using profile
                bin_dir = str(local_app / "Programs" / "sshc" / "bin")
                comp_env = {k: v for k, v in env.items() if k.lower() != "path"}
                existing_path = next((v for k, v in env.items() if k.lower() == "path"), "")
                comp_env["PATH"] = f"{bin_dir};{existing_path}"
                comp_probe = (
                    "$ErrorActionPreference = 'Continue'; "
                    "function Get-PSReadLineKeyHandler { [PSCustomObject]@{ Key = 'Tab'; Function = 'TabCompleteNext' } }; "
                    f". '{prof_path}'; "
                    "$c = TabExpansion2 -inputScript 'sshc ' -cursorColumn 5; "
                    "$c.CompletionMatches.CompletionText -join ','"
                )
                res_comp = run_ps(exe, comp_probe, env=comp_env)
                _assert(
                    res_comp.returncode == 0,
                    f"{sh_name} completion probe failed: stdout={res_comp.stdout!r} stderr={res_comp.stderr!r}",
                )
                _assert(
                    "version" in res_comp.stdout,
                    f"{sh_name} completion missing 'version': stdout={res_comp.stdout!r} stderr={res_comp.stderr!r}",
                )

                # Uninstall & confirm unexpanded %USERPROFILE%\bin still preserved
                ssh_cfg = home / ".ssh" / "config"
                ssh_cfg.parent.mkdir(parents=True)
                ssh_cfg.write_bytes(b"Host win-demo\r\n  HostName 192.0.2.2\r\n")
                app_cfg = home / ".config" / "sshc" / "config.toml"
                app_cfg.parent.mkdir(parents=True)
                app_cfg.write_bytes(b'lang = "en"\n')

                cmd_un = f"& ([scriptblock]::Create((irm '{script_url}'))) -Uninstall; exit $LASTEXITCODE"
                res_un = run_ps(exe, cmd_un, env=env)
                _assert(res_un.returncode == 0, f"{sh_name} uninstall failed:\n{res_un.stdout}\n{res_un.stderr}")
                _assert(not (Path(bin_dir) / "sshc.exe").exists(), f"{sh_name} sshc.exe still exists after uninstall")
                _assert(not rec_path.exists(), f"{sh_name} install.json still exists after uninstall")
                _assert("# >>> sshc installer >>>" not in prof_path.read_text(encoding="utf-8"), f"{sh_name} profile block left behind")
                after_un_path, _ = read_reg_path(winreg.HKEY_CURRENT_USER, "Environment")
                _assert(r"%USERPROFILE%\bin" in (after_un_path or ""), f"uninstall corrupted %USERPROFILE%\\bin: {after_un_path!r}")
                _assert(bin_dir.lower() not in (after_un_path or "").lower(), f"uninstall left {bin_dir} in user PATH")
                _assert(ssh_cfg.read_bytes() == b"Host win-demo\r\n  HostName 192.0.2.2\r\n", "~/.ssh/config modified")
                _assert(app_cfg.read_bytes() == b'lang = "en"\n', "~/.config/sshc/config.toml modified")

        # Use first PowerShell to test AC #5, #6 (iex survival + LASTEXITCODE), #7 (upgrade/skip), #8 (conflict)
        _, exe = ps_shells[0]
        with TemporaryDirectory() as td:
            home = Path(td)
            local_app = home / "LocalAppData"
            local_app.mkdir()
            env = clean_ps_env(dict(os.environ))
            env.update(
                {
                    "USERPROFILE": str(home),
                    "HOME": str(home),
                    "LOCALAPPDATA": str(local_app),
                    "NO_COLOR": "1",
                }
            )
            env.pop("XDG_STATE_HOME", None)

            # AC #5: 1-byte tampered Windows zip -> exit 1, stderr starts with checksum mismatch
            t_env = dict(env, SSHC_DOWNLOAD_BASE=srv.tampered_base)
            t_cmd = f"irm '{srv.tampered_base}/releases/latest/download/install.ps1' | iex; Write-Output \"ALIVE:$LASTEXITCODE\""
            rt = run_ps(exe, t_cmd, env=t_env)
            _assert("ALIVE:1" in rt.stdout, f"tampered iex did not survive or wrong code:\n{rt.stdout}\n{rt.stderr}")
            _assert(rt.stderr.startswith("checksum mismatch"), f"Windows tampered stderr mismatch: {rt.stderr!r}")
            _assert(not (local_app / "Programs" / "sshc" / "bin" / "sshc.exe").exists(), "tampered Windows install left sshc.exe")

            # AC #6: -Version 9.9.9 -> 1, -Version abc -> 2, -Arch x86 -> 1, all surviving iex
            ok_env = dict(env, SSHC_DOWNLOAD_BASE=srv.base_url)
            for arg_str, want_code in (("-Version 9.9.9", 1), ("-Version abc", 2), ("-Arch x86", 1)):
                c = f"& ([scriptblock]::Create((irm '{script_url}'))) {arg_str}; Write-Output \"ALIVE:$LASTEXITCODE\""
                r = run_ps(exe, c, env=ok_env)
                _assert(f"ALIVE:{want_code}" in r.stdout, f"{arg_str} expected ALIVE:{want_code}, got:\n{r.stdout}\n{r.stderr}")

            # AC #7: upgrade 1.0.0 -> 1.2.0 and same-version zero-download skip
            c1 = f"& ([scriptblock]::Create((irm '{script_url}'))) -Version 1.0.0 -NoCompletions -NoModifyPath; exit $LASTEXITCODE"
            r1 = run_ps(exe, c1, env=ok_env)
            _assert(r1.returncode == 0, f"win 1.0.0 failed: {r1.stderr}")
            c2 = f"& ([scriptblock]::Create((irm '{script_url}'))) -NoCompletions -NoModifyPath; exit $LASTEXITCODE"
            r2 = run_ps(exe, c2, env=ok_env)
            _assert(r2.returncode == 0, f"win upgrade failed: {r2.stderr}")
            srv.requests.clear()
            r3 = run_ps(exe, c2, env=ok_env)
            _assert(r3.returncode == 0 and "already up to date" in r3.stdout, f"win same-version failed: {r3.stdout}\n{r3.stderr}")
            _assert(not any("/releases/download/" in p for _, p in srv.requests), f"win up-to-date made download: {srv.requests}")

        # AC #8: non-installer sshc.exe on PATH refuses without -Force
        with TemporaryDirectory() as td:
            home = Path(td)
            local_app = home / "LocalAppData"
            local_app.mkdir()
            scoop_dir = home / "scoop" / "shims"
            scoop_dir.mkdir(parents=True)
            (scoop_dir / "sshc.exe").write_bytes(b"fake")
            c_env = clean_ps_env(dict(os.environ))
            c_env.update(
                {
                    "USERPROFILE": str(home),
                    "HOME": str(home),
                    "LOCALAPPDATA": str(local_app),
                    "PATH": f"{scoop_dir};{c_env.get('PATH', '')}",
                    "SSHC_DOWNLOAD_BASE": srv.base_url,
                    "NO_COLOR": "1",
                }
            )
            c_env.pop("XDG_STATE_HOME", None)
            srv.requests.clear()
            c = f"& ([scriptblock]::Create((irm '{script_url}'))) -NoCompletions -NoModifyPath; Write-Output \"ALIVE:$LASTEXITCODE\""
            rc = run_ps(exe, c, env=c_env)
            _assert("ALIVE:1" in rc.stdout, f"win conflict expected ALIVE:1:\n{rc.stdout}\n{rc.stderr}")
            _assert("scoop update sshc" in rc.stderr, f"win conflict missing scoop hint: {rc.stderr!r}")
            _assert(not any("/releases/download/" in p for _, p in srv.requests), f"win conflict downloaded: {srv.requests}")
            _assert(not (local_app / "Programs" / "sshc" / "bin" / "sshc.exe").exists(), "win conflict wrote binary")
    finally:
        write_reg_path(winreg.HKEY_CURRENT_USER, "Environment", orig_user_path, orig_user_kind or winreg.REG_EXPAND_SZ)
        for p, data in profile_backups.items():
            if data is None:
                if p.exists():
                    p.unlink()
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
        for name, exe in ps_shells:
            try:
                set_current_user_policy(exe, orig_policies[name])
            except Exception:
                pass


def main() -> None:
    os_name, arch, ext = _host_target()
    archive_bytes, install_sh, install_ps1, snap_ver = _load_dist_artifacts(os_name, arch, ext)
    srv = _SmokeServer(os_name, arch, ext, archive_bytes, install_sh, install_ps1)
    try:
        if os_name == "windows":
            _run_windows_smoke(srv, snap_ver)
        else:
            _run_unix_smoke(os_name, srv, snap_ver)
    finally:
        srv.close()
    print(f"Installer smoke passed on {os_name}/{arch} (snapshot {snap_ver})")


if __name__ == "__main__":
    main()
