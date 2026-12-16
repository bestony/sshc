"""Cross-shell integration and unit tests for scripts/install/install.sh."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import threading
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "scripts" / "install" / "install.sh"


def _make_tar_gz(binary_path: Path, version: str) -> bytes:
    buf = io.BytesIO()
    data = binary_path.read_bytes()
    lic = (REPO_ROOT / "LICENSE").read_bytes()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        bi = tarfile.TarInfo(name="sshc")
        bi.mode = 0o755
        bi.size = len(data)
        tf.addfile(bi, io.BytesIO(data))
        li = tarfile.TarInfo(name="LICENSE")
        li.mode = 0o644
        li.size = len(lic)
        tf.addfile(li, io.BytesIO(lic))
    return buf.getvalue()


class _MockReleaseServer:
    def __init__(self, releases: dict[str, dict[str, bytes]], latest: str):
        self.releases = releases
        self.latest = latest
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _serve(self, send_body: bool):
                outer.requests.append((self.command, self.path))
                if self.path == "/releases/latest":
                    self.send_response(302)
                    self.send_header("Location", f"/releases/tag/v{outer.latest}")
                    self.end_headers()
                    return
                if self.path == f"/releases/tag/v{outer.latest}":
                    self.send_response(200)
                    self.end_headers()
                    return
                prefix = "/releases/download/v"
                if self.path.startswith(prefix):
                    rest = self.path[len(prefix) :]
                    if "/" in rest:
                        ver, fname = rest.split("/", 1)
                        files = outer.releases.get(ver, {})
                        if fname in files:
                            payload = files[fname]
                            self.send_response(200)
                            self.send_header("Content-Length", str(len(payload)))
                            self.end_headers()
                            if send_body:
                                self.wfile.write(payload)
                            return
                self.send_response(404)
                self.end_headers()

            def do_HEAD(self):
                self._serve(send_body=False)

            def do_GET(self):
                self._serve(send_body=True)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@unittest.skipIf(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    "install.sh user-level tests run on non-root Unix",
)
class InstallShTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = TemporaryDirectory()
        cls.build_dir = Path(cls._tmp.name)
        cls.bins: dict[str, Path] = {}
        for ver in ("1.0.0", "1.2.0"):
            out = cls.build_dir / f"sshc-{ver}"
            subprocess.run(
                [
                    "go",
                    "build",
                    "-ldflags",
                    f"-s -w -X github.com/bestony/sshc/internal/version.BuildVersion={ver}",
                    "-o",
                    str(out),
                    "./cmd/sshc",
                ],
                cwd=REPO_ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            cls.bins[ver] = out

        cls.host_os = "darwin" if sys.platform == "darwin" else "linux"
        machine = os.uname().machine.lower()
        cls.host_arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"

        cls.releases: dict[str, dict[str, bytes]] = {}
        for ver, bin_path in cls.bins.items():
            archive_bytes = _make_tar_gz(bin_path, ver)
            files: dict[str, bytes] = {}
            lines = []
            for os_name in ("linux", "darwin"):
                for arch in ("amd64", "arm64"):
                    name = f"sshc_{ver}_{os_name}_{arch}.tar.gz"
                    files[name] = archive_bytes
                    digest = hashlib.sha256(archive_bytes).hexdigest()
                    lines.append(f"{digest}  {name}\n")
            files["checksums.txt"] = "".join(lines).encode("utf-8")
            cls.releases[ver] = files

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _base_env(self, home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "HOME": str(home),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "SHELL": "/bin/bash",
            "TMPDIR": str(home / "tmp"),
            "NO_COLOR": "1",
        }
        (home / "tmp").mkdir(parents=True, exist_ok=True)
        if extra:
            env.update(extra)
        return env

    def _run_sh(
        self,
        shell: str,
        args: list[str],
        env: dict[str, str],
        script_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess:
        data = script_bytes if script_bytes is not None else INSTALL_SH.read_bytes()
        cmd = [shell, "-s", "--", *args] if args else [shell]
        return subprocess.run(cmd, input=data, capture_output=True, env=env)

    def test_encoding_syntax_and_truncated_script(self):
        raw = INSTALL_SH.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r", raw)
        self.assertTrue(INSTALL_SH.stat().st_mode & 0o111)

        for sh in ("dash", "bash", "zsh"):
            path = shutil.which(sh)
            if path:
                res = subprocess.run([path, "-n", str(INSTALL_SH)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{sh} -n failed: {res.stderr}")
        if shutil.which("busybox"):
            res = subprocess.run(["busybox", "sh", "-n", str(INSTALL_SH)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"busybox sh -n failed: {res.stderr}")
        if shutil.which("shellcheck"):
            res = subprocess.run(["shellcheck", "-s", "sh", str(INSTALL_SH)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"shellcheck failed:\n{res.stdout}\n{res.stderr}")

        # Truncated script without final main "$@" call must do nothing.
        truncated = raw.rsplit(b"\nmain ", 1)[0] + b"\n"
        with TemporaryDirectory() as td:
            home = Path(td)
            res = self._run_sh("/bin/sh", [], self._base_env(home), script_bytes=truncated)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertFalse((home / ".local" / "bin" / "sshc").exists())

    def test_help_and_invalid_usage_exit_2(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            env = self._base_env(home)

            help_res = self._run_sh("/bin/sh", ["--help"], env)
            self.assertEqual(help_res.returncode, 0)
            self.assertIn("--version", help_res.stdout.decode())
            self.assertNotIn(b"\x1b", help_res.stdout + help_res.stderr)

            bad_cases = [
                (["--bogus"], {}),
                (["--version"], {}),
                (["--version", "abc"], {}),
                (["--version", "1.2.3-rc.1"], {}),
                ([], {"SSHC_VERSION": "1.2"}),
                (["extra-arg"], {}),
            ]
            for args, extra_env in bad_cases:
                e = self._base_env(home, extra_env)
                res = self._run_sh("/bin/sh", args, e)
                self.assertEqual(res.returncode, 2, f"args={args} env={extra_env}: {res.stderr.decode()}")
                self.assertNotIn(b"\x1b", res.stderr)
                self.assertFalse((home / ".local" / "bin" / "sshc").exists())

    def test_all_four_shells_install_and_login_shell_verification(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        interpreters: list[tuple[str, list[str]]] = []
        for name in ("dash", "bash", "zsh"):
            p = shutil.which(name)
            if p:
                interpreters.append((name, [p]))
        if shutil.which("busybox"):
            interpreters.append(("busybox-ash", [shutil.which("busybox"), "sh"]))
        self.assertGreaterEqual(len(interpreters), 1)

        for label, cmd_prefix in interpreters:
            with self.subTest(shell=label), TemporaryDirectory() as td:
                home = Path(td)
                login_shell = shutil.which("zsh") if label == "zsh" else (shutil.which("bash") if label == "bash" else "/bin/sh")
                env = self._base_env(
                    home,
                    {
                        "SSHC_DOWNLOAD_BASE": srv.base_url,
                        "SSHC_VERSION": "1.0.0",  # overridden by --version v1.2.0
                        "SHELL": login_shell,
                    },
                )
                res = subprocess.run(
                    [*cmd_prefix, "-s", "--", "--version", "v1.2.0"],
                    input=INSTALL_SH.read_bytes(),
                    capture_output=True,
                    env=env,
                )
                self.assertEqual(res.returncode, 0, f"{label} failed:\nstdout={res.stdout.decode()}\nstderr={res.stderr.decode()}")
                self.assertIn("checksums.txt will also be downloaded from this mirror", res.stdout.decode())

                bin_path = home / ".local" / "bin" / "sshc"
                self.assertTrue(bin_path.is_file())
                self.assertTrue(bin_path.stat().st_mode & 0o111)

                rec_path = home / ".local" / "state" / "sshc" / "install.json"
                self.assertTrue(rec_path.is_file())
                raw_rec = rec_path.read_bytes()
                self.assertFalse(raw_rec.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\r", raw_rec)
                self.assertEqual(stat.S_IMODE(rec_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(rec_path.parent.stat().st_mode), 0o700)
                rec = json.loads(raw_rec.decode("utf-8"))
                self.assertEqual(rec["version"], "1.2.0")
                self.assertEqual(rec["binary_path"], str(bin_path))
                self.assertTrue(rec["path_modified"])
                self.assertTrue((home / ".local" / "share" / "bash-completion" / "completions" / "sshc").is_file())
                self.assertTrue((home / ".local" / "share" / "zsh" / "site-functions" / "_sshc").is_file())
                self.assertTrue((home / ".config" / "fish" / "completions" / "sshc.fish").is_file())
                self.assertTrue((home / ".local" / "share" / "man" / "man1" / "sshc.1").is_file())

                # Verify new shell picks up PATH from rc file and runs sshc version.
                if label == "bash":
                    ver_res = subprocess.run(
                        [shutil.which("bash"), "-i", "-c", "sshc version"],
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                elif label == "zsh":
                    ver_res = subprocess.run(
                        [shutil.which("zsh"), "-i", "-c", "sshc version"],
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                else:
                    ver_res = subprocess.run(
                        [*cmd_prefix, "-l", "-c", "sshc version"],
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                self.assertEqual(ver_res.returncode, 0, f"{label} login shell failed: {ver_res.stderr}")
                self.assertIn("sshc 1.2.0", ver_res.stdout)

    def test_platform_rosetta_and_unsupported_targets(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)

            # Unsupported --arch exits 1 without hitting network.
            res = self._run_sh("/bin/sh", ["--arch", "386"], self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url}))
            self.assertEqual(res.returncode, 1)
            self.assertEqual(len(srv.requests), 0)

            # Fake MINGW uname -s advises install.ps1 and exits 1.
            fake_bin = home / "fake-mingw"
            fake_bin.mkdir()
            (fake_bin / "uname").write_text("#!/bin/sh\necho MINGW64_NT-10.0\n", encoding="utf-8")
            (fake_bin / "uname").chmod(0o755)
            res = self._run_sh("/bin/sh", [], self._base_env(home, {"PATH": f"{fake_bin}:/usr/bin:/bin"}))
            self.assertEqual(res.returncode, 1)
            self.assertIn("install.ps1", res.stderr.decode())

            # Fake FreeBSD exits 1.
            (fake_bin / "uname").write_text("#!/bin/sh\necho FreeBSD\n", encoding="utf-8")
            res = self._run_sh("/bin/sh", [], self._base_env(home, {"PATH": f"{fake_bin}:/usr/bin:/bin"}))
            self.assertEqual(res.returncode, 1)

            # Simulated macOS Rosetta (Darwin + x86_64 + sysctl.proc_translated=1) picks darwin_arm64.
            rosetta_bin = home / "fake-rosetta"
            rosetta_bin.mkdir()
            (rosetta_bin / "uname").write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-s" ]; then echo Darwin; else echo x86_64; fi\n',
                encoding="utf-8",
            )
            (rosetta_bin / "uname").chmod(0o755)
            (rosetta_bin / "sysctl").write_text("#!/bin/sh\necho 1\n", encoding="utf-8")
            (rosetta_bin / "sysctl").chmod(0o755)

            r_home = home / "rosetta-home"
            r_home.mkdir()
            env = self._base_env(
                r_home,
                {
                    "PATH": f"{rosetta_bin}:/usr/local/bin:/usr/bin:/bin",
                    "SSHC_DOWNLOAD_BASE": srv.base_url,
                    "SHELL": "/bin/bash",
                },
            )
            res = self._run_sh("/bin/sh", ["--no-completions"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertTrue(any("sshc_1.2.0_darwin_arm64.tar.gz" in p for _, p in srv.requests))
            # macOS bash must write ~/.bash_profile rather than ~/.bashrc.
            self.assertTrue((r_home / ".bash_profile").is_file())
            self.assertFalse((r_home / ".bashrc").exists())

    def test_checksum_mismatch_missing_entry_404_and_clean_state(self):
        bad_releases = {
            "1.2.0": dict(self.releases["1.2.0"]),
        }
        target_name = f"sshc_1.2.0_{self.host_os}_{self.host_arch}.tar.gz"
        orig = bytearray(bad_releases["1.2.0"][target_name])
        orig[0] ^= 0xFF
        bad_releases["1.2.0"][target_name] = bytes(orig)
        srv = _MockReleaseServer(bad_releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            rc = home / ".bashrc"
            rc.write_bytes(b"# existing bashrc\n")
            env = self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url})

            res = self._run_sh("/bin/sh", ["--version", "1.2.0"], env)
            self.assertEqual(res.returncode, 1)
            err = res.stderr.decode()
            self.assertTrue(err.startswith("checksum mismatch"), f"unexpected stderr: {err!r}")
            self.assertIn("expected ", err)
            self.assertIn("got ", err)
            self.assertFalse((home / ".local" / "bin" / "sshc").exists())
            self.assertFalse((home / ".local" / "state" / "sshc" / "install.json").exists())
            self.assertEqual(rc.read_bytes(), b"# existing bashrc\n")
            self.assertEqual(list((home / "tmp").glob("sshc-install.*")), [])

            # Nonexistent version exits 1 and prints Releases URL.
            res404 = self._run_sh("/bin/sh", ["--version", "9.9.9"], env)
            self.assertEqual(res404.returncode, 1)
            self.assertIn("https://github.com/bestony/sshc/releases", res404.stderr.decode())
            self.assertEqual(list((home / "tmp").glob("sshc-install.*")), [])

            # Non-loopback plain HTTP mirror (including prefix-spoofed hosts) is rejected.
            for bad_http in ("http://example.com", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://127.0.0.1:80@evil.com"):
                res_http = self._run_sh("/bin/sh", [], self._base_env(home, {"SSHC_DOWNLOAD_BASE": bad_http}))
                self.assertEqual(res_http.returncode, 1, f"expected rejection for {bad_http}")

    def test_unwritable_dir_and_xdg_state_inside_ssh(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            ro_dir = home / "readonly-dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    res = self._run_sh(
                        "/bin/sh",
                        ["--dir", str(ro_dir)],
                        self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url}),
                    )
                    self.assertEqual(res.returncode, 1)
                    self.assertIn("sudo", res.stderr.decode())
            finally:
                ro_dir.chmod(0o755)

            ssh_dir = home / ".ssh"
            ssh_dir.mkdir()
            res_ssh = self._run_sh(
                "/bin/sh",
                [],
                self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url, "XDG_STATE_HOME": str(ssh_dir)}),
            )
            self.assertEqual(res_ssh.returncode, 1)
            self.assertFalse((ssh_dir / "sshc").exists())

    def test_rc_lossless_symlink_bom_idempotent_3x_and_zsh_completion(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            real_rc = home / "dotfiles-zshrc"
            orig_bytes = b"\xef\xbb\xbf# user header\r\nexport FOO=bar\r\n"
            real_rc.write_bytes(orig_bytes)
            link_rc = home / ".zshrc"
            link_rc.symlink_to(real_rc)

            env = self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url, "SHELL": "/bin/zsh"})
            for i in range(3):
                args = ["--force"] if i > 0 else []
                res = self._run_sh("/bin/sh", args, env)
                self.assertEqual(res.returncode, 0, res.stderr.decode())

            self.assertTrue(link_rc.is_symlink())
            self.assertEqual(link_rc.resolve(), real_rc.resolve())
            after = real_rc.read_bytes()
            self.assertTrue(after.startswith(orig_bytes))
            text = after.decode("utf-8-sig")
            self.assertEqual(text.count("# >>> sshc installer >>>"), 1)
            self.assertEqual(text.count("# <<< sshc installer <<<"), 1)
            self.assertIn("fpath=", text)
            self.assertIn("compdef _sshc sshc", text)

            # Partial-flag upgrade preserves existing zsh PATH and fpath blocks independently.
            res_nomod = self._run_sh("/bin/sh", ["--force", "--no-modify-path"], env)
            self.assertEqual(res_nomod.returncode, 0, res_nomod.stderr.decode())
            text_nomod = real_rc.read_text(encoding="utf-8-sig")
            self.assertIn("export PATH=", text_nomod)
            self.assertIn("compdef _sshc sshc", text_nomod)

            res_nocomp = self._run_sh("/bin/sh", ["--force", "--no-completions"], env)
            self.assertEqual(res_nocomp.returncode, 0, res_nocomp.stderr.decode())
            text_nocomp = real_rc.read_text(encoding="utf-8-sig")
            self.assertIn("export PATH=", text_nocomp)
            self.assertIn("compdef _sshc sshc", text_nocomp)

            # Custom pre-existing man page is never recorded or removed on uninstall.
            custom_man = home / ".local" / "share" / "man" / "man1" / "sshc-local.1"
            custom_man.parent.mkdir(parents=True, exist_ok=True)
            custom_man.write_text("custom man page\n", encoding="utf-8")
            res_man = self._run_sh("/bin/sh", ["--force"], env)
            self.assertEqual(res_man.returncode, 0, res_man.stderr.decode())

            # Uninstall must restore the original bytes cleanly and preserve custom man page.
            u_res = self._run_sh("/bin/sh", ["--uninstall"], env)
            self.assertEqual(u_res.returncode, 0, u_res.stderr.decode())
            self.assertTrue(link_rc.is_symlink())
            self.assertEqual(real_rc.read_bytes(), orig_bytes)
            self.assertTrue(custom_man.is_file())

    def test_relative_dir_persisted_absolute_and_untrusted_record_rejected(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            work = home / "work"
            work.mkdir()
            env = self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url})
            proc = subprocess.run(
                ["/bin/sh", str(INSTALL_SH), "--dir", "./rel-tools", "--no-modify-path", "--no-completions"],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rec_path = home / ".local" / "state" / "sshc" / "install.json"
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            self.assertEqual(Path(rec["install_dir"]).resolve(), (work / "rel-tools").resolve())
            self.assertTrue(os.path.isabs(rec["install_dir"]))

            # Tampered world-writable install.json must be rejected by uninstall (fail closed).
            rec_path.chmod(0o666)
            bad_un = self._run_sh("/bin/sh", ["--uninstall"], env)
            self.assertEqual(bad_un.returncode, 1)
            self.assertTrue((work / "rel-tools" / "sshc").is_file())

            # Restoring 0600 allows uninstall from a different working directory.
            rec_path.chmod(0o600)
            ok_un = self._run_sh("/bin/sh", ["--uninstall"], env)
            self.assertEqual(ok_un.returncode, 0, ok_un.stderr.decode())
            self.assertFalse((work / "rel-tools" / "sshc").exists())

    def test_upgrade_already_up_to_date_downgrade_conflict_and_uninstall(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            # Pre-populate user data that MUST survive uninstall.
            ssh_cfg = home / ".ssh" / "config"
            ssh_cfg.parent.mkdir(parents=True)
            ssh_cfg.write_bytes(b"Host prod\n  HostName 192.0.2.10\n")
            app_cfg = home / ".config" / "sshc" / "config.toml"
            app_cfg.parent.mkdir(parents=True)
            app_cfg.write_bytes(b'lang = "en"\n')
            backup_file = home / ".local" / "state" / "sshc" / "backups" / "1.bak"
            backup_file.parent.mkdir(parents=True)
            backup_file.write_bytes(b"Host prod\n")

            env = self._base_env(home, {"SSHC_DOWNLOAD_BASE": srv.base_url, "SHELL": "/usr/bin/fish"})

            # 1. Install 1.0.0
            res = self._run_sh("/bin/sh", ["--version", "1.0.0"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertTrue((home / ".config" / "fish" / "conf.d" / "sshc.fish").is_file())
            self.assertTrue((home / ".config" / "fish" / "completions" / "sshc.fish").is_file())

            # 2. Upgrade to latest (1.2.0)
            res = self._run_sh("/bin/sh", [], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertIn("Upgrading sshc from 1.0.0 to 1.2.0", res.stdout.decode())

            # 3. Same version re-run must skip download completely.
            srv.requests.clear()
            res = self._run_sh("/bin/sh", ["--version", "1.2.0"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertIn("already up to date", res.stdout.decode())
            self.assertEqual(srv.requests, [])

            # 4. Downgrade to 1.0.0
            res = self._run_sh("/bin/sh", ["--version", "1.0.0"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertIn("Downgrading sshc from 1.2.0 to 1.0.0", res.stdout.decode())

            # 5. Uninstall removes installer files but keeps user data.
            res = self._run_sh("/bin/sh", ["--uninstall"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertFalse((home / ".local" / "bin" / "sshc").exists())
            self.assertFalse((home / ".local" / "state" / "sshc" / "install.json").exists())
            self.assertFalse((home / ".config" / "fish" / "conf.d" / "sshc.fish").exists())
            self.assertFalse((home / ".config" / "fish" / "completions" / "sshc.fish").exists())
            self.assertFalse((home / ".local" / "share" / "man" / "man1" / "sshc.1").exists())
            self.assertEqual(ssh_cfg.read_bytes(), b"Host prod\n  HostName 192.0.2.10\n")
            self.assertEqual(app_cfg.read_bytes(), b'lang = "en"\n')
            self.assertEqual(backup_file.read_bytes(), b"Host prod\n")
            self.assertIn("sshc pass", res.stdout.decode())

            # 6. Conflict with existing non-installer sshc on PATH refuses without --force.
            fake_brew = home / "opt" / "homebrew" / "Cellar" / "sshc" / "1.0.0" / "bin"
            fake_brew.mkdir(parents=True)
            fake_bin = fake_brew / "sshc"
            fake_bin.write_text("#!/bin/sh\necho fake\n", encoding="utf-8")
            fake_bin.chmod(0o755)

            srv.requests.clear()
            conflict_env = self._base_env(
                home,
                {"SSHC_DOWNLOAD_BASE": srv.base_url, "PATH": f"{fake_brew}:/usr/bin:/bin"},
            )
            res = self._run_sh("/bin/sh", [], conflict_env)
            self.assertEqual(res.returncode, 1)
            self.assertIn("brew upgrade sshc", res.stderr.decode())
            self.assertEqual(srv.requests, [])
            self.assertFalse((home / ".local" / "bin" / "sshc").exists())

            # With --force it installs and prints PATH shadowing warning.
            res = self._run_sh("/bin/sh", ["--force", "--no-completions", "--no-modify-path"], conflict_env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertTrue((home / ".local" / "bin" / "sshc").is_file())
            self.assertIn("earlier in PATH", res.stderr.decode())

    def test_completion_failure_does_not_rollback(self):
        srv = _MockReleaseServer(self.releases, latest="1.2.0")
        self.addCleanup(srv.close)

        with TemporaryDirectory() as td:
            home = Path(td)
            blocker = home / "not-a-dir"
            blocker.write_text("block", encoding="utf-8")
            env = self._base_env(
                home,
                {
                    "SSHC_DOWNLOAD_BASE": srv.base_url,
                    "XDG_DATA_HOME": str(blocker),
                    "XDG_CONFIG_HOME": str(blocker),
                },
            )
            res = self._run_sh("/bin/sh", ["--no-modify-path"], env)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            self.assertIn("Warning:", res.stderr.decode())
            self.assertTrue((home / ".local" / "bin" / "sshc").is_file())
            self.assertTrue((home / ".local" / "state" / "sshc" / "install.json").is_file())


if __name__ == "__main__":
    unittest.main()
