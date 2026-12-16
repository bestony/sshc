"""End-to-end acceptance tests for `sshc askpass` against real password-only OpenSSH sshd.

Verifies all three acceptance criteria with NO DISPLAY set:
1. Both `sshc connect` and direct `scp` (via `sshc askpass init`) auto-login to a password-only sshd.
2. When the saved password is wrong, askpass auto-tries once (leaving a 0600 marker in
   $XDG_STATE_HOME/sshc/askpass/), and delegates the 2nd prompt to the user on the PTY
   (or fails non-zero when no PTY is attached).
3. Through a ProxyJump bastion (even when bastion also has `# sshc: auth=password` and a saved
   password), sshc does NOT auto-fill the bastion prompt (delegates to the PTY) and ONLY
   auto-fills the target host prompt.
"""
import argparse
import json
import os
from pathlib import Path
import pty
import select
import shutil
import socket
import subprocess
import tempfile
import time


BASTION_USER = "bastionuser"
BASTION_PASS = "synthetic-bastion-pass-1"
TARGET_USER = "targetuser"
TARGET_PASS = "synthetic-target-pass-2"
WRONG_PASS = "synthetic-wrong-pass-0"


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_ssh_banner(port, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                s.settimeout(1.0)
                banner = s.recv(128)
                if banner.startswith(b"SSH-2.0-"):
                    return
        except OSError:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"timed out waiting for SSH banner on 127.0.0.1:{port}")


def run_pty_interaction(argv, env, interactions, timeout=20.0):
    """Run argv attached to a real controlling PTY, responding to ordered (needle, reply) pairs."""
    master_fd, slave_fd = pty.openpty()

    def make_ctty():
        import fcntl
        import termios
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        argv,
        env=env,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=make_ctty,
        close_fds=True,
    )
    os.close(slave_fd)

    buf = bytearray()
    step = 0
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"PTY interaction timed out at step {step}; transcript:\n{buf.decode('utf-8', 'replace')}")
            r, _, _ = select.select([master_fd], [], [], min(0.1, remaining))
            if r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    buf.extend(chunk)
                    text = buf.decode("utf-8", "replace")
                    if step < len(interactions):
                        needle, reply = interactions[step]
                        if needle in text:
                            time.sleep(0.06)
                            os.write(master_fd, reply.encode("utf-8"))
                            step += 1
            if proc.poll() is not None:
                # Drain any remaining bytes.
                for _ in range(10):
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                break
    finally:
        os.close(master_fd)

    return proc.returncode, buf.decode("utf-8", "replace"), step


def build_test_driver(repo_root: Path, out_bin: Path):
    cmd = ["go", "test", "-c", "-o", str(out_bin), "./internal/cli"]
    res = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"build askpass test driver failed:\n{res.stdout}\n{res.stderr}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--image", default="alpine:3.21", help="Docker image with apk or openssh-server")
    parser.add_argument("--apk-mirror", default="", help="Optional Alpine apk mirror base URL (e.g. https://mirrors.aliyun.com/alpine)")
    args = parser.parse_args()

    if not shutil.which("docker"):
        raise RuntimeError("docker is required to run real password-only sshd acceptance tests")

    bastion_port = free_port()
    target_port = free_port()

    with tempfile.TemporaryDirectory(prefix="sshc-askpass-e2e-") as tmp:
        root = Path(tmp)
        driver_bin = root / "sshc"
        build_test_driver(args.repo, driver_bin)

        mirror_setup = ""
        if args.apk_mirror:
            m = args.apk_mirror.rstrip("/")
            mirror_setup = f"sed -i 's|https\\?://dl-cdn.alpinelinux.org/alpine|{m}|g' /etc/apk/repositories\n"

        # Boot a disposable Alpine container running two real password-only OpenSSH sshd servers.
        container_script = f"""
set -eu
{mirror_setup}apk add --no-cache openssh-server openssh-sftp-server >/dev/null
adduser -D {BASTION_USER}
adduser -D {TARGET_USER}
echo '{BASTION_USER}:{BASTION_PASS}' | chpasswd
echo '{TARGET_USER}:{TARGET_PASS}' | chpasswd
ssh-keygen -A >/dev/null 2>&1
cat >/etc/ssh/sshd_bastion <<'EOF'
Port {bastion_port}
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
AllowTcpForwarding yes
PermitOpen any
PidFile /tmp/sshd_bastion.pid
EOF
cat >/etc/ssh/sshd_target <<'EOF'
Port {target_port}
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
Subsystem sftp /usr/lib/ssh/sftp-server
PidFile /tmp/sshd_target.pid
EOF
/usr/sbin/sshd -f /etc/ssh/sshd_bastion
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_target
"""
        cname = f"sshc-askpass-sshd-{os.getpid()}"
        docker_cmd = [
            "docker", "run", "-d", "--rm", "--name", cname,
            "-p", f"127.0.0.1:{bastion_port}:{bastion_port}",
            "-p", f"127.0.0.1:{target_port}:{target_port}",
            "--entrypoint", "sh",
            args.image, "-c", container_script,
        ]
        run_res = subprocess.run(docker_cmd, capture_output=True, text=True)
        if run_res.returncode != 0:
            raise RuntimeError(f"failed to start sshd container: {run_res.stderr}")

        try:
            wait_ssh_banner(bastion_port, timeout=45.0)
            wait_ssh_banner(target_port, timeout=45.0)

            home = root / "home"
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(parents=True, mode=0o700)
            state_dir = root / "state"
            xdg_cfg = root / "xdg-cfg"
            secret_file = root / "secrets.json"

            # Fetch real host keys via ssh-keyscan so StrictHostKeyChecking yes passes cleanly.
            known_hosts = root / "known_hosts"
            kh_lines = []
            for p in (bastion_port, target_port):
                scan = subprocess.run(
                    ["ssh-keyscan", "-p", str(p), "-t", "ed25519", "127.0.0.1"],
                    capture_output=True, text=True, check=True, timeout=10,
                )
                kh_lines.append(scan.stdout)
            known_hosts.write_text("".join(kh_lines), encoding="utf-8")

            cfg_file = ssh_dir / "config"
            cfg_file.write_text(
                f"# sshc: auth=password\n"
                f"Host bastion\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {bastion_port}\n"
                f"  User {BASTION_USER}\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n\n"
                f"# sshc: auth=password\n"
                f"Host target\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {target_port}\n"
                f"  User {TARGET_USER}\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n\n"
                f"# sshc: auth=password\n"
                f"Host target-via-jump\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {target_port}\n"
                f"  User {TARGET_USER}\n"
                f"  ProxyJump bastion\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n",
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)

            # NOTE: target and target-via-jump share user@host! Use separate config files
            # so each test has an unambiguous user@host (and also verify multi-alias conflict!).
            direct_cfg = root / "direct.conf"
            direct_cfg.write_text(
                f"# sshc: auth=password\n"
                f"Host target\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {target_port}\n"
                f"  User {TARGET_USER}\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n",
                encoding="utf-8",
            )
            os.chmod(direct_cfg, 0o600)

            jump_cfg = root / "jump.conf"
            jump_cfg.write_text(
                f"# sshc: auth=password\n"
                f"Host bastion\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {bastion_port}\n"
                f"  User {BASTION_USER}\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n\n"
                f"# sshc: auth=password\n"
                f"Host target-jump\n"
                f"  HostName 127.0.0.1\n"
                f"  Port {target_port}\n"
                f"  User {TARGET_USER}\n"
                f"  ProxyJump bastion\n"
                f"  PreferredAuthentications password\n"
                f"  PubkeyAuthentication no\n"
                f"  UserKnownHostsFile {known_hosts}\n"
                f"  StrictHostKeyChecking yes\n",
                encoding="utf-8",
            )
            os.chmod(jump_cfg, 0o600)

            def base_env():
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(xdg_cfg),
                    "XDG_STATE_HOME": str(state_dir),
                    "SSHC_LANG": "en",
                    "SSHC_TEST_ASKPASS_DRIVER": "1",
                    "SSHC_TEST_SECRET_FILE": str(secret_file),
                }
                # Explicitly omit DISPLAY and SSH_AUTH_SOCK!
                return env

            def write_secrets(data: dict):
                secret_file.write_text(json.dumps(data), encoding="utf-8")

            # ------------------------------------------------------------------
            # Acceptance 1a: `sshc connect` auto-login without DISPLAY or TTY
            # ------------------------------------------------------------------
            write_secrets({
                f"{BASTION_USER}@127.0.0.1:{bastion_port}": BASTION_PASS,
                f"{TARGET_USER}@127.0.0.1:{target_port}": TARGET_PASS,
            })
            res = subprocess.run(
                [str(driver_bin), "--config", str(direct_cfg), "connect", "target", "--", "echo", "CONNECT_AUTO_OK"],
                env=base_env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode != 0 or "CONNECT_AUTO_OK" not in res.stdout:
                raise RuntimeError(f"Acceptance 1a (connect) failed: rc={res.returncode} out={res.stdout!r} err={res.stderr!r}")
            print("PASS Acceptance 1a: sshc connect auto-login on password-only sshd (no DISPLAY)")

            # ------------------------------------------------------------------
            # Acceptance 1b: direct `scp` after eval "$(sshc askpass init)"
            # ------------------------------------------------------------------
            init_res = subprocess.run(
                [str(driver_bin), "askpass", "init", "--shell", "bash"],
                env=base_env(),
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            src_file = root / "payload.bin"
            dst_file = root / "downloaded.bin"
            payload = b"sshc-askpass-scp-acceptance-payload-2026\n" * 64
            src_file.write_bytes(payload)

            scp_env = base_env()
            scp_env["SSHC_CONFIG"] = str(direct_cfg)
            scp_script = (
                f"{init_res.stdout}\n"
                f'scp -F "{direct_cfg}" "{src_file}" target:/tmp/askpass_test.bin\n'
                f'scp -F "{direct_cfg}" target:/tmp/askpass_test.bin "{dst_file}"\n'
            )
            scp_res = subprocess.run(
                ["bash", "-eu", "-c", scp_script],
                env=scp_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            if scp_res.returncode != 0 or dst_file.read_bytes() != payload:
                raise RuntimeError(f"Acceptance 1b (scp) failed: rc={scp_res.returncode} out={scp_res.stdout!r} err={scp_res.stderr!r}")
            print("PASS Acceptance 1b: direct scp upload+download auto-login via `sshc askpass init`")

            # Verify 0600 marker permissions in $XDG_STATE_HOME/sshc/askpass/
            askpass_state = state_dir / "sshc" / "askpass"
            marks = list(askpass_state.glob("*.mark"))
            if not marks:
                raise RuntimeError(f"expected marker files in {askpass_state}")
            if (askpass_state.stat().st_mode & 0o777) != 0o700:
                raise RuntimeError(f"askpass state dir mode = {oct(askpass_state.stat().st_mode & 0o777)}, want 0o700")
            for m in marks:
                if (m.stat().st_mode & 0o777) != 0o600:
                    raise RuntimeError(f"marker {m} mode = {oct(m.stat().st_mode & 0o777)}, want 0o600")
            print(f"PASS State marker check: {len(marks)} markers with 0600 inside 0700 {askpass_state}")

            # ------------------------------------------------------------------
            # Acceptance 2: Wrong password tries ONCE, 2nd prompt asks user on PTY
            # ------------------------------------------------------------------
            write_secrets({
                f"{TARGET_USER}@127.0.0.1:{target_port}": WRONG_PASS,
            })
            # 2a: Without PTY/CTTY, 2nd prompt refuses non-zero instead of looping wrong password.
            no_tty_res = subprocess.run(
                [str(driver_bin), "--config", str(direct_cfg), "connect", "target", "--", "echo", "SHOULD_NOT_RUN"],
                env=base_env(),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if no_tty_res.returncode == 0 or "SHOULD_NOT_RUN" in no_tty_res.stdout:
                raise RuntimeError(f"Acceptance 2a (non-TTY wrong pass) unexpectedly succeeded: {no_tty_res}")

            # 2b: With PTY, 1st prompt auto-tries WRONG_PASS, 2nd prompt asks user on PTY, user enters TARGET_PASS -> succeeds!
            rc_retry, transcript_retry, steps_retry = run_pty_interaction(
                [str(driver_bin), "--config", str(direct_cfg), "connect", "target", "--", "echo", "RETRY_MANUAL_OK"],
                env=base_env(),
                interactions=[(f"{TARGET_USER}@127.0.0.1's password:", TARGET_PASS + "\n")],
            )
            if rc_retry != 0 or steps_retry != 1 or "RETRY_MANUAL_OK" not in transcript_retry:
                raise RuntimeError(
                    f"Acceptance 2b (PTY wrong password retry) failed: rc={rc_retry} steps={steps_retry}\n{transcript_retry}"
                )
            if TARGET_PASS in transcript_retry:
                raise RuntimeError(f"Acceptance 2b leaked typed password to PTY output:\n{transcript_retry}")
            print("PASS Acceptance 2: wrong password tried once, 2nd prompt delegated to user (no echo) -> succeeded")

            # ------------------------------------------------------------------
            # Acceptance 3: ProxyJump bastion NOT auto-filled (even with auth=password!),
            # target host IS auto-filled automatically!
            # ------------------------------------------------------------------
            write_secrets({
                f"{BASTION_USER}@127.0.0.1:{bastion_port}": BASTION_PASS,
                f"{TARGET_USER}@127.0.0.1:{target_port}": TARGET_PASS,
            })
            rc_jump, transcript_jump, steps_jump = run_pty_interaction(
                [str(driver_bin), "--config", str(jump_cfg), "connect", "target-jump", "--", "echo", "JUMP_TARGET_AUTO_OK"],
                env=base_env(),
                interactions=[(f"{BASTION_USER}@127.0.0.1's password:", BASTION_PASS + "\n")],
            )
            if rc_jump != 0 or steps_jump != 1 or "JUMP_TARGET_AUTO_OK" not in transcript_jump:
                raise RuntimeError(
                    f"Acceptance 3 (ProxyJump) failed: rc={rc_jump} steps={steps_jump}\n{transcript_jump}"
                )
            if f"{TARGET_USER}@127.0.0.1's password:" in transcript_jump:
                raise RuntimeError(f"Acceptance 3 should have auto-filled target without prompting user:\n{transcript_jump}")
            if BASTION_PASS in transcript_jump or TARGET_PASS in transcript_jump:
                raise RuntimeError(f"Acceptance 3 leaked password to PTY output:\n{transcript_jump}")
            print("PASS Acceptance 3: ProxyJump bastion delegated to user, target host auto-filled")

            # ------------------------------------------------------------------
            # Bonus check: Multi-alias conflict emits warning and skips auto-fill
            # ------------------------------------------------------------------
            ambig_res = subprocess.run(
                [str(driver_bin), "--config", str(cfg_file), "connect", "target", "--", "echo", "SHOULD_NOT_AUTO"],
                env=base_env(),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if ambig_res.returncode == 0 or "ambiguous_askpass_host" not in ambig_res.stderr:
                raise RuntimeError(f"Ambiguity check failed: rc={ambig_res.returncode} err={ambig_res.stderr!r}")
            print("PASS Ambiguity safeguard: multi-alias user@host warned and refused auto-fill")
        finally:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)


if __name__ == "__main__":
    main()
