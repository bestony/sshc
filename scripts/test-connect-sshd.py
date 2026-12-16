"""Exercise the built CLI against a disposable loopback OpenSSH server."""
import argparse
import getpass
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_ready(port, process):
    for _ in range(120):
        if process.poll() is not None:
            raise RuntimeError(f"process exited with {process.returncode} before port {port} opened")
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.5)
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sshc", type=Path)
    parser.add_argument("--sshd", default=shutil.which("sshd") or "/usr/sbin/sshd")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        port = free_port()
        for name in ("host", "client"):
            subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(root/name)], check=True)
        server = root/"sshd_config"
        server.write_text(f'Port {port}\nListenAddress 127.0.0.1\nHostKey "{root.as_posix()}/host"\n'
                          f'AuthorizedKeysFile "{root.as_posix()}/client.pub"\nPidFile "{root.as_posix()}/pid"\n'
                          'PasswordAuthentication no\nPubkeyAuthentication yes\nStrictModes no\n', encoding="utf-8")
        known_hosts = root/"known_hosts"
        known_hosts.write_text(f"[127.0.0.1]:{port} " + (root/"host.pub").read_text(), encoding="utf-8")
        config = root/"client_config"
        config.write_text(f'Host demo\n HostName 127.0.0.1\n Port {port}\n User {getpass.getuser()}\n'
                          f' IdentityFile "{root.as_posix()}/client"\n IdentitiesOnly yes\n'
                          f' BatchMode yes\n UserKnownHostsFile "{known_hosts.as_posix()}"\n StrictHostKeyChecking yes\n' , encoding="utf-8")
        cli = [str(args.sshc.resolve()), "--config", str(config), "connect", "demo", "--"]
        sshd = subprocess.Popen([args.sshd, "-D", "-e", "-f", str(server)])
        try:
            wait_ready(port, sshd).close()
            for command, expected in [("exit 0" if os.name == "nt" else "true", 0), ("exit 3", 3)]:
                status = subprocess.run(cli+[command], timeout=15).returncode
                if status != expected:
                    raise RuntimeError(f"{command}: expected {expected}, got {status}")
            forwarded = free_port()
            tunnel = subprocess.Popen(cli+["-N", "-o", "ExitOnForwardFailure=yes", "-L", f"127.0.0.1:{forwarded}:127.0.0.1:{port}"])
            try:
                with wait_ready(forwarded, tunnel) as stream:
                    stream.sendall(b"SSH-2.0-sshc_fixture\r\n")
                    if not stream.recv(256).startswith(b"SSH-2.0-"):
                        raise RuntimeError("expected SSH banner through local forward")
            finally:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(tunnel.pid)], check=False)
                else:
                    tunnel.terminate()
                tunnel.wait(timeout=10)

            # Also exercise `sshc tunnel add` + `sshc tunnel demo db` against the real sshd.
            tunnel_home = root / "tunnel_home"
            tunnel_ssh = tunnel_home / ".ssh"
            tunnel_ssh.mkdir(parents=True, mode=0o700)
            tunnel_cfg = tunnel_ssh / "config"
            tunnel_cfg.write_text(config.read_text(encoding="utf-8"), encoding="utf-8")
            if os.name != "nt":
                os.chmod(tunnel_cfg, 0o600)
            tunnel_env = os.environ.copy()
            tunnel_env["HOME"] = str(tunnel_home)
            tunnel_env["USERPROFILE"] = str(tunnel_home)
            tunnel_env["XDG_STATE_HOME"] = str(root / "tunnel_state")
            tunnel_env["XDG_CONFIG_HOME"] = str(root / "tunnel_xdg")
            preset_port = free_port()
            subprocess.run(
                [str(args.sshc.resolve()), "tunnel", "add", "demo", "db", "-L", f"127.0.0.1:{preset_port}:127.0.0.1:{port}"],
                env=tunnel_env,
                check=True,
                timeout=15,
            )
            preset_proc = subprocess.Popen(
                [str(args.sshc.resolve()), "--config", str(tunnel_cfg), "tunnel", "demo", "db", "--", "-o", "ExitOnForwardFailure=yes"],
                env=tunnel_env,
            )
            try:
                with wait_ready(preset_port, preset_proc) as stream:
                    stream.sendall(b"SSH-2.0-sshc_tunnel_fixture\r\n")
                    if not stream.recv(256).startswith(b"SSH-2.0-"):
                        raise RuntimeError("expected SSH banner through sshc tunnel preset")
            finally:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(preset_proc.pid)], check=False)
                else:
                    preset_proc.terminate()
                preset_proc.wait(timeout=10)
        finally:
            sshd.terminate()
            sshd.wait(timeout=10)


if __name__ == "__main__":
    main()
