"""End-to-end test for sshc knock and proxy against a disposable loopback OpenSSH server."""
import argparse
import getpass
import hashlib
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp_ready(port, process):
    for _ in range(120):
        if process.poll() is not None:
            raise RuntimeError(f"process exited with {process.returncode} before port {port} opened")
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.5)
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for port {port}")


def pipe_sockets(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class KnockGatekeeper:
    """Listens for a [tcp1, udp2, tcp3] sequence and unlocks a TCP tunnel to sshd_port."""

    def __init__(self, sshd_port, min_interval=0.025):
        self.sshd_port = sshd_port
        self.min_interval = min_interval
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.events = []
        self.unlocked = False
        self.gate_sock = None
        self.threads = []

        self.tcp1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp1.bind(("127.0.0.1", 0))
        self.tcp1.listen(16)
        self.tcp1.settimeout(0.2)
        self.k1 = self.tcp1.getsockname()[1]

        self.udp2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp2.bind(("127.0.0.1", 0))
        self.udp2.settimeout(0.2)
        self.k2 = self.udp2.getsockname()[1]

        self.tcp3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp3.bind(("127.0.0.1", 0))
        self.tcp3.listen(16)
        self.tcp3.settimeout(0.2)
        self.k3 = self.tcp3.getsockname()[1]

        self.gate_port = free_tcp_port()

        for fn in (self._serve_tcp1, self._serve_udp2, self._serve_tcp3):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self.threads.append(t)

    @property
    def sequence(self):
        return [f"tcp:{self.k1}", f"udp:{self.k2}", f"tcp:{self.k3}"]

    def _record(self, proto, port):
        now = time.monotonic()
        with self.lock:
            self.events.append((proto, port, now))
            if self.unlocked or len(self.events) < 3:
                return
            last = self.events[-3:]
            if (
                last[0][0] == "tcp" and last[0][1] == self.k1
                and last[1][0] == "udp" and last[1][1] == self.k2
                and last[2][0] == "tcp" and last[2][1] == self.k3
            ):
                if (last[1][2] - last[0][2]) >= self.min_interval and (last[2][2] - last[1][2]) >= self.min_interval:
                    self._open_gate_locked()

    def _open_gate_locked(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.gate_port))
        sock.listen(16)
        sock.settimeout(0.2)
        self.gate_sock = sock
        self.unlocked = True
        t = threading.Thread(target=self._serve_gate, args=(sock,), daemon=True)
        t.start()
        self.threads.append(t)

    def _serve_tcp1(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.tcp1.accept()
                conn.close()
                self._record("tcp", self.k1)
            except socket.timeout:
                continue
            except OSError:
                break

    def _serve_udp2(self):
        while not self.stop_event.is_set():
            try:
                data, _ = self.udp2.recvfrom(64)
                if data:
                    self._record("udp", self.k2)
            except socket.timeout:
                continue
            except OSError:
                break

    def _serve_tcp3(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.tcp3.accept()
                conn.close()
                self._record("tcp", self.k3)
            except socket.timeout:
                continue
            except OSError:
                break

    def _serve_gate(self, gate_sock):
        while not self.stop_event.is_set():
            try:
                client, _ = gate_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._forward, args=(client,), daemon=True)
            t.start()
            self.threads.append(t)

    def _forward(self, client):
        try:
            upstream = socket.create_connection(("127.0.0.1", self.sshd_port), timeout=5)
        except OSError:
            client.close()
            return
        t1 = threading.Thread(target=pipe_sockets, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pipe_sockets, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        upstream.close()

    def close(self):
        self.stop_event.set()
        for s in (self.tcp1, self.udp2, self.tcp3, self.gate_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def run_checked(cmd, env, timeout=25, cwd=None):
    res = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {cmd}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sshc", type=Path)
    parser.add_argument("--sshd", default=shutil.which("sshd") or "/usr/sbin/sshd")
    args = parser.parse_args()

    sshc_bin = args.sshc.resolve()
    base_env = os.environ.copy()
    base_env["SSHC_LANG"] = "en"
    base_env.pop("SSHC_CONFIG", None)

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        bin_dir = root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        exe_name = "sshc.exe" if os.name == "nt" else "sshc"
        installed_sshc = bin_dir / exe_name
        shutil.copy2(sshc_bin, installed_sshc)
        base_env["PATH"] = str(bin_dir) + os.pathsep + base_env.get("PATH", "")
        sshd_port = free_tcp_port()
        for name in ("host", "client"):
            subprocess.run(
                ["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(root / name)],
                check=True,
            )

        sshd_cfg = root / "sshd_config"
        sshd_cfg.write_text(
            f'Port {sshd_port}\n'
            f'ListenAddress 127.0.0.1\n'
            f'HostKey "{root.as_posix()}/host"\n'
            f'AuthorizedKeysFile "{root.as_posix()}/client.pub"\n'
            f'PidFile "{root.as_posix()}/pid"\n'
            f'PasswordAuthentication no\n'
            f'PubkeyAuthentication yes\n'
            f'StrictModes no\n'
            f'Subsystem sftp internal-sftp\n',
            encoding="utf-8",
        )

        gates = {
            "web-knock": KnockGatekeeper(sshd_port),
            "web-ssh": KnockGatekeeper(sshd_port),
            "web-scp": KnockGatekeeper(sshd_port),
            "web-connect": KnockGatekeeper(sshd_port),
            "web-bad": KnockGatekeeper(sshd_port),
        }

        host_pub = (root / "host.pub").read_text(encoding="utf-8").strip()
        known_hosts = root / "known_hosts"
        known_lines = [f"[127.0.0.1]:{g.gate_port} {host_pub}" for g in gates.values()]
        known_hosts.write_text("\n".join(known_lines) + "\n", encoding="utf-8")

        # Put SSH config in a directory containing spaces to verify path quoting/propagation.
        cfg_dir = root / "config with spaces"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = cfg_dir / "ssh config"
        user = getpass.getuser()
        common_opts = (
            f'    HostName 127.0.0.1\n'
            f'    User {user}\n'
            f'    IdentityFile "{root.as_posix()}/client"\n'
            f'    IdentitiesOnly yes\n'
            f'    BatchMode yes\n'
            f'    UserKnownHostsFile "{known_hosts.as_posix()}"\n'
            f'    StrictHostKeyChecking yes\n'
        )
        blocks = []
        for alias, g in gates.items():
            blocks.append(f"Host {alias}\n    Port {g.gate_port}\n{common_opts}")
        cfg_path.write_text("\n".join(blocks), encoding="utf-8")

        # Configure each host via `sshc knock set` to exercise real CLI editing + ProxyCommand wiring.
        env_state = base_env.copy()
        env_state["XDG_STATE_HOME"] = str(root / "state")
        for alias in ("web-knock", "web-ssh", "web-scp", "web-connect"):
            run_checked(
                [str(sshc_bin), "--config", str(cfg_path), "knock", "set", alias, *gates[alias].sequence, "--delay", "50ms"],
                env=env_state,
            )
        # Deliberately wrong order for web-bad so the gate never opens.
        bad_gate = gates["web-bad"]
        run_checked(
            [str(sshc_bin), "--config", str(cfg_path), "knock", "set", "web-bad",
             f"tcp:{bad_gate.k3}", f"tcp:{bad_gate.k1}", f"udp:{bad_gate.k2}", "--delay", "20ms"],
            env=env_state,
        )

        sshd = subprocess.Popen([args.sshd, "-D", "-e", "-f", str(sshd_cfg)])
        scp_remote_name = f"sshc-knock-e2e-{os.getpid()}-{uuid.uuid4().hex[:8]}.bin"
        scp_remote_path = Path.home() / scp_remote_name
        try:
            wait_tcp_ready(sshd_port, sshd).close()

            # 1. Standalone `sshc knock` unlocks web-knock and reports open.
            res = run_checked([str(sshc_bin), "--config", str(cfg_path), "knock", "web-knock"], env=base_env)
            if "now open" not in res.stdout or not gates["web-knock"].unlocked:
                raise RuntimeError(f"standalone knock failed: stdout={res.stdout!r} unlocked={gates['web-knock'].unlocked}")

            # 2. Direct `ssh` triggers ProxyCommand `sshc proxy` using SSHC_CONFIG.
            ssh_env = base_env.copy()
            ssh_env["SSHC_CONFIG"] = str(cfg_path)
            remote_cmd = "echo sshc-knock-ok"
            res = run_checked(["ssh", "-F", str(cfg_path), "web-ssh", remote_cmd], env=ssh_env)
            if "sshc-knock-ok" not in res.stdout or not gates["web-ssh"].unlocked:
                raise RuntimeError(f"direct ssh knock failed: stdout={res.stdout!r} unlocked={gates['web-ssh'].unlocked}")

            # 3. Direct `scp` transfers a 256 KiB binary file with NUL/CRLF/ANSI bytes and exact SHA-256 match.
            payload = bytearray(256 * 1024)
            for i in range(len(payload)):
                payload[i] = i % 256
            payload[0:12] = b"\x00\r\n\n\r\x1b[31m\xff\xfe"
            src_bin = root / "payload.bin"
            src_bin.write_bytes(payload)
            want_sha = hashlib.sha256(payload).hexdigest()

            run_checked(["scp", "-F", str(cfg_path), "payload.bin", f"web-scp:{scp_remote_name}"], env=ssh_env, timeout=40, cwd=str(root))
            if not gates["web-scp"].unlocked:
                raise RuntimeError("scp gatekeeper was not unlocked via knock")
            if not scp_remote_path.exists():
                raise RuntimeError(f"scp destination missing: {scp_remote_path}")
            got_sha = hashlib.sha256(scp_remote_path.read_bytes()).hexdigest()
            if got_sha != want_sha:
                raise RuntimeError(f"scp binary checksum mismatch: got {got_sha}, want {want_sha}")

            # 4. `sshc --config <path with spaces> connect` propagates SSHC_CONFIG to child ssh -> sshc proxy.
            connect_env = base_env.copy()
            connect_env.pop("SSHC_CONFIG", None)
            res = run_checked(
                [str(sshc_bin), "--config", str(cfg_path), "connect", "web-connect", "--", remote_cmd],
                env=connect_env,
            )
            if "sshc-knock-ok" not in res.stdout or not gates["web-connect"].unlocked:
                raise RuntimeError(f"sshc connect knock failed: stdout={res.stdout!r} unlocked={gates['web-connect'].unlocked}")

            # 5. Wrong knock sequence fails with ssh exit 255 and shows proxy reason on stderr.
            bad_res = subprocess.run(
                ["ssh", "-F", str(cfg_path), "web-bad", remote_cmd],
                env=ssh_env,
                capture_output=True,
                text=True,
                timeout=25,
            )
            if bad_res.returncode != 255 or bad_gate.unlocked or "did not open" not in bad_res.stderr:
                raise RuntimeError(
                    f"expected ssh exit 255 with proxy diagnostic, got rc={bad_res.returncode} "
                    f"unlocked={bad_gate.unlocked} stderr={bad_res.stderr!r}"
                )

            print("test-knock-sshd: all 5 E2E checks passed!")
        finally:
            if scp_remote_path.exists():
                try:
                    scp_remote_path.unlink()
                except OSError:
                    pass
            for g in gates.values():
                g.close()
            sshd.terminate()
            sshd.wait(timeout=10)


if __name__ == "__main__":
    main()
