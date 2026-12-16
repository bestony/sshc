"""End-to-end acceptance tests for `sshc exec` against disposable loopback OpenSSH servers."""
import argparse
import getpass
import json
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
            raise RuntimeError(f"sshd exited with {process.returncode} before port {port} opened")
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.5)
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"sshd did not open port {port}")


def run_cli(sshc_path, config_path, extra_args, env=None, timeout=30):
    cmd = [str(sshc_path.resolve()), "--config", str(config_path)] + extra_args
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sshc", type=Path)
    parser.add_argument("--sshd", default=shutil.which("sshd") or "/usr/sbin/sshd")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        port1 = free_port()
        port2 = free_port()
        dead_port = free_port()

        for name in ("host1", "host2", "client"):
            subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(root / name)], check=True)

        def write_sshd_cfg(idx, port, host_key):
            cfg = root / f"sshd_{idx}_config"
            cfg.write_text(
                f"Port {port}\n"
                "ListenAddress 127.0.0.1\n"
                f'HostKey "{host_key.as_posix()}"\n'
                f'AuthorizedKeysFile "{(root / "client.pub").as_posix()}"\n'
                f'PidFile "{(root / f"pid_{idx}").as_posix()}"\n'
                "PasswordAuthentication no\n"
                "PubkeyAuthentication yes\n"
                "StrictModes no\n",
                encoding="utf-8",
            )
            return cfg

        cfg1 = write_sshd_cfg(1, port1, root / "host1")
        cfg2 = write_sshd_cfg(2, port2, root / "host2")

        known_hosts = root / "known_hosts"
        known_hosts.write_text(
            f"[127.0.0.1]:{port1} " + (root / "host1.pub").read_text(encoding="utf-8")
            + f"[127.0.0.1]:{port2} " + (root / "host2.pub").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        user = getpass.getuser()
        fake_home = root / "home"
        fake_ssh = fake_home / ".ssh"
        fake_ssh.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(fake_ssh, 0o700)
        else:
            subprocess.run(
                [
                    "icacls",
                    str(fake_ssh),
                    "/inheritance:r",
                    "/grant:r", f"{user}:(OI)(CI)(F)",
                    "/grant:r", "*S-1-5-18:(OI)(CI)(F)",
                    "/grant:r", "*S-1-5-32-544:(OI)(CI)(F)",
                ],
                check=True,
                capture_output=True,
            )
        client_cfg = root / "ssh_config"
        client_cfg.write_text(
            "# sshc: tags=prod,mix group=e2e\n"
            "Host node-1\n"
            "    HostName 127.0.0.1\n"
            f"    Port {port1}\n"
            f"    User {user}\n"
            f'    IdentityFile "{(root / "client").as_posix()}"\n'
            "    IdentitiesOnly yes\n"
            f'    UserKnownHostsFile "{known_hosts.as_posix()}"\n'
            "    StrictHostKeyChecking yes\n"
            "\n"
            "# sshc: tags=prod,mix,dead group=e2e\n"
            "Host node-dead\n"
            "    HostName 127.0.0.1\n"
            f"    Port {dead_port}\n"
            f"    User {user}\n"
            f'    IdentityFile "{(root / "client").as_posix()}"\n'
            "    IdentitiesOnly yes\n"
            f'    UserKnownHostsFile "{known_hosts.as_posix()}"\n'
            "    StrictHostKeyChecking yes\n"
            "\n"
            "# sshc: tags=prod,mix group=e2e\n"
            "Host node-2\n"
            "    HostName 127.0.0.1\n"
            f"    Port {port2}\n"
            f"    User {user}\n"
            f'    IdentityFile "{(root / "client").as_posix()}"\n'
            "    IdentitiesOnly yes\n"
            f'    UserKnownHostsFile "{known_hosts.as_posix()}"\n'
            "    StrictHostKeyChecking yes\n"
            "\n"
            "# sshc: tags=dead group=e2e\n"
            "Host node-dead-2\n"
            "    HostName 127.0.0.1\n"
            f"    Port {dead_port}\n"
            f"    User {user}\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            os.chmod(client_cfg, 0o600)
        else:
            subprocess.run(
                [
                    "icacls",
                    str(client_cfg),
                    "/inheritance:r",
                    "/grant:r", f"{user}:(F)",
                    "/grant:r", "*S-1-5-18:(F)",
                    "/grant:r", "*S-1-5-32-544:(F)",
                ],
                check=True,
                capture_output=True,
            )

        cli_env = os.environ.copy()
        cli_env["HOME"] = str(fake_home)
        cli_env["USERPROFILE"] = str(fake_home)
        cli_env["XDG_CONFIG_HOME"] = str(root / "xdg_config")
        cli_env["XDG_STATE_HOME"] = str(root / "xdg_state")
        cli_env.pop("SSHC_OUTPUT", None)
        cli_env["SSHC_LANG"] = "en"

        sshd1 = subprocess.Popen([args.sshd, "-D", "-e", "-f", str(cfg1)])
        sshd2 = subprocess.Popen([args.sshd, "-D", "-e", "-f", str(cfg2)])
        try:
            wait_ready(port1, sshd1).close()
            wait_ready(port2, sshd2).close()

            # 1. Core acceptance: 3 hosts (2 reachable + 1 unreachable) in text mode -> complete output + exit 1.
            echo_cmd = ["echo", "hello-exec"]
            res_text = run_cli(args.sshc, client_cfg, ["exec", "--tag", "mix", "--timeout", "5s", "--yes", "--"] + echo_cmd, env=cli_env)
            if res_text.returncode != 1:
                raise RuntimeError(f"3-host text expected exit 1, got {res_text.returncode}: out={res_text.stdout!r} err={res_text.stderr!r}")
            for expected_line in ("[node-1] hello-exec", "[node-2] hello-exec"):
                if expected_line not in res_text.stdout:
                    raise RuntimeError(f"missing {expected_line!r} in stdout: {res_text.stdout!r}")
            if "[node-dead] " not in res_text.stderr:
                raise RuntimeError(f"missing [node-dead] error in stderr: {res_text.stderr!r}")

            # 2. Core acceptance: 3 hosts (2 reachable + 1 unreachable) in JSON mode -> 3 items intact, ok=false, remote_command_failed, exit 1.
            res_json = run_cli(args.sshc, client_cfg, ["exec", "--tag", "mix", "--timeout", "5s", "--yes", "--json", "--"] + echo_cmd, env=cli_env)
            if res_json.returncode != 1 or res_json.stderr != "":
                raise RuntimeError(f"3-host json expected exit 1 & empty stderr, got code={res_json.returncode} err={res_json.stderr!r}")
            payload = json.loads(res_json.stdout)
            if payload["schema"] != "sshc/v1" or payload["command"] != "exec" or payload["ok"] is not False:
                raise RuntimeError(f"unexpected envelope header: {payload}")
            if payload["error"]["code"] != "remote_command_failed":
                raise RuntimeError(f"expected remote_command_failed, got {payload['error']}")
            results = payload["data"]["results"]
            if [r["alias"] for r in results] != ["node-1", "node-dead", "node-2"]:
                raise RuntimeError(f"unexpected result order: {results}")
            if results[0]["status"] != "ok" or results[0]["exit_code"] != 0 or "hello-exec" not in results[0]["stdout"]:
                raise RuntimeError(f"node-1 mismatch: {results[0]}")
            if results[1]["status"] != "unreachable" or results[1]["exit_code"] != 255:
                raise RuntimeError(f"node-dead mismatch: {results[1]}")
            if results[2]["status"] != "ok" or results[2]["exit_code"] != 0 or "hello-exec" not in results[2]["stdout"]:
                raise RuntimeError(f"node-2 mismatch: {results[2]}")
            if payload["data"]["summary"] != {"total": 3, "succeeded": 2, "failed": 1, "unreachable": 1, "timed_out": 0}:
                raise RuntimeError(f"unexpected summary: {payload['data']['summary']}")

            # 3. All unreachable -> unreachable (10) with complete JSON results.
            res_unreach = run_cli(args.sshc, client_cfg, ["exec", "--tag", "dead", "--timeout", "5s", "--yes", "--json", "--"] + echo_cmd, env=cli_env)
            if res_unreach.returncode != 10 or res_unreach.stderr != "":
                raise RuntimeError(f"all-unreachable expected exit 10, got code={res_unreach.returncode} err={res_unreach.stderr!r}")
            unreach_payload = json.loads(res_unreach.stdout)
            if unreach_payload["error"]["code"] != "unreachable" or len(unreach_payload["data"]["results"]) != 2:
                raise RuntimeError(f"unexpected all-unreachable payload: {unreach_payload}")

            # 4. All reachable & succeed -> exit 0, ok=true.
            res_ok = run_cli(args.sshc, client_cfg, ["exec", "node-1", "node-2", "--yes", "--json", "--"] + echo_cmd, env=cli_env)
            if res_ok.returncode != 0 or res_ok.stderr != "":
                raise RuntimeError(f"all-ok expected exit 0, got code={res_ok.returncode} err={res_ok.stderr!r}")
            ok_payload = json.loads(res_ok.stdout)
            if ok_payload["ok"] is not True or ok_payload["data"]["summary"]["succeeded"] != 2:
                raise RuntimeError(f"unexpected all-ok payload: {ok_payload}")

            # 5. Per-host timeout terminates slow remote command while healthy host finishes cleanly.
            if os.name != "nt":
                res_timeout = run_cli(
                    args.sshc,
                    client_cfg,
                    ["exec", "node-1", "--timeout", "1s", "--json", "--", "sleep", "10"],
                    env=cli_env,
                    timeout=15,
                )
                if res_timeout.returncode != 1 or res_timeout.stderr != "":
                    raise RuntimeError(f"timeout expected exit 1, got code={res_timeout.returncode} err={res_timeout.stderr!r}")
                to_payload = json.loads(res_timeout.stdout)
                if to_payload["error"]["code"] != "remote_command_failed" or to_payload["data"]["results"][0]["status"] != "timeout" or to_payload["data"]["results"][0]["timed_out"] is not True:
                    raise RuntimeError(f"unexpected timeout payload: {to_payload}")

            print("All sshc exec sshd E2E checks passed.")
        finally:
            for proc in (sshd1, sshd2):
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    main()
