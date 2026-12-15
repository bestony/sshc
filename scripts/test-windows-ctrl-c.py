"""Broadcast CTRL_C_EVENT in a private Windows console and check the child's exit."""
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def exercise(sshc, root):
    # Handle the broadcast locally without disabling Ctrl+C in descendants.
    signal.signal(signal.SIGINT, lambda *_: None)
    ready = root / "ready"
    env = dict(os.environ, PATH=str(root), SSH_WAIT_INTERRUPT=str(ready))
    with subprocess.Popen([sshc, "--config", str(root / "config"), "connect", "db"], env=env) as parent:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if parent.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("ssh did not become ready")
                time.sleep(0.02)
            if not ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0):
                raise ctypes.WinError()
            status = parent.wait(timeout=10)
            if status != 47:
                raise RuntimeError(f"expected the SSH child's interrupt status 47, got {status}")
        finally:
            if parent.poll() is None:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(parent.pid)], check=False)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        exercise(sys.argv[1], Path(sys.argv[2]))
    else:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "config").write_text("Host db\n", encoding="ascii")
            subprocess.run(["go", "build", "-o", str(root / "ssh.exe"), "./internal/cli/testdata/fake_ssh.go"], check=True)
            subprocess.run([sys.executable, __file__, str(Path(sys.argv[1]).resolve()), temp],
                           creationflags=subprocess.CREATE_NEW_CONSOLE, check=True, timeout=30)
