"""Generate deterministic shell completion scripts for release packaging."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

SHELL_OUTPUTS = (
    ("bash", "sshc.bash", "bash completion V2 for sshc"),
    ("zsh", "_sshc", "#compdef sshc"),
    ("fish", "sshc.fish", "# fish completion for sshc"),
    ("powershell", "sshc.ps1", "Register-ArgumentCompleter -CommandName 'sshc'"),
)


def normalize_script(raw: bytes, shell: str, marker: str) -> bytes:
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{shell} completion unexpectedly contains UTF-8 BOM")
    text = raw.decode("utf-8").replace("\r\n", "\n")
    if "\x1b" in text:
        raise ValueError(f"{shell} completion unexpectedly contains ANSI escapes")
    if not text.strip() or marker not in text:
        raise ValueError(f"{shell} completion missing expected marker {marker!r}")
    if not text.endswith("\n"):
        text += "\n"
    return text.encode("utf-8")


def generate(out_dir: Path, binary: Path | None = None, repo_root: Path | None = None) -> list[Path]:
    root = repo_root or Path.cwd()
    out_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        home = tmp_path / "home"
        home.mkdir()
        exe = binary
        if exe is None:
            exe_name = "sshc.exe" if os.name == "nt" else "sshc"
            exe = tmp_path / exe_name
            subprocess.run(
                ["go", "build", "-o", str(exe), "./cmd/sshc"],
                cwd=root,
                check=True,
            )

        env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "SSHC_CONFIG",
                "SSHC_OUTPUT",
                "SSHC_LANG",
                "SSHC_DEPRECATED",
                "SSHC_COMPAT",
                "CLICOLOR_FORCE",
            }
        }
        env.update(
            {
                "HOME": str(home),
                "USERPROFILE": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "SSHC_LANG": "en",
                "NO_COLOR": "1",
            }
        )

        written: list[Path] = []
        for shell, filename, marker in SHELL_OUTPUTS:
            result = subprocess.run(
                [str(exe), "completion", shell],
                env=env,
                capture_output=True,
                check=True,
            )
            if result.stderr:
                raise RuntimeError(
                    f"sshc completion {shell} wrote unexpected stderr: {result.stderr.decode('utf-8', 'replace')}"
                )
            content = normalize_script(result.stdout, shell, marker)
            dest = out_dir / filename
            dest.write_bytes(content)
            os.chmod(dest, 0o644)
            written.append(dest)
        return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate shell completion scripts into a directory.")
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--binary", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.out_dir.exists():
        shutil.rmtree(args.out_dir)
    generate(args.out_dir, binary=args.binary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
