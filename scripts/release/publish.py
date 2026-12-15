"""Publish a verified set of assets through a retryable GitHub Release draft."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from archives import verify
from notes import TAG


def gh(*args, check=True):
    return subprocess.run(["gh", "release", *args], text=True, capture_output=True, check=check)


def publish(tag, notes_path, paths, run=gh):
    if not TAG.fullmatch(tag):
        raise ValueError(f"invalid tag: {tag}")
    notes = notes_path.read_text(encoding="utf-8")
    expected = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}

    def inspect(check=True):
        result = run("view", tag, "--json", "tagName,isDraft,body,assets", check=check)
        if result.returncode:
            if "release not found" in result.stderr.lower():
                return None
            raise RuntimeError(result.stderr)
        data = json.loads(result.stdout)
        if data["tagName"] != tag:
            raise ValueError("unexpected release tag")
        return data

    def assets(release):
        return {asset["name"]: asset.get("digest") for asset in release["assets"]}

    release = inspect(check=False)
    if release is None:
        run("create", tag, "--draft", "--verify-tag", "--title", tag, "--notes-file", str(notes_path))
        release = inspect()
    if not release["isDraft"]:
        if assets(release) != expected or release["body"] != notes:
            raise ValueError("published release conflicts with tagged build")
        return

    present = assets(release)
    if present.keys() - expected.keys():
        raise ValueError("unexpected draft assets")
    if release["body"] != notes:
        run("edit", tag, "--notes-file", str(notes_path))
    for path in paths:
        if present.get(path.name) != expected[path.name]:
            run("upload", tag, str(path), "--clobber")
    release = inspect()
    if not release["isDraft"] or assets(release) != expected or release["body"] != notes:
        raise ValueError("draft verification failed")
    run("edit", tag, "--draft=false")


if __name__ == "__main__":
    tag, note_file, directory = sys.argv[1:]
    try:
        publish(tag, Path(note_file), verify(Path(directory), tag.removeprefix("v")))
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or str(error))
