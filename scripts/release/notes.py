"""Write one CHANGELOG.md section to stdout for a stable release tag."""

import re
import sys
from pathlib import Path

TAG = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


def notes(path, tag):
    if not TAG.fullmatch(tag):
        raise ValueError("expected vMAJOR.MINOR.PATCH")
    body = []
    active = False
    matches = 0
    fence = ""
    for line in path.read_text(encoding="utf-8-sig").splitlines(keepends=True):
        content = line.rstrip("\n")
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", content)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
        elif marker:
            fence = marker[1]
        elif re.match(r"^##(?:[ \t]|$)", content):
            active = content.rstrip() == f"## [{tag[1:]}]"
            matches += int(active)
            continue
        if active:
            body.append(line)
    result = "".join(body).strip("\n")
    if matches != 1 or not result.strip():
        raise ValueError("expected exactly one nonempty version section")
    return result


if __name__ == "__main__":
    tag, filename = sys.argv[1:]
    try:
        sys.stdout.buffer.write(notes(Path(filename), tag).encode("utf-8"))
    except (OSError, ValueError) as error:
        sys.exit(f"{filename} ({tag}): {error}")
