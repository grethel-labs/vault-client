"""Build step: download the client of one version, check its checksum, unpack `bw`."""

import hashlib
import sys
import urllib.request
import zipfile
from io import BytesIO
from pathlib import Path


def main(arch: str, version: str, amd64: str, arm64: str, out: str) -> None:
    name, wanted = {
        "amd64": (f"bw-oss-linux-{version}.zip", amd64),
        "arm64": (f"bw-oss-linux-arm64-{version}.zip", arm64),
    }[arch]
    url = f"https://github.com/bitwarden/clients/releases/download/cli-v{version}/{name}"
    with urllib.request.urlopen(url, timeout=300) as answer:
        data = answer.read()
    got = hashlib.sha256(data).hexdigest()
    if got != wanted:
        raise SystemExit(f"{name}: checksum {got}, expected {wanted}")
    with zipfile.ZipFile(BytesIO(data)) as archive:
        archive.extract("bw", out)
    Path(out, "bw").chmod(0o755)


if __name__ == "__main__":
    main(*sys.argv[1:])
