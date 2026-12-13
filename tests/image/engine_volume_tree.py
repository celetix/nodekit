#!/usr/bin/env python3
"""Emit a SquashFS member inventory for comparing engine producer generations.

Native diagnostic only (squashfs-tools-ng). Compares bytes, file types, link
text, permissions, timestamps and ownership without unpacking a closure to disk.
The image root itself is reported separately by `rdsquashfs --stat / IMAGE`.
Matching trees is not a substitute for comparing rebuilt image digests.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile


def inventory(image: Path) -> dict:
    members = {}
    with subprocess.Popen(["sqfs2tar", str(image)], stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for member in archive:
                    if member.name in members:
                        raise ValueError(f"repeated member: {member.name}")
                    entry = [
                        member.mode,
                        member.uid,
                        member.gid,
                        member.mtime,
                        member.type.decode("ascii"),
                        member.size,
                        member.linkname,
                    ]
                    if member.isfile():
                        with archive.extractfile(member) as data:
                            digest = hashlib.sha256()
                            while chunk := data.read(1024 * 1024):
                                digest.update(chunk)
                        entry.append(digest.hexdigest())
                    members[member.name] = entry
            while proc.stdout.read(65536):
                pass
        finally:
            proc.stdout.close()
        if proc.wait():
            raise RuntimeError("sqfs2tar did not complete")
    return members


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--expect", type=Path, help="previous independent inventory")
    args = parser.parse_args()
    members = inventory(args.image)
    args.output.write_text(json.dumps(members, sort_keys=True) + "\n")
    if args.expect is not None:
        expected = json.loads(args.expect.read_bytes())
        changed = sorted(
            name
            for name in expected.keys() | members.keys()
            if expected.get(name) != members.get(name)
        )
        if changed:
            raise SystemExit(f"{len(changed)} differing members; first: {changed[0]}")
        print(f"all {len(members)} members match")
