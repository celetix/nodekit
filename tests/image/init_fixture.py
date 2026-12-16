"""Consume the real Rust renderer's native fixtures, never a second renderer."""
import hashlib
import json
import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def node(profile="static", *, gpu=False):
    directory = os.environ.get("NODEKIT_TEST_INIT_SCRIPTS")
    if not directory:
        raise unittest.SkipTest("generate Rust INIT fixtures and set NODEKIT_TEST_INIT_SCRIPTS")
    if profile not in ("static", "dhcp"):
        raise ValueError("unknown fixture profile")
    directory = Path(directory)
    record = json.loads((directory / "sources.json").read_text())
    for field, path in {
        "template": "image/init/init.sh",
        "renderer": "image/src/init.rs",
        "ca": "image/init/ca.sh",
        "node": "image/init/node.sh",
        "cuda": "image/init/platform/cuda.sh",
    }.items():
        if hashlib.sha256((ROOT / path).read_bytes()).hexdigest() != record[field]:
            raise RuntimeError(f"stale rendered INIT fixture: {path}")
    name = f"node-{profile}{'-gpu' if gpu else ''}.sh"
    script = (directory / name).read_bytes()
    if hashlib.sha256(script).hexdigest() != record["scripts"][name]:
        raise RuntimeError("changed rendered INIT fixture")
    return script.decode("utf-8")
