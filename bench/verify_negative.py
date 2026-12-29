#!/usr/bin/env python3
"""Verify negative compiler fixtures against blood --json check in isolated temp workspaces."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

BLOOD_BIN = os.environ.get("BLOOD_BIN", os.path.expanduser("~/.blood/bin/blood"))
REPO_ROOT = Path(__file__).resolve().parent.parent
NEGATIVE_DIR = REPO_ROOT / "negative"
CORE_DIR = REPO_ROOT / "core"

FIXTURES = [
    {"file": "linear_call_dropped.txt", "expected_code": "linear_not_consumed", "caps": "[]"},
    {"file": "linear_permit_double_use.txt", "expected_code": "use_after_move", "caps": "[]"},
    {"file": "linear_stage_bypass.txt", "expected_code": "type_mismatch", "caps": "[]"},
    {"file": "core_fs_escape.txt", "expected_code": "service_wiring", "caps": "[]", "entry": '    entry: "neg.main"\n'},
    {"file": "core_net_escape.txt", "expected_code": "service_wiring", "caps": "[]", "entry": '    entry: "neg.main"\n'},
]


def run_fixture(spec: dict[str, str]) -> tuple[bool, str]:
    snippet = (NEGATIVE_DIR / spec["file"]).read_text(encoding="utf-8")
    expected_code = spec["expected_code"]
    with tempfile.TemporaryDirectory(prefix="blood_gateway_neg_") as tmp:
        ws = Path(tmp)
        (ws / "workspace.blood").write_text(
            'Workspace {\n    toolchain: "0.0.25"\n    members: ["core", "neg"]\n}\n',
            encoding="utf-8",
        )
        tmp_core_src = ws / "core" / "src"
        tmp_core_src.mkdir(parents=True, exist_ok=True)
        shutil.copy2(CORE_DIR / "package.blood", ws / "core" / "package.blood")
        for f in sorted((CORE_DIR / "src").glob("*.blood")):
            shutil.copy2(f, tmp_core_src / f.name)

        neg_src = ws / "neg" / "src"
        neg_src.mkdir(parents=True, exist_ok=True)
        entry_line = spec.get("entry", "")
        (ws / "neg" / "package.blood").write_text(
            f'Package {{\n    name: "neg"\n{entry_line}    caps: {spec["caps"]}\n'
            f'    deps: [\n        Dep {{ name: "core", source: .Path {{ path: "../core" }}, caps: [] }}\n    ]\n}}\n',
            encoding="utf-8",
        )
        (neg_src / "neg.blood").write_text(snippet, encoding="utf-8")
        env = dict(os.environ, BLOOD_TOOLCHAIN_AUTO="0", BLOOD_OFFLINE="1")
        proc = subprocess.run([BLOOD_BIN, "--json", "check"], cwd=ws, env=env, capture_output=True, text=True)
        blob = proc.stdout + "\n" + proc.stderr
        if proc.returncode == 0:
            return False, "unexpectedly succeeded"
        if expected_code in blob:
            return True, f"rejected with {expected_code}"
        return False, f"expected {expected_code}, got: {blob[:240]}"


def main() -> int:
    ok_all = True
    for spec in FIXTURES:
        ok, msg = run_fixture(spec)
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {spec['file']}: {msg}")
        if not ok:
            ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
