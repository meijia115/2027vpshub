#!/usr/bin/env python3
"""Combine release plans (panel/installer + collected upstream packages) atomically.

Plans share the strict ``{"snapshot_tag", "packages"}`` shape consumed by
``finalize_manifest.py``. This module only merges plan descriptors; hashing,
schema validation, signing, and publishing stay in their existing dedicated steps.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SNAPSHOT_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
PLAN_KEYS = {"snapshot_tag", "packages"}


def combine_plans(plans: list[dict[str, Any]]) -> dict[str, Any]:
    if not plans:
        raise ValueError("at least one release plan is required")
    snapshot_tag: str | None = None
    packages: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    for index, plan in enumerate(plans):
        prefix = f"plan[{index}]"
        if not isinstance(plan, dict) or set(plan) != PLAN_KEYS:
            raise ValueError(f"{prefix} must contain exactly snapshot_tag and packages")
        tag = plan["snapshot_tag"]
        if not isinstance(tag, str) or not SNAPSHOT_TAG_RE.fullmatch(tag):
            raise ValueError(f"{prefix}.snapshot_tag is unsafe")
        if snapshot_tag is None:
            snapshot_tag = tag
        elif tag != snapshot_tag:
            raise ValueError(
                f"{prefix}.snapshot_tag {tag!r} does not match {snapshot_tag!r}"
            )
        raw_packages = plan["packages"]
        if not isinstance(raw_packages, list) or not raw_packages:
            raise ValueError(f"{prefix}.packages must be a non-empty list")
        for package in raw_packages:
            if not isinstance(package, dict):
                raise ValueError(f"{prefix}.packages entries must be objects")
            slug = package.get("slug")
            if not isinstance(slug, str) or not SAFE_SLUG_RE.fullmatch(slug):
                raise ValueError(f"{prefix} contains an unsafe or missing package slug")
            if slug in seen_slugs:
                raise ValueError(f"duplicate package slug across plans: {slug}")
            seen_slugs.add(slug)
            packages.append(package)
    assert snapshot_tag is not None
    return {"snapshot_tag": snapshot_tag, "packages": packages}


def write_plan(plan: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp-{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(plan, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, out_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _load_plan(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        plan = json.load(handle)
    if not isinstance(plan, dict):
        raise ValueError(f"{path}: plan root must be an object")
    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path, help="panel/installer release plan")
    parser.add_argument(
        "--extra",
        required=True,
        action="append",
        type=Path,
        help="additional release plan (repeatable; e.g. upstream packages)",
    )
    parser.add_argument("--out", required=True, type=Path, help="combined plan output file")
    args = parser.parse_args(argv)
    try:
        plans = [_load_plan(args.base)] + [_load_plan(path) for path in args.extra]
        combined = combine_plans(plans)
        write_plan(combined, args.out)
    except (OSError, ValueError) as exc:
        print(f"[combine-plans] ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"[combine-plans] {len(combined['packages'])} packages: "
        f"{', '.join(p['slug'] for p in combined['packages'])} -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
