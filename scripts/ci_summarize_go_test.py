#!/usr/bin/env python3
"""Turn failing `go test -json` events into GitHub error annotations.

This is a read-only CI diagnostic helper. It never prints full test output for
passing tests and only emits a bounded set of lines associated with failures.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: ci_summarize_go_test.py <go-test-json-file>", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print(f"::error::Go test JSON report was not created at {path.name}")
        return 0

    events = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            events.append(json.loads(raw))
        except json.JSONDecodeError:
            continue

    failed: set[tuple[str, str]] = set()
    for event in events:
        if event.get("Action") == "fail":
            failed.add((event.get("Package", ""), event.get("Test", "")))

    messages: list[str] = []
    for event in events:
        if event.get("Action") != "output":
            continue
        key = (event.get("Package", ""), event.get("Test", ""))
        if key not in failed and (key[0], "") not in failed:
            continue
        line = str(event.get("Output", "")).rstrip()
        if not line:
            continue
        if any(token in line for token in ("--- FAIL", "_test.go:", "panic:", "Error:", "expected", "want ")):
            messages.append(f"{key[0]}::{key[1] or 'package'}: {line}")

    seen: set[str] = set()
    emitted = 0
    for message in messages:
        if message in seen:
            continue
        seen.add(message)
        print(f"::error::{message[:1800]}")
        emitted += 1
        if emitted >= 12:
            break
    if not emitted:
        for package, test in sorted(failed):
            print(f"::error::Go test failed in {package} {test}".rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
