#!/usr/bin/env python3
"""Validate release configuration without printing any secret value."""
from __future__ import annotations

import os
import sys

from publish_alwaysdata import PublishError, UploadConfig


def main() -> int:
    try:
        config = UploadConfig.from_env(os.environ)
    except PublishError as exc:
        print(f"[preflight] {exc}", file=sys.stderr)
        return 1
    print(
        "[preflight] Alwaysdata config OK: "
        f"host={config.host} port={config.port} dir={config.remote_dir} "
        f"public_base_url={config.public_base_url.rstrip('/')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
