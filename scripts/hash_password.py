#!/usr/bin/env python3
"""Generate an AUTH_PASSWORD_HASH value with hidden input.

Usage: uv run python scripts/hash_password.py
The plaintext is never written to disk or echoed.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from oci_secrets.auth import hash_password  # noqa: E402


def main() -> int:
    first = getpass.getpass("Password: ")
    if len(first) < 12:
        print("Password must be at least 12 characters.", file=sys.stderr)
        return 2
    second = getpass.getpass("Repeat password: ")
    if first != second:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    print(hash_password(first))
    return 0


if __name__ == "__main__":
    sys.exit(main())
