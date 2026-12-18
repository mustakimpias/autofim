"""Path representation helpers.

Paths are represented internally as tuples of components so that ancestry is a
tuple-prefix test and lexicographic tuple order places every ancestor directly
before its descendants (descendants of a node form a contiguous run).
"""
from __future__ import annotations

import os
from typing import Tuple

PathKey = Tuple[str, ...]


def to_key(path: str) -> PathKey:
    """Normalise an absolute path into a component tuple.

    Windows drive paths keep the drive as first component ("C:"); separators are
    unified.  No case folding is done: NTFS is case-preserving and Wazuh compares
    paths case-insensitively on Windows, so callers that need it should lower().
    """
    p = os.path.normpath(path).replace("\\", "/")
    parts = [c for c in p.split("/") if c not in ("", ".")]
    if p.startswith("/"):
        return ("/",) + tuple(parts)
    return tuple(parts)


def from_key(key: PathKey) -> str:
    if not key:
        return ""
    if key[0] == "/":
        return "/" + "/".join(key[1:])
    if len(key[0]) == 2 and key[0][1] == ":":  # Windows drive
        return key[0] + "\\" + "\\".join(key[1:])
    return "/".join(key)


def is_ancestor_or_self(a: PathKey, b: PathKey) -> bool:
    return len(a) <= len(b) and b[: len(a)] == a


def depth_below(a: PathKey, b: PathKey) -> int:
    """Depth of b below ancestor a (0 when equal)."""
    return len(b) - len(a)
