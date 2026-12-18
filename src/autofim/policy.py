"""Monitoring policy: discovery scopes, include/exclude rules and per-rule
Wazuh <directories> attributes.

Policy file (JSON) example::

    {
      "scopes": ["/home", "/var/www"],
      "max_depth": 6,
      "one_filesystem": true,
      "budget": 256,
      "rules": [
        {"include": "/home/*/.ssh", "attrs": {"realtime": "yes", "report_changes": "yes"}},
        {"include": "/var/www/*/config/**", "attrs": {"realtime": "yes"}},
        {"include": "/var/www/*/htdocs", "attrs": {"realtime": "yes"}}
      ],
      "exclude": ["**/node_modules", "**/.cache", "**/tmp*"]
    }

Pattern syntax: '*' matches inside one path component, '?' a single character,
'**' zero or more whole components.  Patterns are matched against the full
normalised path using '/' separators (Windows paths are converted).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

DEFAULT_ATTRS = {"realtime": "yes"}
ALLOWED_ATTRS = {
    "realtime", "whodata", "report_changes", "check_all", "check_sum",
    "check_sha1sum", "check_md5sum", "check_sha256sum", "check_size",
    "check_owner", "check_group", "check_perm", "check_attrs", "check_mtime",
    "check_inode", "restrict", "tags", "recursion_level", "follow_symbolic_link",
    "diff_size_limit",
}


def norm(path: str) -> str:
    p = path.replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


@lru_cache(maxsize=4096)
def glob_to_regex(pattern: str) -> "re.Pattern[str]":
    pat = norm(pattern)
    out = []
    comps = pat.split("/")
    for i, comp in enumerate(comps):
        last = i == len(comps) - 1
        if comp == "**":
            # zero or more components (including their separators)
            out.append("(?:[^/]*/)*" if not last else "(?:[^/]+(?:/[^/]+)*)?")
            continue
        rx = ""
        for ch in comp:
            if ch == "*":
                rx += "[^/]*"
            elif ch == "?":
                rx += "[^/]"
            else:
                rx += re.escape(ch)
        out.append(rx + ("" if last else "/"))
    rx = "".join(out)
    # a trailing '/**' must also match the base itself
    rx = rx.replace("/(?:[^/]+(?:/[^/]+)*)?", "(?:/[^/]+(?:/[^/]+)*)?")
    return re.compile("^" + rx + "$", re.IGNORECASE if re.match(r"^[A-Za-z]:", pat) else 0)


def glob_match(pattern: str, path: str) -> bool:
    return glob_to_regex(pattern).match(norm(path)) is not None


@dataclass(frozen=True)
class Rule:
    include: str
    attrs: Tuple[Tuple[str, str], ...]

    def attr_dict(self) -> Dict[str, str]:
        return dict(self.attrs)


@dataclass
class Policy:
    scopes: List[str]
    rules: List[Rule]
    exclude: List[str] = field(default_factory=list)
    max_depth: int = 8
    one_filesystem: bool = True
    budget: Optional[int] = None  # max number of AutoFIM-managed roots

    prohibited: List[str] = field(default_factory=list)

    @staticmethod
    def from_dict(d: dict) -> "Policy":
        rules = []
        for r in d.get("rules", []):
            attrs = dict(DEFAULT_ATTRS)
            attrs.update({k: str(v) for k, v in r.get("attrs", {}).items()})
            bad = set(attrs) - ALLOWED_ATTRS
            if bad:
                raise ValueError(f"unsupported <directories> attributes: {sorted(bad)}")
            rules.append(Rule(r["include"], tuple(sorted(attrs.items()))))
        if not d.get("scopes"):
            raise ValueError("policy needs at least one discovery scope")
        import os
        prohibited = d.get("prohibited", [])
        if not isinstance(prohibited, list) or any(
                not isinstance(x, str) or not os.path.isabs(x) or any(c in x for c in "*?[]")
                or ".." in x.replace("\\", "/").split("/") for x in prohibited):
            raise ValueError("prohibited requires literal absolute directory paths")
        if prohibited and (type(d.get("budget")) is not int or d["budget"] < 1):
            raise ValueError("strict policy requires a positive integer budget")
        return Policy(
            prohibited=prohibited,
            scopes=list(d["scopes"]), rules=rules, exclude=list(d.get("exclude", [])),
            max_depth=int(d.get("max_depth", 8)),
            one_filesystem=bool(d.get("one_filesystem", True)),
            budget=d.get("budget"),
        )

    @staticmethod
    def load(path: str) -> "Policy":
        with open(path, "r", encoding="utf-8") as fh:
            return Policy.from_dict(json.load(fh))

    def excluded(self, path: str) -> bool:
        p = norm(path)
        if self.prohibited:
            from .paths import to_key, is_ancestor_or_self
            if any(is_ancestor_or_self(to_key(x), to_key(path)) for x in self.prohibited):
                return True
        for pat in self.exclude:
            if glob_match(pat, p):
                return True
            # an excluded ancestor excludes the whole subtree
            if not pat.endswith("**") and glob_to_regex(pat.rstrip("/") + "/**").match(p):
                return True
        return False

    def classify(self, path: str) -> Optional[Rule]:
        """Return the first matching rule for a directory, or None."""
        if self.excluded(path):
            return None
        p = norm(path)
        for r in self.rules:
            if glob_match(r.include, p):
                return r
        return None
