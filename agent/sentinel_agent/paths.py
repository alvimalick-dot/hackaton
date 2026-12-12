"""Case-insensitive Windows path helpers shared by rules and safety."""

from __future__ import annotations

import ntpath
import os

USER_WRITABLE_FRAGMENTS = (
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\desktop\\",
    "\\users\\public\\",
)

PROTECTED_FILE_ROOTS = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata\\sentinel",
)


def basename(path: str | None) -> str:
    """Lowercased file basename, tolerant of both separators."""
    if not path:
        return ""
    return ntpath.basename(path).lower()


def norm(path: str | None) -> str:
    """Lowercased, backslash-normalized path for comparisons."""
    if not path:
        return ""
    return path.replace("/", "\\").lower()


def is_user_writable(path: str | None) -> bool:
    p = norm(path)
    if not p:
        return False
    padded = p if p.endswith("\\") else p + "\\"
    return any(fragment in padded for fragment in USER_WRITABLE_FRAGMENTS)


def is_under(path: str | None, root: str) -> bool:
    """True if ``path`` is inside ``root`` (case-insensitive, separator-safe)."""
    p = norm(path)
    r = norm(root).rstrip("\\")
    if not p or not r:
        return False
    return p == r or p.startswith(r + "\\")


def is_protected_file_path(path: str | None) -> bool:
    p = norm(path)
    for root in PROTECTED_FILE_ROOTS:
        if p == root or p.startswith(root + "\\"):
            return True
    return False


def is_directory_like(path: str | None) -> bool:
    """Heuristic used for 4663: drop directory objects."""
    if not path:
        return False
    if path.endswith("\\") or path.endswith("/"):
        return True
    try:
        return os.path.isdir(path)
    except OSError:
        return False
