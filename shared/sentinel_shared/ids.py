"""ID helpers (docs/06-contracts.md section 6.1)."""

import uuid

ID_PREFIXES = frozenset({"host", "evt", "alr", "inc", "stp", "rpt", "act", "cmd", "fb", "run"})


def new_id(prefix: str) -> str:
    """Return `<prefix>_<uuid4 hex>`, e.g. `evt_3f2a...`."""
    if prefix not in ID_PREFIXES:
        raise ValueError(f"unknown id prefix: {prefix!r}")
    return f"{prefix}_{uuid.uuid4().hex}"
