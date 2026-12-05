"""Version-specific representations of a subscription snapshot."""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

Snapshot = dict[str, Any]


def v8(snapshot: Snapshot) -> Snapshot:
    return {**snapshot, "version": 8}


def v9(snapshot: Snapshot) -> Snapshot:
    result = {**snapshot, "version": 9}
    if "tls" in result:
        result["android"] = {"version": 1, "tls": result.pop("tls")}
    return result


# MegaProxyTools commit a1282ea introduced v9 on main.
_TOOLS_V9_TIMESTAMP = 1796377215

_MINIMUM_V9 = {
    "android": (1, 5, 0),
    "android_megaproxy": (1, 5, 0),
    "browser_chromium": (1, 2, 9),
    "browser_firefox": (1, 2, 9),
}


def for_client(client: str, version: str) -> Callable[[Snapshot], Snapshot]:
    if client == "megaproxy_tools" and version:
        if not re.fullmatch(r"[0-9]{1,19}", version):
            return v8
        return v9 if int(version) >= _TOOLS_V9_TIMESTAMP else v8
    minimum = _MINIMUM_V9.get(client)
    if minimum and version:
        match = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,3})(?:-n[0-9]+)?", version)
        if match is None or tuple(map(int, match[1].split("."))) + (0, 0) < minimum:
            return v8
    return v9
