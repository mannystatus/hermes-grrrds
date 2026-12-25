"""The list of extensions that Microsoft and Open VSX removed from their stores. A dated file, never fetched by the tool."""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

_INSTALL = re.compile(r"\b(?:code(?:-insiders|-server)?|codium|cursor|windsurf|kiro|trae|positron|antigravity)(?:\.cmd|\.exe)?\b[^\n;|&]{0,200}?"
                      r"--install-extension[= ]+[\"']?([^\s\"';|&]+)", re.I)


@functools.lru_cache(maxsize=1)
def load() -> dict:
    return json.loads(Path(__file__).with_name("removed.json").read_text("utf-8"))


def lookup(name: str) -> tuple[str, str]:
    """Returns (kind, date). The kind is "malware", "fake", "untrusted" or "" when it isn't listed."""
    kind, when = load()["items"].get(name.lower().split("@")[0], ("", ""))
    return kind, when


def judge_install(command: str) -> list[str]:
    """What to say when an AI is about to install an editor extension from the command line."""
    out = []
    for name in _INSTALL.findall(command):
        shown = re.sub(r"[^\w.\-@/]", "", name)[-80:]
        kind, _ = lookup(name)
        if kind in ("malware", "fake"):
            out.append(f"The extension {shown} was removed from an extension store as {'malware' if kind == 'malware' else 'a fake'}. Don't install it.")
        elif kind:
            out.append(f"The extension {shown} was taken out of the store as untrustworthy or spam.")
        elif name.lower().endswith(".vsix"):
            out.append(f"Your AI wants to install an editor extension from a file ({shown}), which skips the store's checks.")
    return out
