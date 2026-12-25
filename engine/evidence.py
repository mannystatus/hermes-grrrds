"""Writes a report for the people who run a marketplace. It never sends anything itself."""
from __future__ import annotations

import time

from .discover import Item
from .rules import plain

WHERE = """- Hermes: the plugin or skill's own repository, plus a Nous Research maintainer for a catalog listing
- Claude: usersafety@anthropic.com
- ChatGPT: the Report option on the GPT or app's page
- OpenClaw: the report option on the skill's ClawHub page"""


def draft(item: Item) -> str:
    points = "\n".join(f"- {f.title} ({f.level}): {plain(f.where)} {plain(f.evidence)}".rstrip() for f in item.findings if f.level != "info")
    files = "\n".join(f"- {plain(name)}: {plain(digest)}" for name, digest in list(item.parts.items())[:50]) if item.kind != "connector" else "- not included, because settings can hold private details"
    return f"""# Suspicious {item.kind}: {plain(item.name)}

Prepared {time.strftime("%Y-%m-%d")} with Grrrds. These are automated findings and have not been confirmed by a person.

- App: {item.app}
- Where it came from: [add the link or listing]
- What happened, and when: [add]
- State: {item.status}

## Findings
{points or "- none"}

## File fingerprints (SHA-256)
{files}

## Before you send this
Read it through and remove anything private. Report what you saw, not who you think is behind it.
{WHERE}
"""
