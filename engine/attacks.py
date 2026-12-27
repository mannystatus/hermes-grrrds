"""Known attacks, and the traces they leave. A dated list inside the tool: checking it never goes online, and changes nothing.

Addresses in attacks.json are written as "name[.]com", so that nobody opens one by accident and other scanners don't mistake the list for the attack.
"""
from __future__ import annotations

import functools
import json
import os
import re
from pathlib import Path

from .rules import Finding, plain


@functools.lru_cache(maxsize=1)
def load() -> dict:
    data = json.loads(Path(__file__).with_name("attacks.json").read_text("utf-8"))
    for a in data["attacks"]:
        a["words"] = [w.replace("[.]", ".") for w in a["words"]]
    return data


@functools.lru_cache(maxsize=1)
def _words() -> tuple[re.Pattern, dict]:
    owner = {w.lower(): a for a in load()["attacks"] for w in a["words"]}
    return re.compile("|".join(map(re.escape, owner)), re.I), owner


def in_file(text: str, rel: str, digest: str) -> Finding | None:
    """Does one file of a skill match a known attack?"""
    pattern, owner = _words()
    m = pattern.search(text)
    attack = owner[m.group(0).lower()] if m else next(
        (a for a in load()["attacks"] if digest in a["hashes"] or any(rel == p or rel.endswith("/" + p) for p in a["inside"])), None)
    if not attack:
        return None
    return Finding("known-attack", "high", "Matches a known attack",
                   f"{attack['name']}, {attack['when']}. Don't use it. Remove it, then run: grrrds affected", rel, m.group(0).replace(".", "[.]") if m else "")


def _local_folders(home: Path) -> list[Path]:
    """Where Windows programs keep their data, also as seen from Linux inside Windows (WSL)."""
    places = [home / "AppData/Local"]
    if os.environ.get("LOCALAPPDATA") and home == Path.home():
        places.append(Path(os.environ["LOCALAPPDATA"]))
    try:
        places += sorted(Path("/mnt/c/Users").glob("*/AppData/Local"))
    except OSError:
        pass
    return list(dict.fromkeys(places))


def _records(home: Path) -> list[tuple[str, dict]]:
    """The "npx skills" installer notes where each skill came from. The note can outlast the skill."""
    try:
        skills = json.loads((home / ".agents/.skill-lock.json").read_text("utf-8")).get("skills")
        return [(str(k), v) for k, v in skills.items() if isinstance(v, dict)]
    except (OSError, ValueError, AttributeError, RecursionError):
        return []


def check(home: Path, items: list) -> list[dict]:
    """One result for each attack: found (sure signs), maybe (worth a look)."""
    out = []
    for a in load()["attacks"]:
        found = [f"The {i.kind} {plain(i.name)} in {i.app} matches it: {plain(i.path)}" for i in items
                 if any(f.rule == "known-attack" and f.why.startswith(a["name"]) for f in i.findings)]
        for folder in _local_folders(home):
            for name in a["windows_local"]:
                try:
                    if (folder / name).exists():
                        found.append(f"Its program is on this computer: {plain(folder / name)}")
                except OSError:
                    continue
        maybe = []
        for name, note in _records(home):
            source = str(note.get("source") or note.get("sourceUrl") or "").lower().rstrip("/").removesuffix(".git")
            for rule in a["from"]:
                if source.endswith(rule["ends"]) and str(note.get("installedAt") or "9") >= rule.get("since", ""):
                    (found if rule["sure"] else maybe).append(f"The skill {plain(name)} was installed from {plain(source)[:120]}")
        out.append({"name": a["name"], "when": a["when"], "about": a["about"], "source": a["source"], "advice": a["advice"], "found": found, "maybe": maybe})
    return out


def text(results: list[dict]) -> str:
    lines = [""]
    for r in results:
        lines += [f"{r['name']}, {r['when']}", f"  {r['about']}"]
        if r["found"]:
            lines += ["  STOP   Traces of it were found:"] + [f"         - {x}" for x in r["found"]] + [f"  Do this now: {r['advice']}"]
        if r["maybe"]:
            lines += ["  CHECK  Names like these were used in the attack, and also by honest authors:"] + [f"         - {x}" for x in r["maybe"]]
        if not r["found"] and not r["maybe"]:
            lines += ["  No traces found."]
        lines += [f"  More: {r['source']}", ""]
    return "\n".join(lines + [f"The list is from {load()['checked']}. Finding nothing isn't proof: an attack can clean up after itself."]) + "\n"
