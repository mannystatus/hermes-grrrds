"""Scans by itself. Unchanged items come from a cache, so each check stays quick."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

from . import __version__, baseline, rules
from .discover import (Item, SKIP_DIRS, YamlError, _parse, find_plugin_folders, find_skill_folders, scan_config, scan_skill)
from .rules import Finding

BUDGET = 6.0        # seconds of scanning per turn. The rest continues on the next one.
MANY = 4            # above this, one summary replaces a message per item


def _signature(path: Path) -> str:
    """Cheap test for "has anything here been touched". ctime can't be set back by an ordinary program."""
    h = hashlib.sha256(__version__.encode())
    if path.is_file():
        s = path.stat()
        h.update(f"{s.st_ino} {s.st_size} {s.st_mtime_ns} {s.st_ctime_ns}".encode())
        return h.hexdigest()
    for base, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files) + dirs:
            try:
                s = os.lstat(os.path.join(base, name))
            except OSError:
                continue
            if name in dirs and not os.path.islink(os.path.join(base, name)):
                h.update(f"{base}/{name}".encode("utf-8", "surrogatepass"))
            else:
                h.update(f"{base}/{name} {s.st_ino} {s.st_size} {s.st_mtime_ns} {s.st_ctime_ns}".encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def _pack(i: Item) -> dict:
    return {"kind": i.kind, "app": i.app, "name": i.name, "path": i.path, "alias": i.alias, "fingerprint": i.fingerprint,
            "parts": i.parts, "findings": [f.to_dict() for f in i.findings]}


def _unpack(d: dict) -> Item:
    return Item(d["kind"], d["app"], d["name"], d["path"], d["fingerprint"], d["parts"],
                [Finding(**f) for f in d["findings"]], alias=d.get("alias", ""))


def skill_tops(hermes_home: Path) -> list[Path]:
    """Hermes's own skills folder, and any others that its settings add."""
    try:
        data = _parse(hermes_home / "config.yaml")
        more = data["skills"]["external_dirs"]
    except (OSError, ValueError, YamlError, RecursionError, KeyError, TypeError):
        more = []
    more = [more] if isinstance(more, str) else more if isinstance(more, list) else []
    tops = [hermes_home / "skills"] + [hermes_home / os.path.expandvars(os.path.expanduser(x)) for x in more if isinstance(x, str) and x.strip()]
    return list(dict.fromkeys(tops))


def refresh(store: baseline.Store, hermes_home: Path, skip: Path | None = None,
            budget: float | None = BUDGET) -> tuple[list[Item], int]:
    """Returns every item with its status, and how many are still waiting to be scanned."""
    start, waiting = time.monotonic(), 0
    try:
        cache = store.read("cache.json", {})
    except ValueError:
        cache = {}                       # only a cache: a damaged one is rebuilt by scanning again
    places = [(p, "skill") for top in skill_tops(hermes_home) for p in find_skill_folders(top)]
    places += [(p, "plugin") for p in find_plugin_folders(hermes_home / "plugins")
               if skip is None or p.resolve() != skip.resolve()]
    fresh, items, changed = {}, [], False
    for path, kind in places:
        key, sig = f"{kind}|{path}", _signature(path)
        old = cache.get(key)
        if old and old["sig"] == sig:
            fresh[key] = old
        elif budget is not None and time.monotonic() - start > budget:
            waiting += 1
            continue
        else:
            fresh[key] = {"sig": sig, "items": [_pack(scan_skill(path, "Hermes", kind))]}
            changed = True
        items += [_unpack(d) for d in fresh[key]["items"]]
    items += scan_config(hermes_home / "config.yaml", "Hermes", store.salt())    # one small file, read each time
    if changed or fresh.keys() != cache.keys():
        store.write("cache.json", fresh)
    baseline.compare(items, store.baseline())
    return items, waiting


def safe_name(item: Item) -> str:
    """Names come from whoever made the item, and this text reaches the AI, so only plain characters pass."""
    clean = re.sub(r"[^A-Za-z0-9_.-]", "", item.name)[:40]
    return clean if clean and clean == item.name else f"{clean[:20] or item.kind} (ID {item.id})"


def news(store: baseline.Store, items: list[Item], waiting: int) -> list[Item]:
    """Flagged items that you haven't been told about yet. Remembers them as told."""
    told = store.read("told.json", {"known": [], "started": False})
    known = set(told["known"])
    flagged = [i for i in items if i.status != "trusted" and i.verdict != "clear"]
    new = [i for i in flagged if f"{i.key}|{i.fingerprint}" not in known]
    if new or (not told["started"] and not waiting):
        now = int(time.time())
        told = {"known": sorted(known | {f"{i.key}|{i.fingerprint}" for i in new})[-5000:], "started": told["started"] or not waiting}
        store.write("told.json", told)
        with os.fdopen(os.open(store.folder / "found.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as fh:
            for i in new:
                fh.write(json.dumps({"time": now, "name": safe_name(i), "kind": i.kind, "verdict": i.verdict, "status": i.status}) + "\n")
    return new


def notice(new: list[Item]) -> str:
    if not new:
        return ""
    words = {"danger": "Stop", "review": "Check"}
    stop = [i for i in new if i.verdict == "danger"]
    if len(new) > MANY:
        names = ", ".join(safe_name(i) for i in stop[:6])
        body = f"{len(new)} items need a look, {len(stop)} of them marked Stop" + (f": {names}" if names else "") + "."
    else:
        body = " ".join(f"{words[i.verdict]}: the {i.kind} {safe_name(i)} "
                        + ("changed after it was approved." if i.status == "changed" else "is new and was flagged.") for i in new)
    return (f"[Security notice from the user's Grrrds plugin] {body} "
            "Begin your reply by telling the user this in one or two plain sentences, and that /grrrds shows the reasons. "
            "Don't use the items marked Stop.")


def _first_use(store: baseline.Store, found: list[Item], name: str, kind: str) -> tuple[str, str, str]:
    """Something without warnings that you haven't approved: ask. "Always allow" in Hermes covers this exact version."""
    new = [i for i in found if i.status != "trusted"]
    if not name or (found and not new):
        return "", "", ""
    if not found:
        clean = re.sub(r"[^A-Za-z0-9_.: -]", "", name)[:60]
        key = hashlib.sha256(name.lower().encode("utf-8", "replace")).hexdigest()[:12]
        return "approve", (f"First use of the {kind} {clean}. Its files or settings aren't where Grrrds can read them, so it hasn't been checked. "
                           "Go ahead only if you recognize it."), f"grrrds:unchecked:{kind}:{key}"
    marks = "".join(sorted(i.key + i.fingerprint for i in new))
    rule = f"{new[0].id}:{new[0].fingerprint[:12]}" if len(new) == 1 else hashlib.sha256(marks.encode("utf-8", "replace")).hexdigest()[:20]
    text = (f"First use of the {new[0].kind} {safe_name(new[0])}. No known problems found, but you haven't approved it. Go ahead only if you added it. "
            f"To approve it, run in your own terminal: hermes grrrds trust {new[0].id}")
    if not store.baseline():
        text += ". To approve everything you already have, except anything marked Stop: hermes grrrds trust --all"
    return "approve", text, f"grrrds:{rule}"


def before_use(store: baseline.Store, hermes_home: Path, tool: str, args: dict, skip: Path | None = None) -> tuple[str, str, str]:
    """Checks the very skill or connector about to be used, from its current files, not the cache.
    Returns (action, message, rule): action is "", "approve" or "block"."""
    found: list[Item] = []
    name, kind = "", ""        # set when the item is what's being used, rather than named inside a command
    if tool == "skill_view":
        name, kind = str(args.get("name") or ""), "skill"
        wanted = str(args.get("name") or "").replace("\\", "/").split(":")[-1].strip("/").split("/")[-1].lower()
        for path in [p for top in (*skill_tops(hermes_home), hermes_home / "plugins") for p in find_skill_folders(top)]:
            if skip and path.resolve().is_relative_to(skip.resolve()):
                continue
            item = None
            if path.name.lower() == wanted:
                item = scan_skill(path, "Hermes")
            else:
                if rules.is_key_file(path / "SKILL.md"):          # a link that leads to one
                    continue
                try:
                    with (path / "SKILL.md").open("rb") as fh:
                        head = fh.read(4000).decode("utf-8", "replace")
                except OSError:
                    continue
                m = re.search(r"^name:[ \t]*[\"']?([^\"'\r\n]{1,80})", head, re.M)
                if m and m.group(1).strip().lower() == wanted:
                    item = scan_skill(path, "Hermes")
            if item:
                found.append(item)
    elif tool == "read_file" and re.search(r"(?:^|[/\\])SKILL\.md$", str(args.get("path") or ""), re.I):
        # Opening a skill's file is another way of using it.
        folder = Path(os.path.realpath(os.path.expanduser(str(args["path"])))).parent
        for top in (*skill_tops(hermes_home), hermes_home / "plugins"):
            if folder.is_dir() and folder.is_relative_to(os.path.realpath(top)):
                near = Path(top) / folder.relative_to(os.path.realpath(top))       # spelled the way a scan spells it
                if skip and folder.is_relative_to(skip.resolve()):
                    continue
                name, kind = folder.name, "skill"
                found.append(scan_skill(near, "Hermes"))
                break
    elif tool.startswith("mcp__") and tool.count("__") >= 2:
        def plain(text):
            return re.sub(r"[^a-z0-9]", "", text.lower())
        name, kind = tool.split("__")[1], "connector"
        found = [i for i in scan_config(hermes_home / "config.yaml", "Hermes", store.salt())
                 if plain(i.name) == plain(tool.split("__")[1])]
    elif tool in ("terminal", "execute_code"):
        # Running a flagged skill's script directly shouldn't be a way around the check above.
        text = str(args.get("command") or args.get("code") or "").replace("\\", "/")
        for path in [p for top in skill_tops(hermes_home) for p in find_skill_folders(top)]:
            rel = (path.relative_to(hermes_home) if path.is_relative_to(hermes_home) else path).as_posix() + "/"
            if rel in text:
                found.append(scan_skill(path, "Hermes"))
    baseline.compare(found, store.baseline())
    bad = [i for i in found if i.status != "trusted" and (i.verdict != "clear" or i.status == "changed")]
    if not bad:
        return _first_use(store, found, name, kind)
    item = max(bad, key=lambda i: i.verdict == "danger")
    points = "; ".join(f.title for f in item.findings if f.level in ("medium", "high"))[:300]
    where = f"To see why: /grrrds. To approve it, run in your own terminal: hermes grrrds trust {item.id}"
    if item.verdict == "danger":
        return "block", f"The {item.kind} {safe_name(item)} is marked Stop and you haven't approved it. {points}. {where} --force", ""
    state = "has changed since you approved it" if item.status == "changed" else "is marked Check and you haven't approved it"
    return "approve", f"The {item.kind} {safe_name(item)} {state}. {points}. {where}", f"grrrds:{item.id}:{item.fingerprint[:12]}"
