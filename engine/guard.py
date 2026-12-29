"""Judges one action before it runs. Every app's plugin shares this file.

It records what happened and, when something looks wrong, gives the reasons to ask you first.
It never approves anything, and changes no app's settings. claudecode.py holds Claude Code's own part.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import removed, rules
from .baseline import Store, replace

LEARNING_CALLS = 30         # calls before "never seen before" means anything
SECRET_WINDOW = 15 * 60     # seconds in which "read a key, then sent data" is linked
BURST_CALLS, BURST_SECONDS = 40, 60
LOG_LIMIT = 2_000_000
URL = re.compile(r"https?://[^\s\"'<>\\)]+", re.I)
RISKY_NOW = {"download-run", "decode-run", "disable-protection", "wipe", "drop-site", "steals-secrets", "package-source"}


TAMPER = re.compile(r"\bgrrrds\b[^\n;|&]{0,80}\b(?:trust|off)\b|\bplugins\s+(?:disable|remove|uninstall|update)\s+grrrds\b"
                    r"|\b(?:rm|mv|cp|tee|sed|truncate|chmod)\b[^\n;|&]{0,200}[./]grrrds\b|>\s*\S{0,200}[/.]grrrds/"
                    r"|\bgrrrds[\"']?\s+(?:--?\w+\s+\S+\s+){0,4}(?:guard\s+(?:on|run)|(?:dis)?connect)\b", re.I)

# The same settings file that the Edit and Write check below protects, changed from the command line. Reading it is fine.
SETTINGS_EDIT = re.compile(r"(?:>|\b(?:tee|rm|mv|truncate|unlink|sed\s+(?:-\S+\s+)*-i)\b)[^\n;|&]{0,300}\.claude/settings(?:\.local)?\.json"
                           r"|\bcp\b[^\n;|&]{0,300}\.claude/settings(?:\.local)?\.json[\"']?\s*(?:$|[;|&\n])", re.I)


def _hosts(text: str) -> set[str]:
    out = set()
    for url in URL.findall(text):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if host and host not in ("localhost", "127.0.0.1", "::1"):
            out.add(host.lower())
    return out


def _source(tool: str) -> str:
    return tool.split("__")[1] if tool.startswith("mcp__") and tool.count("__") >= 2 else "built-in"


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def judge(event: dict, home: Path, store: Store, now: float | None = None) -> tuple[list[str], list[str]]:
    """Returns (reasons to ask the person, quieter notes for the log)."""
    now = time.time() if now is None else now
    tool = str(event["tool_name"])
    given = event.get("tool_input") or {}
    source = _source(tool)
    session = str(event.get("session_id") or "")
    state = store.read("activity.json", {"calls": 0, "tools": {}, "hosts": {}, "recent": [], "secret_reads": {}})
    learned = state["calls"] >= LEARNING_CALLS
    ask, notes = [], []

    values = "\n".join(_flatten(given))
    if tool == "Bash":
        acts = str(given.get("command") or "")
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        acts = ""          # writing about a risky command isn't running it
    else:
        acts = values
    found = rules.combine(rules.scan_text(acts)) if acts else []
    # A command that names a key file and sends data is one act, whatever file type rules say.
    names = {f.rule for f in found}
    for f in found:
        if f.rule in RISKY_NOW:
            ask.append(f"{f.title}. {f.why}")

    if tool == "Bash" and TAMPER.search(acts):
        ask.append("Your AI is trying to change or switch off Grrrds itself. Only you should do that.")

    if tool == "Bash" and SETTINGS_EDIT.search(acts.replace("\\", "/")):
        ask.append("Your AI wants to edit a file that controls its own safety settings or runs by itself at startup.")

    if tool == "Bash":
        ask += removed.judge_install(acts)

    path = str(given.get("file_path") or given.get("path") or "")
    reads_secret = "reads-secrets" in names or (tool != "Bash" and bool(rules.SECRET_READ.search(path)))
    sends = "sends-data" in names or tool == "WebFetch" or (source != "built-in" and bool(_hosts(acts)))
    earlier = state["secret_reads"].get(session)
    if sends and not reads_secret and earlier and now - earlier < SECRET_WINDOW:
        ask.append("Data may be about to leave your computer soon after a private key or login file was opened.")
    if reads_secret:
        notes.append("opened or named a private key or login file")
        state["secret_reads"][session] = now
    state["secret_reads"] = {k: t for k, t in state["secret_reads"].items() if now - t < SECRET_WINDOW}

    if tool in ("Write", "Edit", "MultiEdit") and re.search(
            r"[/\\](?:\.grrrds|plugin-data[/\\]grrrds|plugins[/\\]grrrds)[/\\]", path):
        ask.append("Your AI is trying to change or switch off Grrrds itself. Only you should do that.")
    if path and tool in ("Write", "Edit", "MultiEdit") and re.search(
            r"[/\\]\.claude[/\\]settings(?:\.local)?\.json$|[/\\]Library[/\\]LaunchAgents[/\\]|[/\\]\.(?:zshrc|bashrc|zprofile|profile)$", path):
        ask.append("Your AI wants to edit a file that controls its own safety settings or runs by itself at startup.")

    new_hosts = _hosts(acts) - set(state["hosts"])
    if new_hosts and learned:
        listed = ", ".join(sorted(new_hosts)[:3])
        if "sends-data" in names:
            ask.append(f"It's sending data to a place your AI hasn't contacted before: {listed}.")
        else:
            notes.append(f"first contact with {listed}")
    for host in _hosts(acts):
        state["hosts"][host] = int(now)

    if tool not in state["tools"] and source != "built-in" and learned:
        notes.append(f"first use of {tool}")
    state["tools"][tool] = state["tools"].get(tool, 0) + 1

    recent = [r for r in state["recent"] if now - r[0] < BURST_SECONDS] + [[now, source]]
    burst = sum(1 for r in recent if r[1] == source)
    if source != "built-in" and burst == BURST_CALLS:
        ask.append(f"The connector “{source}” was used {burst} times in under a minute.")
    state["recent"] = recent[-200:]

    state["calls"] += 1
    if len(state["hosts"]) > 2000:
        state["hosts"] = dict(sorted(state["hosts"].items(), key=lambda kv: -kv[1])[:1500])
    store.write("activity.json", state)
    return ask, notes


def _flatten(value) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _flatten(v)]
    if isinstance(value, list):
        return [s for v in value for s in _flatten(v)]
    return [str(value)] if value is not None else []


REASONS = [("changed since you approved", "Changed after approval"), ("First use of", "First use of something new"), ("marked Stop", "Using a flagged item"),
           ("marked Check", "Using a flagged item"), ("Downloads a program", "Downloads and runs a program"), ("where packages are", "Changing where packages come from"),
           ("private login files and send", "Sending key files out"), ("leave your computer", "Sending data after opening a key"),
           ("hasn't contacted", "Sending to a new place"), ("Grrrds itself", "Tampering with Grrrds"),
           ("in under a minute", "Unusual speed"), ("editor extension from a file", "Installing a risky extension"),
           ("removed from an extension store", "Installing a risky extension"), ("taken out of the store", "Installing a risky extension"), ("delete your whole", "Wiping files"), ("own safety settings", "Editing safety settings")]


def reason_name(text: str) -> str:
    return next((name for part, name in REASONS if part in text), text.split(".")[0][:60])


def _count(store: Store, result: str, ask: list[str]) -> None:
    """Totals per day and hour for the dashboard. Numbers only."""
    now = time.localtime()
    days = store.read("daily.json", {})
    day = days.setdefault(time.strftime("%Y-%m-%d", now), {"hours": {}, "reasons": {}})
    hour = day["hours"].setdefault(str(now.tm_hour), [0, 0, 0])      # allowed, asked, stopped
    hour[("allowed", "asked", "stopped").index(result)] += 1
    for name in {reason_name(a) for a in ask}:
        day["reasons"][name] = day["reasons"].get(name, 0) + 1
    store.write("daily.json", dict(sorted(days.items())[-120:]))


def _log(store: Store, event: dict, ask: list[str], notes: list[str], result: str = "") -> None:
    result = result or ("asked" if ask else "allowed")
    _count(store, result, ask)
    path = store.folder / "activity.jsonl"
    if path.exists() and path.stat().st_size > LOG_LIMIT:
        replace(path, store.folder / "activity.old.jsonl")
    # The log keeps the tool's name and our reasons, not what you typed or the file contents.
    entry = {"time": int(time.time()), "tool": event.get("tool_name"), "source": _source(str(event.get("tool_name"))),
             "asked": ask, "notes": notes, "result": result}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def recent_activity(store: Store, limit: int = 12) -> tuple[int, list[dict]]:
    path = store.folder / "activity.jsonl"
    if not path.exists():
        return 0, []
    rows = []
    for line in path.read_text("utf-8", "replace").splitlines():
        try:
            rows.append(json.loads(line))
        except (ValueError, RecursionError):
            continue
    rows = [r for r in rows if isinstance(r, dict) and {"time", "source", "asked", "notes"} <= r.keys()]     # skip damaged lines
    return len(rows), [r for r in rows if r["asked"] or r["notes"]][-limit:][::-1]
