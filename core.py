"""What Grrrds decides and prints. Knows nothing about Hermes, so it can be tested alone."""
from __future__ import annotations

import hashlib
import json
import shlex
import time
from pathlib import Path

from .engine import autoscan, baseline, dashboard, evidence, freshness, guard, report, setupcheck
from .engine.rules import plain

HERE = Path(__file__).resolve().parent
# These are refused outright. Everything else goes to Hermes's own approval prompt.
REFUSE = ("Could delete your whole home folder", "Can read private login files and send data out",
          "Sends data to an address used for collecting", "removed from an extension store as", "change or switch off Grrrds")


def scan(store: baseline.Store, home: Path) -> list:
    items, _ = autoscan.refresh(store, home, skip=HERE, budget=None)
    order = {"danger": 0, "review": 1, "clear": 2}
    return sorted(items, key=lambda i: (order[i.verdict], i.name.lower()))


def _translate(tool: str, args: dict) -> tuple[str, dict]:
    """Hermes's tool names, put in the terms the guard knows."""
    if tool == "terminal":
        return "Bash", {"command": args.get("command")}
    if tool == "execute_code":
        return "Bash", {"command": args.get("code")}
    if tool == "read_file":
        return "Read", {"file_path": args.get("path")}
    if tool in ("write_file", "patch"):
        return "Write", {"file_path": args.get("path")}
    if tool == "web_extract":
        return "WebFetch", {"url": args.get("urls") or args.get("url")}
    if tool == "skill_view":
        return "Skill", {"skill": args.get("name")}
    return tool, args


def judge(store: baseline.Store, home: Path, tool_name: str, args: dict, session_id: str = "") -> tuple[str, str, str | None]:
    """Returns (action, message, rule). The action is "", "approve" or "block"."""
    tool, given = _translate(tool_name, args)
    event = {"tool_name": tool, "tool_input": given, "session_id": session_id}
    use, why, rule = autoscan.before_use(store, home, tool_name, args, skip=HERE)
    with store.lock():
        ask, notes = guard.judge(event, home.parent, store, app="Hermes", check_changes=False)
        if why:
            ask.insert(0, why)
        stop = use == "block" or any(part in reason for part in REFUSE for reason in ask)
        guard._log(store, event, ask, notes, "stopped" if stop else "")
    if not ask:
        return "", "", None
    message = "Grrrds: " + " ".join(dict.fromkeys(ask))
    if stop:
        return "block", message, None
    # Hermes remembers "always allow" by this rule, and without one it would cover the whole tool, such as every later command.
    # So: this exact version of the item, or this exact action.
    if not rule or len(ask) > 1:
        same = json.dumps([tool_name, args, ask], sort_keys=True, default=str)
        rule = "grrrds:action:" + hashlib.sha256(same.encode("utf-8", "replace")).hexdigest()[:24]
    return "approve", message, rule


def _setup_news(store: baseline.Store, home: Path, version: str) -> str:
    """Serious setup problems, told once each. Looks again when the settings, the version or the day change."""
    try:
        changed = (home / "config.yaml").stat().st_mtime_ns
    except OSError:
        changed = 0
    stamp, saved = f"{changed}|{version}|{time.strftime('%Y-%m-%d')}", store.read("setup.json", {})
    if saved.get("stamp") == stamp:
        return ""
    serious = [p for p in setupcheck.hermes(home, version)["problems"] if p["level"] == "high"]
    titles = {p["title"]: p["title"] for p in serious}
    known = any(p["id"] == "known-vulnerabilities" for p in serious)      # already says to update Hermes
    titles |= {f"update {u['id']} {u['version']}": f"{u['name']} {u['version']} needs updating now" for u in updates(home, version)["items"]
               if u["color"] == "red" and not (known and u["id"] == "hermes")}
    new = [words for key, words in titles.items() if key not in saved.get("told", [])]
    store.write("setup.json", {"stamp": stamp, "told": list(titles)})
    if not new:
        return ""
    return ("[Security notice from the user's Grrrds plugin] Setup problems to fix now: " + "; ".join(new) + ". Begin your reply by "
            "telling the user this in one or two plain sentences, and that hermes grrrds check in a terminal shows how to fix it.")


def updates(home: Path, version: str) -> dict:
    """This computer and Hermes only. Reads the system's update records, and runs nothing."""
    return freshness.result([freshness.computer(), freshness.hermes(version)])


def setup_text(home: Path, version: str) -> tuple[str, int]:
    result = setupcheck.hermes(home, version)
    return setupcheck.text([result]) + "\n\n" + freshness.text(updates(home, version), hint=""), 1 if any(p["level"] == "high" for p in result["problems"]) else 0


def notice(store: baseline.Store, home: Path, version: str = "") -> str:
    """Looks for new and changed items by itself, and has Hermes tell you once about each flagged one."""
    try:
        with store.lock():
            items, waiting = autoscan.refresh(store, home, skip=HERE)
            texts = [autoscan.notice(autoscan.news(store, items, waiting)), _setup_news(store, home, version)]
        return "\n".join(t for t in texts if t)
    except Exception as err:
        return (f"[Security notice from the user's Grrrds plugin] The automatic check failed ({type(err).__name__}). "
                "Tell the user in one sentence, and that running hermes grrrds scan in a terminal shows more.")


def summary(items: list) -> str:
    lines = [f"{report.headline(items)} ({len(items)} checked)"]
    for i in items:
        if i.verdict != "clear":
            points = "; ".join(f.title for f in i.findings if f.level != "info")
            said = ", you approved it" if i.status == "trusted" else ""
            lines.append(f"{report.WORDS[i.verdict]}: {plain(i.name)} [{report.KINDS[i.kind]}, id {i.id}{said}] {points}")
    return "\n".join(lines)


def write_report(items: list, item_id: str) -> str | None:
    found = [i for i in items if i.id == item_id]
    return evidence.draft(found[0]) if found else None


def slash(store: baseline.Store, home: Path, raw_args: str = "", version: str = "") -> str:
    """/grrrds: read-only on purpose, so that a chat message can't approve anything."""
    try:
        words = shlex.split(raw_args or "")
    except ValueError:
        words = []
    if words in (["check"], ["updates"]):
        return setup_text(home, version)[0]
    items = scan(store, home)
    if words[:1] == ["report"] and len(words) == 2:
        return write_report(items, words[1]) or "No item with that ID."
    return summary(items) + "\n\nTo approve items, run in your own terminal: hermes grrrds trust ID"


def trust(store: baseline.Store, home: Path, item_id: str | None, everything: bool, force: bool) -> tuple[str, int]:
    items = scan(store, home)
    asked = [i for i in items if i.id == item_id]
    if item_id and not asked:
        return "No item with that ID.", 2
    if not item_id and not everything:
        return "Add an item's ID, or --all for everything new that isn't marked Stop.", 2
    chosen = [i for i in asked if i.verdict != "danger" or force]
    if everything:
        chosen += [i for i in items if i.status == "new" and i.verdict != "danger" and i not in chosen]
    saved = store.baseline()
    baseline.trust(chosen, saved)
    store.write("baseline.json", saved)
    text = f"Approved {len(chosen)}."
    left = [i for i in asked if i not in chosen]
    if left:
        text += f"\nNot approved: {plain(left[0].name)}, marked Stop. Remove it, or add --force if you're sure."
    return text, 1 if left else 0


def make_dashboard(store: baseline.Store, home: Path, others: tuple = (), version: str = "") -> Path:
    out = store.folder / "dashboard.html"
    dashboard.save(out, dashboard.page(store, scan(store, home), "Hermes", [str(_place(o)) for o in others], [setupcheck.hermes(home, version)], updates(home, version)))
    return out


def _place(file: str) -> Path:
    """Hermes can run this from another folder, so a bare name means your home folder."""
    path = Path(file).expanduser()
    return path if path.is_absolute() else Path.home() / path


def export(store: baseline.Store, home: Path, file: str, version: str = "") -> str:
    out = _place(file)
    dashboard.save(out, dashboard.export(store, scan(store, home), "Hermes", [setupcheck.hermes(home, version)], updates(home, version)))
    return (f"Saved {out}. It holds item names, results, daily totals, setup problems, the update score and recent warnings (which can name a website), "
            "not your messages or files.")
