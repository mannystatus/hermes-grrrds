"""Remembers what you approved, so that later changes stand out."""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import tempfile
import time
from pathlib import Path

from .discover import Item
from .rules import LEVELS, Finding


class Damaged(ValueError):
    """A saved file can't be understood. It must never pass for an empty one."""


class Store:
    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)

    def read(self, name: str, default):
        path = self.folder / name
        if not path.exists():
            return default
        try:
            value = json.loads(path.read_text("utf-8"))
        except (ValueError, RecursionError):
            raise Damaged(name) from None
        if default is not None and not isinstance(value, type(default)):
            raise Damaged(name)
        return value

    def write(self, name: str, value) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.folder)   # created readable by you alone
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(value, fh, indent=1)
        replace(tmp, self.folder / name)

    @contextlib.contextmanager
    def lock(self):
        """Keeps two Hermes windows from overwriting each other's counts. Never waits long."""
        path, held, start = self.folder / ".lock", False, time.monotonic()
        while time.monotonic() - start < 2:
            try:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL, 0o600))
                held = True
                break
            except FileExistsError:
                with contextlib.suppress(OSError):
                    if time.time() - path.stat().st_mtime > 20:   # left behind by a crash
                        path.unlink()
                time.sleep(0.01)
        try:
            yield
        finally:
            if held:
                with contextlib.suppress(OSError):
                    path.unlink()

    def salt(self) -> bytes:
        value = self.read("salt.json", None)
        if value is None:
            value = secrets.token_hex(32)
            self.write("salt.json", value)
        try:
            return bytes.fromhex(value)
        except (TypeError, ValueError):
            raise Damaged("salt.json") from None

    def baseline(self) -> dict:
        saved = self.read("baseline.json", {})
        if not all(isinstance(v, dict) and {"kind", "app", "name", "path", "fingerprint", "parts", "rules"} <= v.keys() for v in saved.values()):
            raise Damaged("baseline.json")
        return saved


def replace(new, old) -> None:
    """Windows refuses this while another program, such as antivirus software, has the file open. So try for a moment."""
    for wait in (0.02, 0.05, 0.1, 0.2, 0.4) if os.name == "nt" else ():
        try:
            return os.replace(new, old)
        except PermissionError:
            time.sleep(wait)
    os.replace(new, old)


def _is_new(f: Finding, old: dict) -> bool:
    """A warning that wasn't there at approval, or that has become more serious since."""
    return f.rule not in old["rules"] or LEVELS[f.level] > LEVELS.get(old.get("levels", {}).get(f.rule, f.level), 0)


def compare(items: list[Item], baseline: dict) -> list[dict]:
    """Marks each item new, trusted or changed. Returns approved items that are gone."""
    present = set()
    for item in items:
        present.add(item.key)
        old = baseline.get(item.key)
        if old is None:
            item.status = "new"
            continue
        gained = [f for f in item.findings if f.level in ("medium", "high") and _is_new(f, old)]
        if old["fingerprint"] == item.fingerprint:
            item.status = "trusted"
            worse = [f for f in gained if f.level == "high"]
            if worse:      # the item is the same, but it has since landed on a list or matches a newer rule
                item.status = "changed"
                item.findings.insert(0, Finding("now-known", "high", "New information since you approved it",
                    f"It hasn't changed, but there's now a serious warning about it: {'; '.join(f.title.lower() for f in worse)}.", ""))
            continue
        if item.kind == "extension" and old["parts"].get("version") != item.parts.get("version") and not gained:
            item.status = "trusted"     # extensions update by themselves, and this version was checked and does nothing new
            continue
        item.status = "changed"
        before, now = old["parts"], item.parts
        item.changes = ([f"added {p}" for p in sorted(now.keys() - before.keys())]
                        + [f"changed {p}" for p in sorted(now.keys() & before.keys()) if now[p] != before[p]]
                        + [f"removed {p}" for p in sorted(before.keys() - now.keys())])
        where = {"skill": "files", "plugin": "files", "connector": "settings", "hook": "command", "extension": "code"}[item.kind]
        if gained:
            item.findings.insert(0, Finding(
                "changed-worse", "high", "Changed after you approved it, and now does something new",
                f"New since your approval: {'; '.join(f.title.lower() for f in gained)}.",
                where, ", ".join(item.changes[:4])))
        elif item.kind == "extension":
            item.findings.insert(0, Finding(
                "changed", "medium", "Its code changed without an update",
                "The version number is the same but the files aren't. Reinstall it from the store to be safe.",
                where, ", ".join(item.changes[:4])))
        else:
            item.findings.insert(0, Finding(
                "changed", "medium", "Changed after you approved it",
                "This can be a normal update. If you didn't update it, find out why it changed.",
                where, ", ".join(item.changes[:4])))
    return [{"kind": v["kind"], "app": v["app"], "name": v["name"]}
            for k, v in baseline.items()
            if k not in present and (v["app"] != "Folder" or not Path(v["path"].split("#")[0]).exists())]


def trust(items: list[Item], baseline: dict) -> None:
    for item in items:
        baseline[item.key] = {
            "kind": item.kind, "app": item.app, "name": item.name, "path": item.path,
            "fingerprint": item.fingerprint, "parts": item.parts,
            "rules": sorted({f.rule for f in item.findings if not f.rule.startswith("changed")}),
            "levels": {f.rule: f.level for f in item.findings if not f.rule.startswith("changed")},
            "approved": int(time.time()),
        }
