"""Builds the dashboard: one page, made on this computer, that loads nothing from the internet."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import time
from pathlib import Path

from . import baseline
from .discover import Item

HERE = Path(__file__).parent


def _events(store: baseline.Store, limit: int = 40) -> list[dict]:
    path, out = store.folder / "activity.jsonl", []
    if not path.exists():
        return out
    for line in path.read_text("utf-8", "replace").splitlines()[-4000:]:
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict) and row.get("asked") and "time" in row:
            out.append({"t": row["time"], "result": row.get("result", "asked"), "by": row.get("source", ""), "why": row["asked"][0]})
    return out[-limit:][::-1]


def device(store: baseline.Store, items: list[Item], app: str, evidence: bool, setup: list[dict] = (), updates: dict | None = None) -> dict:
    days = store.read("daily.json", {})
    log = store.folder / "activity.jsonl"
    return {
        "name": platform.node().split(".")[0] or "This computer", "app": app, "made": int(time.time()),
        "seen": int(log.stat().st_mtime) if log.exists() else 0,
        "days": [{"d": d, "h": v["hours"], "r": v["reasons"]} for d, v in days.items()],
        "events": _events(store), "setup": list(setup), "updates": updates,
        "items": [{"id": i.id, "name": i.name, "kind": i.kind, "app": i.app, "verdict": i.verdict, "status": i.status,
                   "findings": [{"title": f.title, "why": f.why, "level": f.level,
                                 **({"where": f.where, "evidence": f.evidence} if evidence else {})}
                                for f in i.findings if f.level != "info"]} for i in items],
    }


def export(store: baseline.Store, items: list[Item], app: str, setup: list[dict] = (), updates: dict | None = None) -> str:
    """For viewing elsewhere: leaves out the quoted lines and file places."""
    return json.dumps({"grrrds": 1, "device": device(store, items, app, evidence=False, setup=setup, updates=updates)}, indent=1)


def _text(value, size: int = 300) -> str:
    return str(value if value is not None else "")[:size]


def _clean(d: dict) -> dict:
    """Another device's file is outside data, so keep only the expected fields, with the expected types."""
    def num(v):
        return max(0, int(v)) if isinstance(v, (int, float)) and v == v and abs(v) < 1e12 else 0
    days = []
    for x in list(d.get("days") or [])[-120:]:
        if re.fullmatch(r"\d{4}-\d\d-\d\d", _text(x.get("d"))):
            days.append({"d": x["d"], "h": {str(num(int(h))): [num(n) for n in list(v)[:3]] for h, v in dict(x.get("h") or {}).items()
                                            if re.fullmatch(r"[01]?\d|2[0-3]", str(h))},
                         "r": {_text(k, 60): num(n) for k, n in list(dict(x.get("r") or {}).items())[:30]}})
    pick = lambda v, allowed: v if v in allowed else allowed[-1]     # unknown values count as the cautious one
    return {
        "name": _text(d.get("name"), 40) or "Unnamed device", "app": _text(d.get("app"), 40), "made": num(d.get("made")),
        "seen": num(d.get("seen")), "days": days,
        # Another device's fix steps can hold commands, so they aren't shown here.
        "setup": [{"app": _text(r.get("app"), 40), "version": _text(r.get("version"), 40),
                   "problems": [{"level": pick(p.get("level"), ["low", "medium", "high"]), "title": _text(p.get("title"), 200),
                                 "fix": "Run the setup check on that device for the steps."} for p in list(r.get("problems") or [])[:40]]}
                  for r in list(d.get("setup") or [])[:10]],
        "updates": None if not isinstance(d.get("updates"), dict) else {
            "score": min(100, num(d["updates"].get("score"))) if isinstance(d["updates"].get("score"), int) else None,
            "color": pick(d["updates"].get("color"), ["green", "orange", "red", "gray"]), "list": _text(d["updates"].get("list"), 10), "online": d["updates"].get("online") is True,
            "items": [{"name": _text(u.get("name"), 40), "version": _text(u.get("version"), 30), "color": pick(u.get("color"), ["green", "orange", "red", "gray"]),
                       "detail": _text(u.get("detail"), 300), "fix": ""} for u in list(d["updates"].get("items") or [])[:30]]},
        "events": [{"t": num(e.get("t")), "result": pick(e.get("result"), ["asked", "stopped"]), "by": _text(e.get("by"), 60),
                    "why": _text(e.get("why"), 400)} for e in list(d.get("events") or [])[:40]],
        "items": [{"id": i["id"], "name": _text(i.get("name"), 80), "kind": pick(i.get("kind"), ["skill", "connector", "hook", "extension", "plugin"]), "app": _text(i.get("app"), 40),
                   "verdict": pick(i.get("verdict"), ["clear", "danger", "review"]), "status": pick(i.get("status"), ["trusted", "changed", "new"]),
                   "findings": [{k: _text(f.get(k), 400) for k in ("title", "why", "level")} for f in list(i.get("findings") or [])[:20]]}
                  for i in list(d.get("items") or [])[:3000]
                  if re.fullmatch(r"[0-9a-f]{8}", _text(i.get("id")))],     # the id ends up in a command people copy
    }


def load_other(path: str) -> dict:
    file = Path(path)
    if file.stat().st_size > 8_000_000:
        raise ValueError(f"{file.name} is too large to be a Grrrds export")
    try:
        data = json.loads(file.read_text("utf-8-sig"))
    except (ValueError, RecursionError):
        raise ValueError(f"{file.name} isn't a Grrrds export") from None
    if not isinstance(data, dict) or data.get("grrrds") != 1 or not isinstance(data.get("device"), dict):
        raise ValueError(f"{file.name} isn't a Grrrds export")
    return _clean(data["device"])


def render(devices: list[dict], sample: bool = False, lock: bool = True) -> str:
    html = (HERE / "dashboard.html").read_text("utf-8")
    fonts = ""
    folder = HERE / "fonts"
    for file, family, weight in (("archivo", "SW Archivo", "300 700"), ("plex400", "SW Plex", "400"), ("plex600", "SW Plex", "600")):
        if (folder / f"{file}.woff2").exists():
            data = base64.b64encode((folder / f"{file}.woff2").read_bytes()).decode()
            fonts += f"@font-face{{font-family:'{family}';font-weight:{weight};font-display:swap;src:url(data:font/woff2;base64,{data}) format('woff2')}}\n"
    data = json.dumps({"now": int(time.time()), "sample": sample, "devices": devices}, separators=(",", ":"))
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    dog, word, icon = ((Path(__file__).with_name("brand") / f"{n}.svg").read_text("utf-8").strip() for n in ("dog", "word", "favicon"))
    html = html.replace("LOGO", dog + word).replace("FAVICON", "data:image/svg+xml;base64," + base64.b64encode(icon.encode()).decode())
    html = html.replace("/*FONTS*/", fonts).replace('"DATA"', data)
    if lock:     # the browser then refuses any script or connection except this page's own script
        script = html[html.rindex("<script>") + 8: html.rindex("</script>")]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        html = html.replace("<!--LOCK-->", '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                            f"style-src 'unsafe-inline'; font-src data:; img-src data:; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'\">")
    return html.replace("<!--LOCK-->", "")


def page(store: baseline.Store, items: list[Item], app: str, others: list[str] = (), setup: list[dict] = (), updates: dict | None = None) -> str:
    return render([device(store, items, app, evidence=True, setup=setup, updates=updates)] + [load_other(p) for p in others])


def save(path: Path, text: str) -> None:
    """Only this user may read it: it quotes lines from flagged files."""
    if path.is_dir():
        raise IsADirectoryError(f"{path} is a folder. Add a file name")
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8", errors="replace") as f:
        f.write(text)
