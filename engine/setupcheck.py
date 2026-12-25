"""Checks how a self-hosted agent is set up: known vulnerabilities in its version, and risky settings.

Reads settings files only. Never opens .env or sign-in files, never changes anything, never goes online."""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .discover import YamlError, _parse
from .rules import plain

LEVEL = {"high": "Fix now", "medium": "Fix soon", "low": "Worth doing"}
_SYNCED = re.compile(r"Mobile Documents|iCloud|Dropbox|OneDrive|Google ?Drive", re.I)


@dataclass
class Problem:
    id: str
    level: str       # high, medium or low
    title: str
    fix: str


def _key(version: str) -> tuple | None:
    m = re.match(r"v?(\d+(?:\.\d+)*)(?:[-.]?(alpha|beta|rc|a|b)\b)?", version.strip())
    if not m:
        return None
    nums = [int(n) for n in m.group(1).split(".")][:4]
    return tuple(nums + [0] * (4 - len(nums))) + (0 if m.group(2) else 1,)     # a beta comes before its release


def affected(version: str, spec: str) -> bool:
    here, tests = _key(version), {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "=": lambda a, b: a == b}
    parts = re.findall(r"(<=|>=|<|>|=)\s*([\w.\-]+)", spec)
    return bool(here and parts) and all((k := _key(v)) is not None and tests[op](here, k) for op, v in parts)


def known(app: str, version: str) -> list[dict]:
    data = json.loads(Path(__file__).with_name("known.json").read_text("utf-8"))
    return [{"id": i, "severity": s, "title": t} for i, s, spec, t in data.get(app, []) if affected(version, spec)]


def list_date() -> str:
    return json.loads(Path(__file__).with_name("known.json").read_text("utf-8"))["checked"]


def _version(app: str, name: str, version: str) -> list[Problem]:
    if not _key(version or ""):
        return [Problem("version-unknown", "medium", f"Couldn't tell which version of {name} this is", f"Run {name}'s update, then check again.")]
    hits = known(app, version)
    if not hits:
        return []
    bad = [h for h in hits if h["severity"] in ("critical", "high")]
    some = "; ".join(f"{h['title']} ({h['id']})" for h in hits[:3])
    return [Problem("known-vulnerabilities", "high" if bad else "medium",
                    f"{name} {version} has {len(hits)} known {'vulnerability' if len(hits) == 1 else 'vulnerabilities'}"
                    + (f", {len(bad)} serious" if bad else ""), f"Update {name} to the newest version. Includes: {some}.")]


def _files(top: Path, names: tuple) -> list[Problem]:
    """Looks at who may open the files, not at what is in them."""
    out = []
    if _SYNCED.search(str(top.resolve())):
        out.append(Problem("synced", "medium", "Its folder is inside a cloud-synced folder", "Move it out, so your keys and chats aren't copied to the cloud."))
    if os.name != "posix":
        return out
    write = read = None
    for path in [top, *(top / n for n in names)]:
        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            write = write or path
        elif mode & (stat.S_IRGRP | stat.S_IROTH) and path != top:
            read = read or path
    if write:
        out.append(Problem("writable", "high", f"Other users of this computer can change {write.name}", f"Run: chmod go-w {write}"))
    if read:
        out.append(Problem("readable", "medium", f"Other users of this computer can read {read.name}", f"Run: chmod 600 {read}"))
    return out


def _root() -> list[Problem]:
    if getattr(os, "geteuid", lambda: 1)() == 0:
        return [Problem("root", "medium", "It's running as the computer's administrator (root)", "Run it as an ordinary user, so one bad command can't take over the whole computer.")]
    return []


def _at(data, *keys):
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _public(host) -> bool:
    return isinstance(host, str) and host.strip() != "" and host.strip().lower() not in ("localhost", "::1", "[::1]") and not host.strip().startswith("127.")


def _settings(path: Path) -> tuple[dict, list[Problem]]:
    if not path.is_file():
        return {}, []
    try:
        data = _parse(path)
        return (data if isinstance(data, dict) else {}), []
    except (OSError, ValueError, YamlError):
        return {}, [Problem("unreadable", "medium", f"{path.name} couldn't be read, so its settings weren't checked", "Fix the file, then check again.")]


def _hermes(home: Path, version: str) -> list[Problem]:
    cfg, out = _settings(home / "config.yaml")
    out += _version("hermes", "Hermes", version)
    mode = _at(cfg, "approvals", "mode")
    if mode is False or str(mode).lower() in ("off", "yolo") or os.environ.get("HERMES_YOLO_MODE", "").lower() in ("1", "true", "yes"):
        out.append(Problem("approvals-off", "high", "Approval prompts are switched off", "In config.yaml, set approvals.mode to smart or manual. Grrrds' own questions need this too."))
    auto = [k for k in ("cron_mode", "single_query_mode", "unattended_mode") if str(_at(cfg, "approvals", k)).lower() == "approve"]
    if auto:
        out.append(Problem("auto-approve", "medium", "Risky commands are approved by themselves when nobody is there", f"In config.yaml, set approvals.{auto[0]} to deny."))
    if any(v is True or str(v).lower() == "true" for v in (_at(cfg, "gateway", "allow_all_users"), cfg.get("allow_all_users"), os.environ.get("GATEWAY_ALLOW_ALL_USERS"))):
        out.append(Problem("open-to-all", "high", "Anyone who finds your agent can give it orders", "Turn off gateway.allow_all_users and list the people allowed instead."))
    for label, place in (("The API", _at(cfg, "gateway", "api_server")), ("The API", _at(cfg, "gateway", "platforms", "api_server", "extra")), ("The web app", cfg.get("webapp"))):
        if _public(_at(place, "host")) and _at(place, "enabled") is not False:
            out.append(Problem("listening", "medium", f"{label} can be reached from other computers", "Set its host to 127.0.0.1, and use a private network such as Tailscale to reach it from elsewhere."))
            break
    return out + _files(home, ("config.yaml", ".env")) + _root()


def _openclaw(home: Path) -> tuple[str, list[Problem]]:
    cfg, out = _settings(home / "openclaw.json")
    version = str(_at(cfg, "meta", "lastTouchedVersion") or "")
    out += _version("openclaw", "OpenClaw", version)
    gate = cfg.get("gateway") if isinstance(cfg.get("gateway"), dict) else {}
    none, bind = _at(gate, "auth", "mode") == "none", gate.get("bind")
    away = bind in ("lan", "tailnet", "custom")
    if none:
        out.append(Problem("no-login", "high", "Its control panel has no password", "In openclaw.json, set gateway.auth.mode to token and add a long random token."))
    if _at(gate, "tailscale", "mode") == "funnel":
        out.append(Problem("on-internet", "high", "Its control panel is open to the whole internet", "In openclaw.json, change gateway.tailscale.mode from funnel to serve or off."))
    elif away:
        out.append(Problem("listening", "high" if none else "medium", "Its control panel can be reached from other computers", "In openclaw.json, set gateway.bind to loopback."))
    token = _at(gate, "auth", "token")
    if isinstance(token, str) and not token.startswith("${") and len(token) < 24:
        out.append(Problem("short-token", "medium", "Its access token is short enough to guess", "Replace gateway.auth.token with 32 or more random characters."))
    ui = gate.get("controlUi") if isinstance(gate.get("controlUi"), dict) else {}
    weak = [k for k, v in ui.items() if v is True and (k.startswith("dangerously") or k == "allowInsecureAuth")]
    if weak:
        out.append(Problem("weak-panel", "high", "A safety check on its control panel is switched off", f"In openclaw.json, remove gateway.controlUi.{weak[0]}."))
    if "*" in (ui.get("allowedOrigins") or []):
        out.append(Problem("any-site", "medium", "Any website can talk to its control panel", "In openclaw.json, list your own address in gateway.controlUi.allowedOrigins."))
    channels = cfg.get("channels") if isinstance(cfg.get("channels"), dict) else {}
    rooms = [(n, c) for n, c in channels.items() if isinstance(c, dict)]
    rooms += [(n, a) for n, c in rooms if isinstance(c.get("accounts"), dict) for a in c["accounts"].values() if isinstance(a, dict)]
    direct = sorted({n for n, c in rooms if c.get("dmPolicy") == "open" or _at(c, "dm", "policy") == "open"})
    groups = sorted({n for n, c in rooms if c.get("groupPolicy") == "open"})
    if direct:
        out.append(Problem("open-to-all", "high", f"Anyone can message it on {', '.join(direct)[:80]}", "In openclaw.json, set dmPolicy to pairing."))
    if groups:
        out.append(Problem("open-groups", "medium", f"Anyone in a group can use it on {', '.join(groups)[:80]}", "In openclaw.json, set groupPolicy to allowlist."))
    if "*" in str([v for v in (_at(cfg, "tools", "elevated", "allowFrom") or {}).values()] if isinstance(_at(cfg, "tools", "elevated", "allowFrom"), dict) else ""):
        out.append(Problem("elevated", "high", "Every sender can run commands outside its safe area", "In openclaw.json, list trusted people in tools.elevated.allowFrom."))
    if _at(cfg, "tools", "exec", "security") == "full":
        out.append(Problem("exec-full", "medium", "It can run any command without asking", "In openclaw.json, set tools.exec.security to allowlist."))
    return version, out + _files(home, ("openclaw.json", "credentials")) + _root()


def _result(app: str, version: str, problems: list[Problem]) -> dict:
    order = list(LEVEL)
    return {"app": app, "version": version, "problems": [asdict(p) for p in sorted(problems, key=lambda p: order.index(p.level))]}


def hermes(home: Path, version: str) -> dict:
    return _result("Hermes", version, _hermes(home, version))


def openclaw(home: Path) -> dict:
    version, problems = _openclaw(home)
    return _result("OpenClaw", version, problems)


def openclaw_version(home: Path) -> str:
    """The version that last saved its settings. Used when the program itself can't be found."""
    return str(_at(_settings(home / "openclaw.json")[0], "meta", "lastTouchedVersion") or "")


def hermes_version(home: Path) -> str:
    """For use outside Hermes: the version written in its own program folder."""
    try:
        m = re.search(r'^version\s*=\s*"([^"]+)"', (home / "hermes-agent" / "pyproject.toml").read_text("utf-8")[:20000], re.M)
        return m.group(1) if m else ""
    except OSError:
        return ""


def check(home: Path) -> list[dict]:
    """Every self-hosted agent found in this home folder."""
    out = []
    if (home / ".hermes").is_dir():
        out.append(hermes(home / ".hermes", hermes_version(home / ".hermes")))
    if (home / ".openclaw").is_dir():
        out.append(openclaw(home / ".openclaw"))
    return out


def text(results: list[dict]) -> str:
    if not results:
        return "No Hermes or OpenClaw setup found on this computer."
    lines = []
    for r in results:
        name = plain(f"{r['app']} {r['version']}".strip())
        lines.append(f"{name}: " + (f"{len(r['problems'])} to fix" if r["problems"] else "no known problems"))
        for p in r["problems"]:
            lines.append(f"  {LEVEL[p['level']]}: {plain(p['title'])}\n    {plain(p['fix'])}")
    age = (time.time() - time.mktime(time.strptime(list_date(), "%Y-%m-%d"))) / 86400
    lines.append(f"\nVulnerability list from {list_date()}." + (" It's over 30 days old, so update Grrrds." if age > 30 else "")
                 + "\nThis checks common mistakes, not everything. For a deeper look, also run: hermes security audit, or openclaw security audit --deep")
    return "\n".join(lines)
