"""How up to date this computer and its AI tools are, as a color and a score.

Works from records already on the computer and a dated list of releases inside this tool. It goes online only when asked
to (see online.py), and never installs or changes anything."""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import plistlib
import platform
import re
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path

from . import rules

COLORS = {"green": "Up to date", "orange": "Update soon", "red": "Update now", "gray": "Can't tell"}
# Days since a newer version came out, then days since the computer's last update. Computers get fixes about once a month.
BEHIND, PATCHED = (14, 60), (35, 90)
LIST_LASTS = 30         # AI tools release weekly, so an older list can't say that something is the newest
APP_AGE = (45, 120)     # days since an editor or desktop app was built, when there's no list of its releases
POINTS = {"green": 1, "orange": 0.5, "red": 0}


@dataclass
class Age:
    id: str
    name: str
    version: str
    color: str
    detail: str
    fix: str = ""


def releases() -> dict:
    return json.loads(Path(__file__).with_name("releases.json").read_text("utf-8"))


def _nums(version: str) -> tuple:
    m = re.match(r"v?(\d+(?:\.\d+)*)", version or "")
    return tuple(int(n) for n in m.group(1).split(".")) if m else ()


def _day(text) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(text)[:10])
    except ValueError:
        return None


def _color(days: int, limits: tuple[int, int]) -> str:
    return "green" if days <= limits[0] else "orange" if days <= limits[1] else "red"


def _ago(days: int) -> str:
    if days < 1:
        return "today"
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''} ago"
    return f"{round(days / 30.4)} months ago" if days < 700 else f"{days / 365:.1f} years ago"


def _span(days: int) -> str:
    return _ago(days).removesuffix(" ago") if days else "0 days"


# --- one AI tool against its list of releases ---------------------------------

def rate_tool(key: str, name: str, version: str, fix: str, today: dt.date, data: dict, latest: str = "") -> Age:
    mine, info = _nums(version), data["tools"][key]
    if not mine:
        return Age(key, name, "", "gray", "Its version couldn't be read.", fix)
    checked = _day(data["checked"]) or today
    if key in ("hermes", "openclaw"):
        from .setupcheck import known
        bad = sum(k["severity"] in ("critical", "high") for k in known(key, version))
        if bad:
            return Age(key, name, version, "red", f"This version has {bad} serious known {'vulnerability' if bad == 1 else 'vulnerabilities'}. The newest is {latest or info['newest']}.", fix)
    newer = sorted((d, v) for v, d in info["releases"] if _nums(v) > mine)
    newest = latest or info["newest"]
    for line in info["supported"]:          # a slower-moving release line that still gets fixes
        if line != info["newest"] and _nums(line)[:2] == mine[:2] and mine >= _nums(line):
            return Age(key, name, version, "green", "The newest of its long-term version.")
    if _nums(newest) <= mine or not (newer or latest):
        if latest or (today - checked).days <= LIST_LASTS:
            return Age(key, name, version, "green", "The newest version" + ("." if latest else f" as of {checked:%B} {checked.day}."))
        return Age(key, name, version, "gray", f"The newest version this tool knows about, but its list is {(today - checked).days} days old. Update Grrrds, or add --online.", fix)
    since = _day(newer[0][0]) if newer else checked
    days = max(0, (today - since).days)
    many = f", {len(newer)} releases behind" if len(newer) > 1 else ""
    return Age(key, name, version, _color(days, BEHIND), f"{'Out of date for ' + _span(days) if days else 'A newer version came out today'}{many}. The newest is {newest}.", fix)


# --- finding AI tools without running them ------------------------------------

NPM = {"openclaw": "openclaw", "claude-code": "@anthropic-ai/claude-code", "codex": "@openai/codex", "gemini-cli": "@google/gemini-cli"}
PROGRAM = {"openclaw": "openclaw", "claude-code": "claude", "codex": "codex", "gemini-cli": "gemini", "ollama": "ollama"}
NAMES = {"openclaw": "OpenClaw", "claude-code": "Claude Code", "codex": "Codex", "gemini-cli": "Gemini CLI", "ollama": "Ollama"}
UPDATE = {"openclaw": "openclaw update", "claude-code": "claude update", "codex": "npm install -g @openai/codex@latest",
          "gemini-cli": "npm install -g @google/gemini-cli@latest", "ollama": "Download it again from ollama.com"}


def installed(key: str, home: Path, which=shutil.which, run=None) -> tuple[str, str]:
    """Returns (version, how to update). Reads the files next to the program. Runs "--version" only if given a way to."""
    found = which(PROGRAM[key]) or next((str(p) for p in (home / ".local/bin" / PROGRAM[key], home / ".openclaw/bin" / PROGRAM[key]) if p.exists()), "")
    if not found:
        return "", ""
    real = Path(os.path.realpath(found))
    brew = re.search(r"/(?:Cellar|Caskroom)/([^/]+)/v?(\d+(?:\.\d+)+)", real.as_posix())
    fix = f"brew upgrade {brew.group(1)}" if brew else UPDATE[key]
    if key in NPM:
        places = [*real.parents][:8] + [Path(found).parent / "node_modules" / NPM[key], Path(found).parent.parent / "lib/node_modules" / NPM[key]]
        for folder in places:
            try:
                info = json.loads((folder / "package.json").read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(info, dict) and info.get("name") == NPM[key] and _nums(str(info.get("version"))):
                return str(info["version"]), fix
    if brew:
        return brew.group(2), fix
    if m := re.search(r"/versions/v?(\d+(?:\.\d+)+)(?:/|$)", real.as_posix()):
        return m.group(1), fix
    if run and (m := re.search(r"\d+(?:\.\d+)+", run([found, "--version"]))):
        return m.group(0), fix
    return "?", fix


def node(today: dt.date, data: dict, which=shutil.which, run=None) -> Age | None:
    """OpenClaw, Codex and Gemini CLI run on Node.js, so an unsupported one leaves them exposed."""
    found = which("node")
    if not found:
        return None
    real = os.path.realpath(found)
    m = re.search(r"/(?:Cellar/node(?:@\d+)?|versions/node|node)/v?(\d+\.\d+\.\d+)", real.replace("\\", "/")) or (run and re.search(r"v(\d+\.\d+\.\d+)", run([found, "--version"])))
    if not m:
        return None
    version, fix = m.group(1), "brew upgrade node" if "/Cellar/" in real else "Get the long-term version from nodejs.org, or use the tool you installed it with"
    row = _support(data, "nodejs", version.split(".")[0])
    if _ended(row, today):
        return Age("node", "Node.js", version, "red", f"This version stopped getting security fixes on {row['ends']}.", fix)
    if not row or _nums(version) >= _nums(row["latest"]):
        return Age("node", "Node.js", version, "green", f"The newest Node.js {version.split('.')[0]}." if row else "Newer than this tool's list.")
    out = _day(row["date"]) or today
    # Releases come about every month, so being several behind means it has waited longer than the latest one shows.
    waited = max(0, (today - out).days) + 30 * max(0, _nums(row["latest"])[1] - _nums(version)[1] - 1)
    return Age("node", "Node.js", version, _color(waited, BEHIND), f"Node.js {row['latest']} is out, with fixes this one doesn't have.", fix)


# --- editors and desktop apps: dated by when they were built --------------------

def apps(home: Path, root: Path = Path("/"), local: Path | None = None) -> list[tuple[str, str, dt.date]]:
    """(name, version, build date) for editors based on VS Code, and on a Mac for a few AI apps."""
    local = local or Path(os.environ.get("LOCALAPPDATA") or home / "AppData/Local")
    out = {}
    editors = {"VS Code": ("Visual Studio Code.app", "code", "Microsoft VS Code"), "Cursor": ("Cursor.app", "cursor", "cursor"),
               "Windsurf": ("Windsurf.app", "windsurf", "Windsurf"), "VSCodium": ("VSCodium.app", "codium", "VSCodium"), "Antigravity": ("Antigravity.app", "antigravity", "Antigravity")}
    for name, (mac, linux, windows) in editors.items():
        for path in (root / "Applications" / mac / "Contents/Resources/app/product.json", home / "Applications" / mac / "Contents/Resources/app/product.json",
                     root / "usr/share" / linux / "resources/app/product.json", root / "opt" / linux / "resources/app/product.json",
                     root / "snap" / linux / "current/usr/share" / linux / "resources/app/product.json", local / "Programs" / windows / "resources/app/product.json"):
            try:
                info = json.loads(path.read_text("utf-8"))
                day = _day(info.get("date"))
            except (OSError, ValueError, AttributeError):
                continue
            if day:
                out[name] = (name, str(info.get("version") or "")[:30], day)
                break
    for name, mac in (("Claude app", "Claude.app"), ("ChatGPT app", "ChatGPT.app"), ("LM Studio", "LM Studio.app")):
        path = root / "Applications" / mac / "Contents/Info.plist"
        try:
            info = plistlib.loads(path.read_bytes())
            out[name] = (name, str(info.get("CFBundleShortVersionString") or "")[:30], dt.date.fromtimestamp(path.stat().st_mtime))
        except (OSError, ValueError, plistlib.InvalidFileException, AttributeError):
            continue
    return list(out.values())


# --- the computer itself --------------------------------------------------------

def _support(data: dict, product: str, cycle: str) -> dict:
    return next((r for r in data["support"].get(product, []) if r["cycle"] == cycle), {})


def _ended(row: dict, today: dt.date) -> bool:
    ends = _day(row.get("ends"))
    return bool(row.get("ended") or (ends and ends < today))


def _mac(root: Path, today: dt.date, data: dict) -> Age:
    def plist(rel, empty):
        try:
            return plistlib.loads((root / rel).read_bytes())
        except (OSError, ValueError, plistlib.InvalidFileException):
            return empty
    system = plist("System/Library/CoreServices/SystemVersion.plist", {})
    version = str(system.get("ProductVersion") or "")
    major = version.split(".")[0]
    fix = "System Settings > General > Software Update"
    if not major.isdigit():
        return Age("computer", "macOS", version, "gray", "Its version couldn't be read.", fix)
    history = plist("Library/Receipts/InstallHistory.plist", [])
    days = [r["date"].date() for r in history if isinstance(r, dict) and isinstance(r.get("date"), dt.datetime)
            and re.match(r"macOS|Mac OS|Security Update|Rapid Security|Background Security", str(r.get("displayName")))]
    last = max((d for d in days if d <= today), default=None)
    row = _support(data, "macos", major)
    settings = plist("Library/Preferences/com.apple.SoftwareUpdate.plist", {})
    tip = " Automatic updates are off." if isinstance(settings, dict) and settings.get("AutomaticallyInstallMacOSUpdates") is False else ""
    when = f" Last updated {_ago((today - last).days)}." if last else ""
    if _ended(row, today):
        return Age("computer", "macOS", version, "red", f"Apple no longer fixes security problems in macOS {major}.{when}", fix)
    if not row:
        newest = max((int(r["cycle"]) for r in data["support"]["macos"] if r["cycle"].isdigit()), default=0)
        if int(major) < newest:
            return Age("computer", "macOS", version, "red", f"macOS {major} is too old to get security fixes.{when}", fix)
        return _by_date("macOS", version, last, today, fix, tip)
    if _nums(version) < _nums(row["latest"]):
        out = _day(row["date"])
        waited = (today - out).days if out else 0
        if last:           # it was probably behind before the very latest fix came out
            waited = max(waited, (today - last).days - PATCHED[0])
        return Age("computer", "macOS", version, _color(max(waited, 0), BEHIND), f"macOS {row['latest']} is out.{when}{tip}", fix)
    listed = (today - (_day(data["checked"]) or today)).days
    if listed > LIST_LASTS:
        return _by_date("macOS", version, last, today, fix, tip)
    return Age("computer", "macOS", version, "green", f"The newest macOS {major}.{when}{tip}", fix if tip else "")


def _by_date(name: str, version: str, last: dt.date | None, today: dt.date, fix: str, extra: str = "", restart: bool = False) -> Age:
    if last is None:
        color, detail = ("orange", "It's waiting for a restart to finish updating.") if restart else ("gray", "No record of its last update was found.")
        return Age("computer", name, version, color, detail + extra, fix)
    days = max(0, (today - last).days)
    color = _color(days, PATCHED)
    detail = f"Last updated {_ago(days)}."
    if restart:
        detail += " It's waiting for a restart to finish."
        color = "orange" if color == "green" else color
    return Age("computer", name, version, color, detail + extra, fix if color != "green" or extra else "")


def _linux(root: Path, today: dt.date, data: dict) -> Age:
    try:
        lines = (root / "etc/os-release").read_text("utf-8").splitlines()
    except OSError:
        return Age("computer", "Linux", "", "gray", "Its version couldn't be read.")
    info = {k: v.strip("\"'") for k, _, v in (line.partition("=") for line in lines) if v}
    name, version, kind = info.get("NAME", "Linux")[:40], info.get("VERSION_ID", "")[:20], info.get("ID", "")
    family = f"{kind} {info.get('ID_LIKE', '')}"
    days: list[dt.date] = []

    def note(text):
        if d := _day(text):
            days.append(d)

    def read(path: Path) -> str:
        try:
            with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as fh:
                return fh.read(20_000_000).decode("utf-8", "replace")
        except (OSError, EOFError):
            return ""
    fix = "sudo apt update && sudo apt upgrade"
    if "debian" in family or "ubuntu" in family:
        for path in sorted((root / "var/log/apt").glob("history.log*")):
            for entry in read(path).split("\n\n"):
                if "\nUpgrade:" in "\n" + entry and (m := re.search(r"Start-Date: (\S+)", entry)):
                    note(m.group(1))
    elif "arch" in family:
        fix = "sudo pacman -Syu"
        for m in re.finditer(r"^\[(\d{4}-\d\d-\d\d)[^\]]*\] \[PACMAN\] starting full system upgrade", read(root / "var/log/pacman.log"), re.M):
            note(m.group(1))
    elif re.search(r"fedora|rhel|centos", family):
        fix = "sudo dnf upgrade"
        for path in sorted((root / "var/log").glob("dnf.rpm.log*")):
            for m in re.finditer(r"^(\d{4}-\d\d-\d\d)\S* \S+ Upgrade[d:]", read(path), re.M):
                note(m.group(1))
    else:
        fix = "Use your system's update tool"
    row = _support(data, kind, version) or _support(data, kind, version.split(".")[0])
    last = max((d for d in days if d <= today), default=None)
    if _ended(row, today):
        return Age("computer", name, version, "red", f"This version stopped getting free security fixes on {row['ends']}." if row.get("ends") else "This version no longer gets security fixes.", f"Move to a newer version of {name}")
    return _by_date(name, version, last, today, fix, restart=(root / "var/run/reboot-required").exists() or (root / "run/reboot-required").exists())


HOTFIX = ("$d=(Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn;"
          "if($d){$d.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture)}")


def _windows_facts() -> dict:
    import winreg
    out = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        for name in ("CurrentBuild", "DisplayVersion", "EditionID"):
            try:
                out[name] = str(winreg.QueryValueEx(key, name)[0])
            except OSError:
                pass
    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired").Close()
        out["restart"] = "yes"
    except OSError:
        pass
    return out


def _windows(facts: dict, today: dt.date, data: dict, run=None) -> Age:
    build = facts.get("CurrentBuild", "")
    long_support = re.search(r"Enterprise|Education", facts.get("EditionID", ""))
    rows = [r for r in data["support"]["windows"] if r["latest"].endswith("." + build)] if build else []
    row = next((r for r in rows if r["cycle"].endswith("-e" if long_support else "-w")), rows[0] if rows else {})
    name = "Windows 11" if build.isdigit() and int(build) >= 22000 else "Windows 10" if build else "Windows"
    version, fix = facts.get("DisplayVersion", ""), "Settings > Windows Update"
    if _ended(row, today):
        return Age("computer", name, version, "red", f"This version stopped getting security fixes on {row['ends']}.", fix)
    m = re.search(r"\d{4}-\d\d-\d\d", run(["powershell", "-NoProfile", "-NonInteractive", "-Command", HOTFIX])) if run else None
    return _by_date(name, version, _day(m.group(0)) if m else None, today, fix, restart="restart" in facts)


def computer(today: dt.date | None = None, data: dict | None = None, root: Path = Path("/"), system: str = "", run=None, facts: dict | None = None) -> Age:
    today, data, system = today or dt.date.today(), data or releases(), system or platform.system()
    if system == "Darwin":
        return _mac(root, today, data)
    if system == "Windows":
        try:
            return _windows(_windows_facts() if facts is None else facts, today, data, run)
        except (OSError, ImportError):
            return Age("computer", "Windows", "", "gray", "Its update records couldn't be read.", "Settings > Windows Update")
    return _linux(root, today, data)


# --- everything together ----------------------------------------------------------

def hermes(version: str, today: dt.date | None = None, data: dict | None = None, latest: str = "") -> Age:
    return rate_tool("hermes", "Hermes", version, "hermes update", today or dt.date.today(), data or releases(), latest)


def score(ages: list[Age]) -> dict:
    """0 to 100. The weakest item sets the color and so the range: red 0 to 49, orange 50 to 79, all green 100.
    Within the range, each thing that gets updated moves it up."""
    rated = [a.color for a in ages if a.color in POINTS]
    if not rated:
        return {"score": None, "color": "gray"}
    share = sum(POINTS[c] for c in rated) / len(rated)
    if "red" in rated:
        return {"score": int(49 * share + 0.5), "color": "red"}
    if "orange" in rated:
        return {"score": int(50 + 58 * (share - 0.5) + 0.5), "color": "orange"}
    return {"score": 100, "color": "green"}


def result(ages: list[Age], data: dict | None = None, online: bool = False) -> dict:
    order = ["red", "orange", "gray", "green"]
    checked = (data or releases())["checked"]
    return {**score(ages), "list": checked, "online": online, "items": [asdict(a) for a in sorted(ages, key=lambda a: order.index(a.color))]}


def check(home: Path, today: dt.date | None = None, run=None, latest: dict | None = None, root: Path = Path("/"), which=shutil.which, system: str = "") -> dict:
    from .setupcheck import hermes_version, openclaw_version
    today, data, latest = today or dt.date.today(), releases(), latest or {}
    ages = [computer(today, data, root, system, run)]
    if (home / ".hermes").is_dir():
        ages.append(hermes(hermes_version(home / ".hermes"), today, data, latest.get("hermes", "")))
    for key in PROGRAM:
        version, fix = installed(key, home, which, run)
        if key == "openclaw" and not _nums(version):
            version, fix = openclaw_version(home / ".openclaw") or version, UPDATE[key]
        if version:
            ages.append(rate_tool(key, NAMES[key], version, fix, today, data, latest.get(key, "")))
    if runtime := node(today, data, which, run):
        ages.append(runtime)
    for name, version, built in apps(home, root):
        days = max(0, (today - built).days)
        color = _color(days, APP_AGE)
        ages.append(Age("app-" + name.lower().replace(" ", "-"), name, version, color, f"This version was made {_ago(days)}.", "" if color == "green" else "Use the app's own Check for Updates"))
    return result(ages, data, bool(latest))


def text(r: dict, paint: bool = False, hint: str = " Add --online for the very latest.") -> str:
    code = {"green": "32", "orange": "33", "red": "31", "gray": "90"}
    plain = rules.plain          # versions and names come from other programs' files
    c = lambda color, words: f"\033[{code[color]}m{words}\033[0m" if paint else words
    head = "Update score: " + (c(r["color"], f"{r['score']} out of 100, {COLORS[r['color']].lower()}") if r["score"] is not None else "can't tell")
    unknown = sum(i["color"] == "gray" for i in r["items"])
    lines = [head + (f" ({unknown} not counted, because it couldn't tell)" if unknown and r["score"] is not None else "")]
    for i in r["items"]:
        lines.append(f"  {c(i['color'], '●')} {COLORS[i['color']]}: {plain((i['name'] + ' ' + i['version']).strip())}. {plain(i['detail'])}")
        if i["fix"] and i["color"] != "green":
            lines.append(f"      {plain(i['fix'])}")
    lines.append("Looked up the newest versions online just now." if r["online"] else f"Compared with releases up to {r['list']}.{hint}")
    return "\n".join(lines)
