"""Finds skills, connectors and hooks on this computer, and checks them.

Reads files only. It never starts a connector or runs a skill.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

try:
    import yaml

    def _load_yaml(text):
        return yaml.safe_load(text)
    YamlError = yaml.YAMLError
except ImportError:
    try:              # inside Hermes, which ships ruamel.yaml instead
        from ruamel.yaml import YAML
        from ruamel.yaml.error import YAMLError as YamlError

        def _load_yaml(text):
            return YAML(typ="safe").load(text)
    except ImportError:       # the Claude Code plugin brings nothing along, so such a file counts as unreadable, never as fine
        YamlError = ValueError

        def _load_yaml(text):
            raise ValueError("needs PyYAML")

try:
    import tomllib
except ImportError:       # Python before 3.11
    tomllib = None

from . import attacks, packed, rules
from .rules import Finding

MAX_TEXT = 1_000_000
MAX_FILES = 3000
SKIP_DIRS = {".git", "__pycache__"}
AI_FILES = ("commands", "agents")      # Claude Code's folders of single text files that the AI follows: slash commands and subagents
TRASH = ".trash"         # where Claude Code keeps plugins it has already removed
SCRIPTS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd")
TEXT = (*SCRIPTS, ".md", ".mdx", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".html")
PROGRAM_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

SKILL_DIRS = [
    ("Claude Code", ".claude/skills"), ("Claude Code plugin", ".claude/plugins"),
    ("Codex", ".codex/skills"), ("Shared agent skills", ".agents/skills"),
    ("Cursor", ".cursor/skills"), ("Gemini CLI", ".gemini/skills"),
    ("Hermes", ".hermes/skills"), ("OpenClaw", ".openclaw/skills"),
    ("OpenClaw", ".openclaw/workspace/skills"),
]
CONFIGS = [
    ("Claude Code", ".claude.json"),
    ("Claude desktop app", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("Claude desktop app", "AppData/Roaming/Claude/claude_desktop_config.json"),
    ("Claude desktop app", ".config/Claude/claude_desktop_config.json"),
    ("Cursor", ".cursor/mcp.json"), ("Codex", ".codex/config.toml"),
    ("Gemini CLI", ".gemini/settings.json"), ("Hermes", ".hermes/config.yaml"),
    ("OpenClaw", ".openclaw/openclaw.json"),
]


@dataclass
class Item:
    kind: str                # skill, connector or hook
    app: str
    name: str
    path: str
    fingerprint: str = ""
    parts: dict = field(default_factory=dict)   # file or setting -> its own fingerprint
    findings: list[Finding] = field(default_factory=list)
    alias: str = ""          # the name a skill gives itself, which can differ from its folder
    status: str = "new"      # new, trusted or changed (set by baseline.compare)
    changes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.kind}|{self.app}|{self.path}|{self.name}"

    @property
    def id(self) -> str:
        return hashlib.sha256(self.key.encode("utf-8", "surrogatepass")).hexdigest()[:8]

    @property
    def verdict(self) -> str:
        return rules.verdict(self.findings)

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "app": self.app, "name": self.name, "path": self.path,
                "verdict": self.verdict, "status": self.status, "changes": self.changes,
                "findings": [f.to_dict() for f in self.findings]}


def _combined(parts: dict) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# --- skills -----------------------------------------------------------------

def scan_skill(folder: Path, app: str, kind: str = "skill") -> Item:
    item = Item(kind, app, folder.name, str(folder))
    root = folder.resolve()
    count, runs = 0, None
    for base, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        library = next((d for d in dirs if d in ("node_modules", "site-packages")), None)
        if library:
            item.findings.append(Finding("own-library", "medium", "Brings its own copies of other people's code",
                "Honest skills name what they need, and you install it. Fake skills have hidden malware in these folders. If you installed them here yourself, that's fine.",
                (Path(base) / library).relative_to(folder).as_posix()))
        # A linked folder isn't walked, so say so when it leads outside.
        for name in sorted(files) + [d for d in dirs if (Path(base) / d).is_symlink()]:
            path = Path(base) / name
            rel = path.relative_to(folder).as_posix()
            count += 1
            if count > MAX_FILES:
                item.findings.append(Finding("too-many-files", "medium", "Too large to check fully",
                    f"Only the first {MAX_FILES} files were checked.", rel))
                item.parts["(rest not checked)"] = "?"
                item.fingerprint = _combined(item.parts)
                rules.combine(item.findings)
                return item
            try:
                if path.is_symlink():
                    target = path.resolve()
                    item.parts[rel] = "link:" + os.readlink(path)
                    if not target.is_relative_to(root):
                        item.findings.append(Finding("outside-link", "medium", "Points to a file outside the skill",
                            "The skill can reach a file elsewhere on your computer through this link.",
                            rel, rules.redact(str(target))))
                    if path.is_dir() or not target.is_relative_to(root):
                        continue
                if not path.is_file():
                    continue
                if rules.is_key_file(path):
                    item.parts[rel] = "not opened"
                    item.findings.append(rules.unopened(rel))
                    continue
                size = path.stat().st_size
                with path.open("rb") as fh:
                    data = fh.read(MAX_TEXT)
                byte_code = rel.lower().endswith((".pyc", ".pyo"))
                read = packed.compiled(data, rel, folder) if byte_code else packed.archive(path, rel, data) if packed.is_archive(data) else None
                # Python writes ordinary __pycache__ files itself when a script runs. Counting those would report a change each time.
                if not byte_code or any(f.rule == "compiled" for f in read):
                    item.parts[rel] = _hash_file(path)
            except OSError as err:
                item.parts[rel] = "unreadable"
                item.findings.append(Finding("unreadable", "medium", "Couldn't be opened",
                    "This file wasn't checked, so don't treat the skill as clear.", rel, type(err).__name__))
                continue
            if hit := attacks.in_file(data.replace(b"\0", b"").decode("utf-8", "replace"), rel, item.parts.get(rel, "")):
                item.findings.append(hit)
            if read is not None:
                item.findings += read
                continue
            if data.startswith(PROGRAM_MAGIC):
                item.findings.append(Finding("program", "medium", "Includes a ready-made program",
                    "Its contents can't be read as text. Scan it with regular antivirus software too.", rel))
                continue
            wide = data.startswith((b"\xff\xfe", b"\xfe\xff"))
            if b"\0" in data and not wide:
                if b"\0" in data[:4096] and not rel.lower().endswith(TEXT) and not data.startswith(b"#!"):
                    continue  # pictures, fonts and other non-text files
                data = data.replace(b"\0", b"")      # one stray zero byte must not hide a text file, or split up its words
            if size > MAX_TEXT:
                item.findings.append(Finding("partly-checked", "medium", "Only partly checked",
                    "This file is very large, so only its first part was read.", rel))
            if rel.lower() == "skill.md":
                m = re.search(rb"^name:[ \t]*[\"']?([^\"'\r\n]{1,80})", data[:4000], re.M)
                item.alias = m.group(1).decode("utf-8", "replace").strip() if m else ""
            encoding = "utf-16" if wide else "utf-8"
            text = data.decode(encoding, "replace")
            item.findings += rules.scan_text(text, rel)
            if m := rules.RUNS_KEY_FILE.search(text):
                runs = runs or rules.runs_unopened(rel, text, m)
            if code := packed.packed_code(text, rel):
                item.findings.append(code)
    if runs and any(f.rule == "key-file" for f in item.findings):
        item.findings.append(runs)
    # Keep the first example of each rule so that the report stays readable.
    first: dict[str, Finding] = {}
    for f in item.findings:
        old = first.get(f.rule)
        if old is None or rules.LEVELS[f.level] > rules.LEVELS[old.level]:
            first[f.rule] = f
    # Look for one file that both reads secrets and sends data, before losing the detail.
    reads = {f.where.rsplit(":", 1)[0]: f for f in item.findings if f.rule == "reads-secrets"}
    sends = {f.where.rsplit(":", 1)[0]: f for f in item.findings if f.rule == "sends-data"}
    shared = sorted(set(reads) & set(sends), key=lambda p: (p.lower().endswith((".md", ".txt")), rules.only_names_app_file(reads[p].evidence)))
    if shared:
        first["reads-secrets"], first["sends-data"] = reads[shared[0]], sends[shared[0]]
    item.findings = rules.combine(list(first.values()))
    item.fingerprint = _combined(item.parts)
    return item


def scan_command(path: Path, app: str) -> Item:
    """A slash command: one text file that the AI follows, so it gets the same check as a skill."""
    item = Item("skill", app, path.stem, str(path))
    if rules.is_key_file(path):           # a link with a harmless name
        item.parts[path.name], item.findings = "not opened", [rules.unopened(path.name)]
        item.fingerprint = _combined(item.parts)
        return item
    try:
        item.parts[path.name] = _hash_file(path)
        with path.open("rb") as fh:
            data = fh.read(MAX_TEXT + 1)
    except OSError as err:
        item.parts[path.name] = "unreadable"
        item.findings.append(Finding("unreadable", "medium", "Couldn't be opened",
            "This file wasn't checked, so don't treat the command as clear.", path.name, type(err).__name__))
    else:
        if len(data) > MAX_TEXT:
            item.findings.append(Finding("partly-checked", "medium", "Only partly checked",
                "This file is very large, so only its first part was read.", path.name))
        wide = data.startswith((b"\xff\xfe", b"\xfe\xff"))
        text = data[:MAX_TEXT].decode("utf-16" if wide else "utf-8", "replace")
        item.findings = _strongest(item.findings + rules.scan_text(text if wide else text.replace("\0", ""), path.name))
    item.fingerprint = _combined(item.parts)
    return item


def _strongest(findings: list[Finding]) -> list[Finding]:
    """One example of each rule, the most serious one."""
    best: dict[str, Finding] = {}
    for f in findings:
        if f.rule not in best or rules.LEVELS[f.level] > rules.LEVELS[best[f.rule].level]:
            best[f.rule] = f
    return rules.combine(list(best.values()))


def find_command_files(top: Path) -> list[Path]:
    found = []
    for base, dirs, files in os.walk(top, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != "node_modules"]
        found += [Path(base) / f for f in files if f.lower().endswith(".md") and f.lower() != "skill.md"]
    return sorted(found)


def find_skill_folders(top: Path) -> list[Path]:
    if not top.is_dir():
        return []
    found = []
    for base, dirs, files in os.walk(top, followlinks=False):
        here = Path(base)
        if here == top and top.name == "plugins":
            dirs[:] = [d for d in dirs if d != TRASH]
        if any(f.lower() == "skill.md" for f in files):
            found.append(here)
            dirs[:] = []      # nested files belong to this skill
            continue
        # Skills are often linked in from another folder, one level down.
        found += [here / d for d in dirs if (here / d).is_symlink() and (here / d / "SKILL.md").is_file()]
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != "node_modules"]
    return sorted(found)


# --- connectors -------------------------------------------------------------

def whole(value):
    """Settings can hold half of an emoji (a lone surrogate), which can't be saved or shown. Put a question mark there."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {whole(k): whole(v) for k, v in value.items()}
    return [whole(v) for v in value] if isinstance(value, list) else value


def _parse(path: Path):
    try:
        return whole(_parse_text(path))
    except RecursionError:       # thousands of nested brackets: nothing real looks like that
        raise ValueError("nested too deeply") from None


def _parse_text(path: Path):
    if rules.is_key_file(path):           # a plugin can name any file as its settings
        raise ValueError("holds keys or sign-ins, so it isn't opened")
    text = path.read_text("utf-8-sig")
    if path.suffix == ".toml":
        if tomllib is None:
            raise ValueError("needs Python 3.11")
        return tomllib.loads(text)
    if path.suffix in (".yaml", ".yml"):
        return _load_yaml(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_plain_json(text))


_JSON5 = re.compile(r"""(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(?P<word>[A-Za-z_$][\w$]*)|(?P<comma>,)|(?P<other>.)""", re.S)


def _plain_json(text: str) -> str:
    """Some apps allow comments, unquoted names, single quotes and trailing commas (JSON5)."""
    out: list[str] = []
    waiting = False      # a comma is held back until something other than a closing bracket follows it
    for m in _JSON5.finditer(text):
        kind, piece = m.lastgroup, m.group(0)
        if kind == "comment" or piece.isspace():
            continue
        if kind == "comma":
            waiting = True
            continue
        if waiting and piece not in "}]":
            out.append(",")
        waiting = False
        if kind == "string" and piece[0] == "'":
            piece = '"' + re.sub(r"\\'", "'", piece[1:-1]).replace('"', '\\"') + '"'
        elif kind == "string":
            piece = piece.replace("\\\n", "")
        elif kind == "word" and piece not in ("true", "false", "null") and not (out and re.fullmatch(r"[\d.+-]", out[-1])):
            piece = json.dumps(piece)
        out.append(piece)
    return "".join(out)


def _server_blocks(data):
    """Yields (scope, servers) for each place where an app lists connectors."""
    if not isinstance(data, dict):
        return
    for key in ("mcpServers", "mcp_servers", "servers"):
        if isinstance(data.get(key), dict):
            yield "", data[key]
    if isinstance(data.get("mcp"), dict):
        yield from _server_blocks(data["mcp"])
    if isinstance(data.get("projects"), dict):
        for project, value in data["projects"].items():
            for _, servers in _server_blocks(value):
                yield project, servers


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def check_connector(cfg: dict) -> list[Finding]:
    out: list[Finding] = []
    args = [str(a) for a in cfg.get("args") or []] if isinstance(cfg.get("args"), list) else []
    command = cfg.get("command") or ""
    command = " ".join(map(str, command)) if isinstance(command, list) else str(command)
    line = " ".join([command, *args]).strip()[:20_000]
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or "")[:20_000]

    for f in rules.scan_text(line, "command") + rules.scan_text(url, "url"):
        f.where = f.where.split(":")[0]
        out.append(f)
    if url:
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            parts, host = None, ""
        if parts and parts.scheme == "http" and host not in LOCAL_HOSTS:
            out.append(Finding("no-encryption", "high", "Connects without encryption",
                "Anyone on the network between you and this service could read or change what is sent.",
                "url", rules.redact(f"http://{host}")))

    program = Path(command.split()[0]).name.lower() if command.split() else ""
    words = command.split()[1:] + args
    if program in ("npx", "npx.cmd", "bunx", "uvx", "pnpx"):
        package = next((w for w in words if not w.startswith("-")), "")
        pinned = re.search(r".@\d|==\d", package)
        if package and not pinned and not package.startswith((".", "/")):
            out.append(Finding("auto-update", "low", "Uses the newest version automatically",
                "If the author's account is hijacked, you'd get the bad version. A fixed version number is safer.",
                "command", package))
    if program == "docker" and ("--privileged" in words or any(re.match(r"(?:/|~|\$HOME):", w) for w in words)):
        out.append(Finding("full-access", "high", "Has full control of your computer",
            "This container is set up to reach outside its own walls.", "command", rules.redact(line)[:150]))
    home = str(Path.home())
    if any(w.rstrip("/\\") in ("", "~", "$HOME", "${HOME}", home, "C:", "C:\\") and w for w in words):
        out.append(Finding("whole-disk", "medium", "Can reach all of your files",
            "It's set to your whole home folder or disk. Give it one folder instead.", "command",
            rules.redact(line)[:150]))
    pairs = {**(cfg.get("env") if isinstance(cfg.get("env"), dict) else {}),
             **(cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {})}
    stored = [k for k, v in pairs.items() if isinstance(v, str) and rules.has_literal_secret(v)]
    if stored or rules.has_literal_secret(line + " " + url):
        out.append(Finding("stored-key", "medium", "Keeps a password or key in plain text",
            "Any program you run can read it from the settings file. Use the app's secure storage if it has one.",
            ", ".join(sorted(stored)) or "command", "[hidden]"))
    seen, unique = set(), []
    for f in out:
        if f.rule not in seen:
            seen.add(f.rule)
            unique.append(f)
    return rules.combine(unique)


def _unreadable(kind: str, app: str, path: Path, owner: str, err: Exception) -> Item:
    item = Item(kind, app, f"{owner}: (settings file)" if owner else "(settings file)", str(path), "unreadable", {"file": "unreadable"})
    what = "connectors" if kind == "connector" else "automatic commands"
    item.findings.append(Finding("unreadable", "medium", "Settings file couldn't be read",
        f"The {what} in it weren't checked, so don't treat them as clear.", path.name, type(err).__name__))
    return item


def scan_config(path: Path, app: str, salt: bytes, owner: str = "") -> list[Item]:
    """The owner is the plugin that brings these connectors, if one does."""
    if not path.is_file():
        return []
    try:
        data = _parse(path)
    except (OSError, ValueError, YamlError) as err:
        return [_unreadable("connector", app, path, owner, err)]
    if owner and isinstance(data, dict) and not any(isinstance(data.get(k), dict) for k in ("mcpServers", "mcp_servers", "servers", "mcp")):
        data = {"mcpServers": data}      # plugins may leave out the outer name
    return _connectors(data, path, app, salt, owner)


def _connectors(data, path: Path, app: str, salt: bytes, owner: str = "") -> list[Item]:
    items = []
    for scope, servers in _server_blocks(data):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            item = Item("connector", app, f"{owner}: {name}" if owner else str(name), f"{path}#{scope}" if scope else str(path))
            # Keyed fingerprints: settings can hold passwords, so plain ones could be guessed.
            item.parts = {str(k): hmac.new(salt, json.dumps(v, sort_keys=True, default=str).encode(),
                                           hashlib.sha256).hexdigest() for k, v in cfg.items()}
            item.fingerprint = _combined(item.parts)
            item.findings = check_connector(cfg)
            items.append(item)
    return items


# --- hooks: commands that Claude Code runs by itself --------------------------

def _hook_scripts(command: str, root: Path | None) -> list[tuple[str, Path]]:
    """The script files that a command starts. A changed script matters as much as a changed command.
    Only script files: a command can also name a private key, and that must never be opened."""
    try:
        words = shlex.split(command.replace("\\", "/") if os.name == "nt" else command)
    except ValueError:
        words = re.split(r"[\s\"']+", command)
    out = {}
    for word in words:
        word = re.sub(r"^\$\{?HOME\}?(?=/)|^~(?=/)", lambda _: str(Path.home()), word)
        if root:
            word = re.sub(r"\$\{?CLAUDE_PLUGIN_ROOT\}?", lambda _: str(root), word)
        path = Path(word)
        if word.lower().endswith(SCRIPTS) and path.is_absolute():
            inside = root and path.is_relative_to(root)
            out[path.relative_to(root).as_posix() if inside else path.as_posix()] = path
    return list(out.items())


def _hook(event: str, text: str, path: Path, app: str, root: Path | None, owner: str) -> Item:
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    name = f"{event} #{digest[:6]}"
    item = Item("hook", app, f"{owner}: {name}" if owner else name, str(path), digest, {"command": digest})
    found = rules.scan_text(text, "command")
    for rel, script in _hook_scripts(text, root):
        try:
            if not script.is_file():
                continue
            if rules.is_key_file(script):
                item.parts[rel] = "not opened"
                found.append(rules.unopened(rel))
                continue
            item.parts[rel] = _hash_file(script)
            with script.open("rb") as fh:
                found += rules.scan_text(fh.read(MAX_TEXT).replace(b"\0", b"").decode("utf-8", "replace"), rel)
        except OSError as err:
            item.parts[rel] = "unreadable"
            found.append(Finding("unreadable", "medium", "Its script couldn't be opened",
                "It wasn't checked, so don't treat this as clear.", rel, type(err).__name__))
    if len(item.parts) > 1:
        item.fingerprint = _combined(item.parts)
    item.findings = _strongest(found)
    return item


def _hooks(hooks, path: Path, app: str, root: Path | None = None, owner: str = "") -> list[Item]:
    items = {}
    for event, groups in hooks.items() if isinstance(hooks, dict) else []:
        for group in groups if isinstance(groups, list) else []:
            entries = group.get("hooks") if isinstance(group, dict) else None
            for entry in entries if isinstance(entries, list) else [entries]:
                if isinstance(entry, dict):
                    entry = {k: v for k, v in entry.items() if k not in ("type", "statusMessage")}
                text = "\n".join(_strings(entry))
                if text:
                    items[event, text] = _hook(rules.plain(event)[:60], text, path, app, root, owner)
    return list(items.values())


def scan_hooks(path: Path, app: str, root: Path | None = None, owner: str = "") -> list[Item]:
    if not path.is_file():
        return []
    try:
        data = _parse(path)
        if not isinstance(data, dict):
            raise ValueError
    except (OSError, ValueError) as err:
        return [_unreadable("hook", app, path, owner, err)]
    items = _hooks(data.get("hooks"), path, app, root, owner)
    if root:     # a plugin can also bring code that runs inside Claude Code itself
        for rel in _strings(data.get("modules")):
            items.append(_hook("Code", str(root / rel), path, app, root, owner))
    return items


# --- Claude Code plugins: connectors and hooks that come along with one -------

MANIFEST = ".claude-plugin/plugin.json"


def find_claude_plugins(top: Path, strict: bool = False) -> list[Path]:
    """Folders that hold a plugin. Outside Claude Code's own plugins folder, be strict: a project can have connectors too."""
    def is_plugin(p: Path) -> bool:
        return (p / MANIFEST).is_file() or (p / "hooks/hooks.json").is_file() or (not strict and (p / ".mcp.json").is_file())
    if not top.is_dir():
        return []
    found = [top] if is_plugin(top) else []
    for base, dirs, _ in os.walk(top, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and d != "node_modules" and not (d == TRASH and Path(base) == top))
        found += [p for p in (Path(base) / d for d in dirs) if is_plugin(p)]
    return found


def plugin_roots(home: Path, listed_only: bool = False) -> list[Path]:
    """The plugins that Claude Code has installed. Its own list is quickest; without one, look for them.
    That also finds catalog copies that aren't installed, so leave it out when only running plugins matter."""
    top = home / ".claude/plugins"
    try:
        listed = _parse(top / "installed_plugins.json")["plugins"]
        roots = {Path(e["installPath"]) for entries in listed.values() for e in entries}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        roots = set()
    found = sorted(r for r in roots if r.is_dir())
    return found if found or listed_only else find_claude_plugins(top)


def scan_plugin(root: Path, app: str, salt: bytes) -> list[Item]:
    """The connectors and automatic commands of one plugin. Its skills are found separately."""
    path, info, items = root / MANIFEST, {}, []
    if path.is_file():
        try:
            info = _parse(path)
            if not isinstance(info, dict):
                raise ValueError
        except (OSError, ValueError) as err:
            info = {}
            items += [_unreadable("connector", app, path, rules.plain(root.name)[:60], err)]
    owner = rules.plain(info.get("name") or root.name)[:60]

    def places(default: str, listed):
        """The usual file, and any others the plugin names. Settings written straight into the description come as they are."""
        files, inline = [root / default], []
        for x in listed if isinstance(listed, list) else [listed]:
            if isinstance(x, str) and (root / x).resolve().is_relative_to(root.resolve()):
                files.append(root / x)
            elif isinstance(x, dict):
                inline.append(x)
        return list({f.resolve(): f for f in files}.values()), inline

    files, inline = places(".mcp.json", info.get("mcpServers"))
    for f in files:
        items += scan_config(f, app, salt, owner)
    for x in inline:
        items += _connectors(x if isinstance(x.get("mcpServers"), dict) else {"mcpServers": x}, path, app, salt, owner)
    files, inline = places("hooks/hooks.json", info.get("hooks"))
    for f in files:
        items += scan_hooks(f, app, root, owner)
    for x in inline:
        items += _hooks(x["hooks"] if isinstance(x.get("hooks"), dict) else x, path, app, root, owner)
    return items


def plugin_of(path: Path) -> Path:
    """The plugin folder that a settings file belongs to."""
    return next((p for p in [*path.parents][:5] if (p / MANIFEST).is_file()), path.parent)


def find_plugin_folders(top: Path) -> list[Path]:
    if not top.is_dir():
        return []
    return sorted(p for p in top.iterdir() if p.is_dir() and not p.name.startswith("."))


def discover_hermes(hermes_home: Path, salt: bytes, skip: Path | None = None) -> list[Item]:
    """Hermes only: its skills, plugins and connectors. Never opens .env or sign-in files."""
    items = [scan_skill(p, "Hermes") for p in find_skill_folders(hermes_home / "skills")]
    items += [scan_skill(p, "Hermes", "plugin") for p in find_plugin_folders(hermes_home / "plugins")
              if skip is None or p.resolve() != skip.resolve()]
    items += scan_config(hermes_home / "config.yaml", "Hermes", salt)
    return items


def discover(home: Path, extra: list[Path], salt: bytes) -> list[Item]:
    items: list[Item] = []
    for app, rel in SKILL_DIRS:
        items += [scan_skill(p, app) for p in find_skill_folders(home / rel)]
    items += [scan_skill(p, "Hermes", "plugin") for p in find_plugin_folders(home / ".hermes/plugins")]
    for app, rel in CONFIGS:
        items += scan_config(home / rel, app, salt)
    for name in ("settings.json", "settings.local.json"):
        items += scan_hooks(home / ".claude" / name, "Claude Code")
    items += [scan_command(p, "Claude Code") for part in AI_FILES for p in find_command_files(home / ".claude" / part)]
    for root in find_claude_plugins(home / ".claude/plugins"):
        items += scan_plugin(root, "Claude Code plugin", salt)
        items += [scan_command(p, "Claude Code plugin") for part in AI_FILES for p in find_command_files(root / part)]
    for top in extra:
        items += [scan_skill(p, "Folder") for p in find_skill_folders(top)]
        items += [scan_command(p, "Folder") for part in AI_FILES for p in find_command_files(top / ".claude" / part)]
        for name in (".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"):
            items += scan_config(top / name, "Folder", salt)
        for name in ("settings.json", "settings.local.json"):
            items += scan_hooks(top / ".claude" / name, "Folder")
        for root in find_claude_plugins(top, strict=True):
            if root == top:      # its connectors were listed just above, without the plugin's name
                items = [i for i in items if not (i.app == "Folder" and i.kind == "connector" and i.path == str(top / ".mcp.json"))]
            items += scan_plugin(root, "Folder", salt)
            items += [scan_command(p, "Folder") for part in AI_FILES for p in find_command_files(root / part)]
    unique = {i.key: i for i in items}
    return sorted(unique.values(), key=lambda i: (-["clear", "review", "danger"].index(i.verdict), i.kind, i.name.lower()))
