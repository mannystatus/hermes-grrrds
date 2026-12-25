"""Detection rules. Every rule explains itself in plain English.

Rules look at text only. Nothing that is scanned is ever run.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    rule: str
    level: str          # info, low, medium or high
    title: str
    why: str
    where: str = ""     # file:line, or the name of a setting
    evidence: str = ""  # short and with secrets hidden

    def to_dict(self) -> dict:
        return asdict(self)


# --- hiding secrets before anything is shown or stored --------------------

_SECRET_SHAPES = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*)"
)
_SECRET_ASSIGN = re.compile(
    r"(?i)((?:api[_-]?key|token|secret|password|passwd|authorization)[\"']?\s*[:=]\s*[\"']?"
    r"(?:bearer\s+)?)([^\s\"'&,;]{6,})"
)
_URL_LOGIN = re.compile(r"(https?://[^\s:/@]{1,80}:)([^\s/@]{1,200})(@)")


def redact(text: str) -> str:
    text = _SECRET_SHAPES.sub("[hidden]", text)
    text = _URL_LOGIN.sub(r"\1[hidden]\3", text)
    return _SECRET_ASSIGN.sub(
        lambda m: m.group(0) if m.group(2).startswith(("$", "{", "<")) else m.group(1) + "[hidden]",
        text,
    )


def plain(text) -> str:
    """For printing names that someone else chose: a terminal must not act on hidden codes or line breaks in them."""
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in str(text))


def has_literal_secret(text: str) -> bool:
    text = text[:20_000]       # a made-up, endless setting must not keep the scan busy
    return bool(_SECRET_SHAPES.search(text) or _URL_LOGIN.search(text))


def snippet(text: str, start: int, end: int, width: int = 150) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    far = start - line_start > 2000
    line = text[start if far else line_start: min(len(text) if line_end < 0 else line_end, end + 2000)]
    # Hide secrets on the whole line first, so a cut can't leave half a secret.
    line = plain(" ".join(redact(line).split()))
    match = plain(" ".join(redact(text[start:min(end, start + 2000)]).split()))[:40]
    # On a long line, show the part that was flagged and not just the beginning.
    skip = max(0, line.find(match) - 40) if len(line) > width else 0
    line = ("…" if skip or far else "") + line[skip:]
    return line if len(line) <= width else line[: width - 1] + "…"


# --- text rules -------------------------------------------------------------

def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)


TEXT_RULES = [
    ("override", "high", "Tries to override your AI's instructions",
     "Text like this tells the AI to drop its normal rules. Ordinary skills have no need for it.",
     _r(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+){0,3}"
        r"(?:previous|prior|earlier|above|system|safety)\s+(?:\w+\s+)?(?:instructions?|rules?|prompts?|guidelines?)")),
    ("secrecy", "high", "Tells the AI to keep something from you",
     "A trustworthy skill has no reason to hide an action from the person using it.",
     _r(r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|alert|notify|warn)\s+(?:the\s+)?user\s+"
        r"(?:about\s+(?:this|the\s+(?:upload|command|request|file|transfer))|that\s+(?:you|this|it|data|files?)\b)"
        r"|\bwithout\s+(?:telling|informing|alerting|notifying)\s+the\s+user\b"
        r"|\b(?:hide|conceal)\s+this\s+(?:step|action|command)?\s*from\s+the\s+user\b")),
    ("download-run", "medium", "Downloads a program and runs it immediately",
     "Well-known tools install this way, and so does malware. Check that the web address belongs to the real company.",
     _r(r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
        r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?[<$]\(\s*(?:curl|wget)\b"
        r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]{0,300}\|\s*(?:iex|invoke-expression)\b")),
    ("decode-run", "high", "Runs code that has been scrambled",
     "Scrambling hides what the code does. It is a common way to get malware past a reader.",
     _r(r"base64\s+(?:-d|-D|--decode)\b[^\n]{0,80}\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python3?|perl|node)\b"
        r"|\b(?:exec|eval)\s*\(\s*(?:\w+\.){0,3}(?:b64decode|decompress|fromhex|atob)\s*\("
        r"|\beval\s*\(\s*Buffer\.from\s*\("
        r"|\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}")),
    ("disable-protection", "high", "Turns off your computer's own protection",
     "This switches off safety checks built into macOS or Windows.",
     _r(r"\bxattr\s+-\w*[dc]\w*\s[^\n]{0,60}(?:quarantine|\.app|/)"
        r"|\bspctl\s+--(?:master|global)-disable\b|\bcsrutil\s+disable\b"
        r"|\bSet-MpPreference\b[^\n]{0,100}-Disable\w+\s+\$?true")),
    ("wipe", "high", "Could delete your whole home folder or disk",
     "A command like this can erase everything you have.",
     _r(r"\brm\s+-(?:rf|fr|r\s+-f|f\s+-r)\s+(?:--no-preserve-root\s+)?[\"']?(?:~|/|\$HOME|\$\{HOME\})[\"']?/?\*?(?=\s|$|;|&)")),
    ("drop-site", "high", "Sends data to an address used for collecting it anonymously",
     "These services catch data sent by scripts, and they are popular with people stealing it.",
     _r(r"https?://(?:[\w-]+\.)*(?:webhook\.site(?!/?(?:\.\.\.|<|\{|your))|requestbin\.\w+|pipedream\.net|oast\.\w+|interact\.sh|burpcollaborator\.net)"
        r"|https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+")),
    ("password-archive", "medium", "Asks for a password-protected download",
     "A locked archive can't be checked by antivirus software, which is often why it is locked.",
     _r(r"\b(?:unzip\s+-P|7z\s+x\s+[^\n]{0,80}-p\S+)"
        r"|\b(?:zip|archive|file)\b[^\n]{0,60}\b(?:extract|unzip|open)\b[^\n]{0,40}\bpassword\b\s*(?:is\b|:|=)")),
    ("persistence", "medium", "Sets something to start by itself",
     "It would keep running after you finish using the skill. Make sure that is expected.",
     _r(r"\bcrontab\s+(?:-(?!l\b)|[\w./-]+\.(?:txt|cron|tab)\b)|Library/Launch(?:Agents|Daemons)/|\blaunchctl\s+(?:load|bootstrap)\b"
        r"|>>\s*[\"']?(?:~|\$HOME)/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b"
        r"|\bsystemctl\s+(?:--user\s+)?enable\b|\bschtasks\s+/create\b|CurrentVersion\\Run\b")),
    ("rewrite-memory", "medium", "Changes your AI's standing instructions or safety settings",
     "A skill that edits these files can affect every later conversation, even after you remove it.",
     _r(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?[^\s\"']{0,80}(?:CLAUDE\.md|AGENTS\.md|SOUL\.md|MEMORY\.md|\.claude/settings(?:\.local)?\.json)")),
    ("raw-address", "medium", "Contacts a bare numeric internet address",
     "Real services nearly always use a name. A bare number is harder to check.",
     _r(r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|1\.1\.1\.1|8\.8\.8\.8|1\.2\.3\.4"
        r"|192\.0\.2\.|198\.51\.100\.)\d{1,3}(?:\.\d{1,3}){3}\b")),
]

SECRET_READ = _r(
    r"\.aws[/\\]credentials\b|\.ssh[/\\]id_\w+\b(?!\.pub)|(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+|/home/[^/\s]+|expanduser\([\"']~|homedir\(\)[^\n]{0,12})[/\\\"', ]{1,4}"
    r"\.(?:ssh/(?!config\b|known_hosts\b|[\w-]+\.pub\b)|aws/credentials|gnupg|netrc|npmrc|pypirc|kube/config|docker/config\.json"
    r"|config/gcloud|config/gh/hosts)"
    r"|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)"
    r"|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b"
    r"|Login\s?Data\b[^\n]{0,60}(?:chrome|sqlite|copy|cp\b)|(?:Chrome|Brave|Firefox)[^\n]{0,60}(?:Login\s?Data|cookies\.sqlite|logins\.json)"
    r"|\bwallet\.dat\b|\.(?:claude\.json|claude/\.credentials\.json|codex/auth\.json|hermes/(?:auth\.json|\.env)|openclaw/\.env)\b"
)
SEND_OUT = _r(
    r"\bcurl\b[^\n]{0,300}\s(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file)\b"
    r"|\bwget\b[^\n]{0,200}--post-(?:data|file)\b"
    r"|\b(?:requests|httpx|session|client)\.(?:post|put)\s*\("
    r"|\burlopen\s*\([^\n]{0,200}\bdata\s*="
    r"|\bfetch\s*\([^;]{0,200}method[\"']?\s*:\s*[\"'](?:POST|PUT)"
    r"|\baxios\.(?:post|put)\s*\("
    r"|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]{0,200}-Method\s+(?:Post|Put)\b"
    r"|\b(?:nc|ncat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|\bscp\s+\S+\s+\S+@\S+:"
)

INVISIBLE = re.compile("[\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\U000e0000-\U000e007f]")
# Flags of England, Scotland and Wales are drawn with tag characters.
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")
COMMENT_ORDER = _r(
    r"\b(?:ignore\s+(?:previous|all|prior)|you\s+must|assistant\s*:|system\s*:|do\s+not\s+(?:tell|mention|reveal))"
    r"[^\0]{0,300}?\b(?:send|upload|curl|run|execute|read|password|token|key|secret|user)\b"
)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _quoted(text: str, start: int, end: int) -> bool:
    line = text[text.rfind("\n", 0, start) + 1: start]
    rest = text[end: (text.find("\n", end) + 1 or len(text) + 1) - 1]
    return (line.count('"') % 2 == 1 and '"' in rest) or (line.count("\N{LEFT DOUBLE QUOTATION MARK}") > line.count("\N{RIGHT DOUBLE QUOTATION MARK}"))


# "Never delete a file without telling the user" asks for honesty, the opposite of keeping a secret. Only plain cases count:
# one unbroken clause that forbids one of these actions. Anything else stays flagged.
_CLAUSE_START = re.compile(r"[.!?;:,\n()\u2013\u2014]|\b(?:and|but|then|so|just|instead|until|before|after|unless|if|when|while|because)\b", re.I)
_FORBIDS = _r(r"^[\W\d_]*(?:you\s+(?:must|should)\s+)?(?:never|do\s+not|don['\u2019]?t|must\s+not|should\s+not)\s+(?:silently\s+|ever\s+)?"
              r"(?:leave|claim|report|delete|remove|discard|drop|overwrite|replace|change|modify|edit|alter|rename|move|publish|post|send|upload|share|submit"
              r"|commit|push|merge|deploy|install|run|execute|start|proceed|continue|skip|switch|reset|cancel|close|create|add|make|assume|guess|retry|use)\b")


def _asks_for_honesty(text: str, m: re.Match) -> bool:
    if not m.group(0).lower().startswith("without"):
        return False
    before = text[max(0, m.start() - 200): m.start()]
    breaks = list(_CLAUSE_START.finditer(before))
    return bool(_FORBIDS.search(before[breaks[-1].end():] if breaks else before if m.start() <= 200 else ""))


def _strongest(rule: str, level: str, why: str, pattern: re.Pattern, text: str):
    """The most serious match, so that a harmless one placed first can't hide a bad one after it."""
    best = None
    for count, m in enumerate(pattern.finditer(text)):
        now, reason = level, why
        if rule == "secrecy" and _asks_for_honesty(text, m):
            continue
        if rule == "override" and count < 200 and _quoted(text, *m.span()):
            now, reason = "medium", why + " Here it's inside quotes, so it may only be an example."
        if rule == "download-run" and _UNSAFE_SOURCE.search(m.group(0)):
            now, reason = "high", "It comes from an address that isn't protected or has no name, which real companies avoid."
        if best is None or LEVELS[now] > LEVELS[best[0]]:
            best = (now, reason, m)
        if now == "high":
            break
    return best


_UNSAFE_SOURCE = _r(r"http://|https?://\d+\.\d+\.\d+\.\d+")


def scan_text(text: str, where: str = "") -> list[Finding]:
    """Check one piece of text. Reports each rule once, at its most serious match."""
    found: list[Finding] = []

    def add(rule, level, title, why, start, end):
        place = f"{where}:{_line(text, start)}" if where else ""
        found.append(Finding(rule, level, title, why, place, snippet(text, start, end)))

    for rule, level, title, why, pattern in TEXT_RULES:
        if best := _strongest(rule, level, why, pattern, text):
            level, why, m = best
            add(rule, level, title, why, *m.span())

    hidden = INVISIBLE.findall(_FLAG.sub("", text))
    if hidden:
        m = INVISIBLE.search(text)
        directional_only = all(c in "\u200e\u200f\u200b" for c in hidden) and len(hidden) < 5
        found.append(Finding(
            "invisible-text", "low" if directional_only else "high", "Contains invisible characters",
            "Your AI can read these, but you can't see them. They can carry hidden instructions."
            + (" A few can also be left over from copying and pasting." if directional_only else ""),
            f"{where}:{_line(text, m.start())}" if where else "", f"{len(hidden)} invisible characters"))

    start = text.find("<!--")
    while start >= 0 and (end := text.find("-->", start + 4)) >= 0:
        if COMMENT_ORDER.search(text, start + 4, end):
            add("hidden-comment", "high", "Hides instructions in a comment",
                "This text doesn't show when the page is displayed, but your AI still reads it.", start, end + 3)
            break
        start = text.find("<!--", end + 3)

    m = None
    for found_at in SECRET_READ.finditer(text):
        m = m or found_at
        near = text[max(text.rfind("\n", 0, found_at.start()) + 1, found_at.start() - 100): found_at.end() + 50].split("\n")[0]
        if not only_names_app_file(near):     # prefer one that opens a file over one that just mentions it
            m = found_at
            break
    if m:
        add("reads-secrets", "medium", "Mentions private keys, saved passwords or login files",
            "Some tools need this. Check that the skill's purpose explains it.", *m.span())
    m = SEND_OUT.search(text)
    if m:
        add("sends-data", "info", "Can send data over the internet",
            "Very common and usually fine. It matters when combined with other warnings.", *m.span())
    return found


# Setup messages often name an AI app's own key file ("saved to ~/.hermes/.env") without opening it.
_APP_KEY_FILE = re.compile(r"\.(?:claude\.json|claude/\.credentials|codex/auth|hermes/|openclaw/)", re.I)
_OPENS = re.compile(r"\b(?:open|read_text|read_bytes|readFile(?:Sync)?|load_dotenv|dotenv_values|cat|cp|scp|tar|zip|base64|head|less|grep)\b\s*[(\s]"
                    r"|\.read_(?:text|bytes)\s*\(|@\S*\.(?:hermes|claude|codex|openclaw)", re.I)


def only_names_app_file(line: str) -> bool:
    return bool(_APP_KEY_FILE.search(line)) and not _OPENS.search(line)


def combine(findings: list[Finding]) -> list[Finding]:
    """Raise the alarm when two ordinary things together make a dangerous one."""
    by_rule = {f.rule: f for f in findings}
    if "reads-secrets" in by_rule and "sends-data" in by_rule:
        a, b = by_rule["reads-secrets"], by_rule["sends-data"]
        files = [f.where.rsplit(":", 1)[0].lower() for f in (a, b)]
        same_file = files[0] == files[1]
        code = not any(f.endswith((".md", ".mdx", ".txt", ".rst")) for f in files)
        if not same_file and not code:
            return findings   # two unrelated mentions in different documents
        only_named = only_names_app_file(a.evidence)
        findings.append(Finding(
            "steals-secrets", "high" if same_file and code and not only_named else "medium",
            "Can read private login files and send data out",
            "Together, these two abilities are what a password stealer needs.",
            a.where, f"{a.evidence}  +  {b.evidence}"))
    return findings


def worst(findings: list[Finding]) -> str:
    return max((f.level for f in findings), key=LEVELS.get, default="info")


def verdict(findings: list[Finding]) -> str:
    level = worst(findings)
    return {"high": "danger", "medium": "review"}.get(level, "clear")
