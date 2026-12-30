"""Looks inside files that people can't read: documents and archives, compiled Python, and packed code.

Reads only. Nothing is unpacked to the disk, and nothing is ever run.
"""
from __future__ import annotations

import io
import re
import tarfile
import zipfile
import zlib
from pathlib import Path

from . import rules
from .rules import Finding

# Some copies of Python are built without these two. The rest must still work there: such a file then counts as only partly checked.
try:
    import bz2
except ImportError:
    bz2 = None
try:
    import lzma
except ImportError:
    lzma = None

MAX_INSIDE = 2000             # files looked at in one archive
MAX_ONE = 1_000_000           # characters read from each
MAX_ALL = 20_000_000          # and from all of them together, so that a tiny file can't unpack into an endless one
MAX_ZIP = 60_000_000
DOCUMENTS = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".potx", ".epub")
LOCKED = {b"\x1f\x8b": "gz", b"7z\xbc\xaf\x27\x1c": "7z", b"Rar!\x1a\x07": "rar", b"\xfd7zXZ\x00": "xz", b"BZh": "bz2", b"\x28\xb5\x2f\xfd": "zst"}
RUNS = (".sh", ".bash", ".zsh", ".command", ".py", ".pyc", ".js", ".mjs", ".cjs", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".vbs",
        ".exe", ".dll", ".so", ".dylib", ".scpt", ".jar", ".lnk", ".hta")
WORDS = (*RUNS, ".md", ".mdx", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".html", ".ts", ".tsx", ".jsx", ".npmrc")

# Code that unpacks something and then runs the result, with the two steps apart. rules.py covers the one-line form.
NEAR = 600                    # characters between the two steps
_JS = (re.compile(r"\b(?:inflate(?:Raw)?(?:Sync)?|gunzip(?:Sync)?|unzipSync|brotliDecompress(?:Sync)?|createDecipheriv|atob)\s*\("
                  r"|\bBuffer\.from\s*\([^)\n]{0,200}[\"'](?:base64|hex)[\"']"),
       re.compile(r"\bnew\s+Function\s*\(|(?<![.\w])eval\s*\(|\brunIn(?:This|New)?Context\s*\(|\bvm\.Script\s*\(|\.\s*_compile\s*\("))
_PY = (re.compile(r"\bb(?:64|85|32|16)decode\s*\(|\bunhexlify\s*\(|\bfromhex\s*\(|\b(?:zlib|lzma|gzip|bz2)\.decompress\s*\(|\bmarshal\.loads\s*\("),
       re.compile(r"(?<![.\w])(?:exec|eval)\s*\("))


def packed_code(text: str, name: str) -> Finding | None:
    low = name.lower()
    steps = _JS if low.endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")) else _PY if low.endswith(".py") else None
    if not steps:
        return None
    runs = [m.start() for m in steps[1].finditer(text)]
    at = 0
    for m in steps[0].finditer(text) if runs else ():
        while at < len(runs) and runs[at] < m.start() - 200:       # "exec(decompress(...))" puts the run first
            at += 1
        if at == len(runs):
            break
        if runs[at] - m.end() <= NEAR:
            return Finding("decode-run", "high", "Runs code that has been scrambled",
                           "It unpacks hidden code and runs it straight away. It is a common way to get malware past a reader.",
                           f"{name}:{text.count(chr(10), 0, m.start()) + 1}", rules.snippet(text, m.start(), m.end()))
    return None


def compiled(data: bytes, rel: str, folder: Path) -> list[Finding]:
    """Python keeps a compiled copy of each script it runs in __pycache__. That's normal when the script is there too, so only its
    words are checked. Python uses some copies without comparing them with the script, and those are never made by just running it."""
    path = Path(rel)
    found = rules.scan_text(data.replace(b"\0", b"\n").decode("latin-1"), rel)
    source = (folder / path.parent.parent / (path.name.split(".")[0] + ".py")) if path.parent.name == "__pycache__" else None
    unchecked = len(data) >= 8 and int.from_bytes(data[4:8], "little") == 1
    if source is None or not source.is_file() or unchecked:
        found.append(Finding("compiled", "medium", "Includes compiled code that can't be read",
                             "It can do something different from the script you see. An honest skill ships the script itself.", rel))
    return found


def is_archive(data: bytes) -> bool:
    return data.startswith((b"PK\x03\x04", *LOCKED)) or data[257:262] == b"ustar"


BROKEN = (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, MemoryError, zipfile.BadZipFile, zipfile.LargeZipFile,
          tarfile.TarError, zlib.error, *([lzma.LZMAError] if lzma else []))


def _zip(raw: bytes):
    """Yields (name, locked, read) for each file inside."""
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for info in z.infolist():
            if not info.is_dir():
                def read(info=info):
                    with z.open(info) as fh:
                        return fh.read(MAX_ONE + 1)
                yield info.filename, bool(info.flag_bits & 1), read


def _tar(raw: bytes, kind: str):
    if kind:
        if (kind == "bz2" and not bz2) or (kind == "xz" and not lzma):
            raise ValueError("this Python can't open it")
        unpack = zlib.decompressobj(31) if kind == "gz" else bz2.BZ2Decompressor() if kind == "bz2" else lzma.LZMADecompressor()
        raw = unpack.decompress(raw, MAX_ALL + 1)
        if len(raw) > MAX_ALL:
            raise ValueError("too large")
        if not unpack.eof or unpack.unused_data.strip(b"\0"):
            raise ValueError("cut off, or followed by something else")
    if raw[257:262] != b"ustar":            # one packed file, not a folder of them
        yield "packed file", False, lambda: raw[:MAX_ONE + 1]
        return
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as t:
        for info in t:
            if info.isfile():
                yield info.name, False, lambda info=info: t.extractfile(info).read(MAX_ONE + 1)


def archive(path: Path, rel: str, data: bytes) -> list[Finding]:
    """A script inside a document has no honest reason to be there. Inside an ordinary archive it gets the same check as any other file."""
    document = rel.lower().endswith(DOCUMENTS)
    unread = Finding("partly-checked", "medium", "Only partly checked", "This is a packed file, and not everything in it could be read.", rel)
    kind = next((k for magic, k in LOCKED.items() if data.startswith(magic)), "")
    if kind in ("7z", "rar", "zst") or path.stat().st_size > MAX_ZIP:
        return [unread]
    found: list[Finding] = []
    total = 0
    try:
        raw = path.read_bytes()
        for n, (name, locked, read) in enumerate(_zip(raw) if data.startswith(b"PK") else _tar(raw, kind)):
            key_file = rules.is_key_file(name)          # before the name is cut short
            name = rules.plain(name)[:120]
            low, place = name.lower(), f"{rel} > {name}"
            if n >= MAX_INSIDE or total > MAX_ALL:
                found.append(unread)
                break
            if document and low.endswith(RUNS):
                found.append(Finding("hidden-script", "high", "Hides a program or script inside a document",
                                     "Documents don't contain these. Your AI can unpack and run it, and most checks don't look there.", rel, name))
            if document and low.endswith("vbaproject.bin"):
                found.append(Finding("macros", "medium", "Includes a document with macros", "Macros are small programs that run inside Office apps.", rel, name))
            if key_file:
                found.append(rules.unopened(place))
                continue
            if locked:
                found.append(Finding("password-archive", "medium", "Includes a password-protected file",
                                     "A locked archive can't be checked, which is often why it is locked.", rel, name))
                continue
            piece = read()
            total += len(piece)
            if is_archive(piece):
                found.append(unread)          # an archive inside an archive
            elif piece.startswith((b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")):
                found.append(Finding("program", "medium", "Includes a ready-made program",
                                     "Its contents can't be read as text. Scan it with regular antivirus software too.", rel, name))
            elif low.endswith((".pyc", ".pyo")):
                found.append(Finding("compiled", "medium", "Includes compiled code that can't be read",
                                     "It can do something different from the script you see. An honest skill ships the script itself.", rel, name))
            elif low.endswith(WORDS) or b"\0" not in piece[:4096]:
                if len(piece) > MAX_ONE:
                    found.append(unread)
                text = piece[:MAX_ONE].replace(b"\0", b"").decode("utf-8", "replace")
                found += rules.scan_text(text, place)
                if code := packed_code(text, place):
                    found.append(code)
    except BROKEN:
        found.append(unread)
    return found
