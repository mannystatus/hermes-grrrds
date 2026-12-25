"""The report page: one file, no scripts, nothing loaded from the internet."""
from __future__ import annotations

import time
from html import escape as e

from .discover import Item

WORDS = {"danger": "Stop", "review": "Check", "clear": "No known problems"}
KINDS = {"skill": "Skill", "plugin": "Plugin", "connector": "Connector", "hook": "Automatic command", "extension": "Editor extension"}
STATUS = {"new": "Not approved yet", "trusted": "Approved", "changed": "Changed since approval"}
ADVICE = {
    "danger": "Stop using this until you know why it's flagged. If you didn't expect it, remove it and change any passwords it could reach.",
    "review": "Read the points below. If they fit what this is for, you can approve it.",
}

CSS = """
:root{color-scheme:light dark;--bg:#f6f7f5;--card:#fff;--ink:#17201c;--mute:#59645e;--line:#dce1dd;
--danger:#b3261e;--review:#8a5a00;--clear:#1c6b45;--soft:#eef1ee}
@media(prefers-color-scheme:dark){:root{--bg:#121714;--card:#1a211d;--ink:#e8eeea;--mute:#a0aca5;--line:#2d3832;
--danger:#ff8a80;--review:#f0bd5a;--clear:#77cfa0;--soft:#222b26}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:820px;margin:0 auto;padding:40px 20px 64px}h1{font-size:30px;line-height:1.2;margin:0 0 8px;letter-spacing:-.01em}
h2{font-size:19px;margin:40px 0 12px}p{margin:0 0 10px}.mute{color:var(--mute);font-size:14px}
.totals{display:flex;flex-wrap:wrap;gap:8px 28px;margin:20px 0 0;padding:16px 0;border-block:1px solid var(--line)}
.totals b{font-size:22px;margin-right:6px;font-variant-numeric:tabular-nums}
.item{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:0 0 12px}
.head{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline}.head h3{margin:0;font-size:17px;overflow-wrap:anywhere}
.mark{font-weight:650}.danger{color:var(--danger)}.review{color:var(--review)}.clear{color:var(--clear)}
.item>.mute{margin:2px 0 12px;overflow-wrap:anywhere}ul{list-style:none;margin:12px 0 0;padding:0}
li{padding:12px 0;border-top:1px solid var(--line)}li strong{display:block}
code{display:block;margin-top:6px;padding:8px 10px;background:var(--soft);border-radius:6px;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
td,th{text-align:left;padding:9px 14px;border-top:1px solid var(--line);font-size:14px;overflow-wrap:break-word;vertical-align:top}
tr:first-child th{border-top:0}th{color:var(--mute);font-weight:500}
@media(max-width:560px){tr:first-child{display:none}tr{display:block;padding:10px 14px;border-top:1px solid var(--line)}
tr:nth-child(2){border-top:0}td{display:block;border:0;padding:1px 0;overflow-wrap:anywhere}}
"""


def _now() -> str:
    """Such as "December 24, 2026 at 5:07 PM". Windows doesn't know the shorthand for leaving out leading zeros."""
    t = time.localtime()
    return f"{time.strftime('%B', t)} {t.tm_mday}, {t.tm_year} at {t.tm_hour % 12 or 12}:{t.tm_min:02} {'PM' if t.tm_hour >= 12 else 'AM'}"


def headline(items: list[Item]) -> str:
    bad = sum(i.verdict == "danger" for i in items)
    look = sum(i.verdict == "review" for i in items)
    if not items:
        return "No skills, connectors or extensions were found"
    if bad:
        return f"{bad} {'thing needs' if bad == 1 else 'things need'} your attention now"
    if look:
        return f"{look} {'thing' if look == 1 else 'things'} to check"
    return "No known problems found"


def _card(item: Item) -> str:
    v = item.verdict
    shown = [f for f in item.findings if f.level != "info"]
    points = "".join(
        f"<li><strong>{e(f.title)}</strong>{e(f.why)}"
        + (f"<code>{e(f.where)}{' — ' if f.where and f.evidence else ''}{e(f.evidence)}</code>" if f.where or f.evidence else "")
        + "</li>" for f in shown)
    return (f'<article class="item"><div class="head"><span class="mark {v}">{WORDS[v]}</span><h3>{e(item.name)}</h3></div>'
            f'<p class="mute">{KINDS[item.kind]} · {e(item.app)} · {STATUS[item.status]} · ID {item.id}</p>'
            f'<p>{"You approved this. These points are still worth knowing." if v == "review" and item.status == "trusted" else ADVICE[v]}</p><ul>{points}</ul></article>')


def html(items: list[Item], gone: list[dict], calls: int, activity: list[dict], note: str = "", updates: dict | None = None) -> str:
    flagged = [i for i in items if i.verdict != "clear"]
    clear = [i for i in items if i.verdict == "clear"]
    counts = {v: sum(i.verdict == v for i in items) for v in WORDS}
    out = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>Grrrds report</title><style>{CSS}</style></head><body><main>",
           f"<h1>{e(headline(items))}</h1>",
           f'<p class="mute">Checked {_now()}. Nothing left this computer.</p>',
           f"<p>{e(note)}</p>" if note else "",
           '<div class="totals">' + "".join(
               f'<span><b class="{v}">{counts[v]}</b>{WORDS[v]}</span>' for v in WORDS) + "</div>"]
    if flagged:
        out.append("<h2>Look at these first</h2>" + "".join(map(_card, flagged)))
    if updates:
        words = {"green": "Up to date", "orange": "Update soon", "red": "Update now", "gray": "Can't tell"}
        tone = {"green": "clear", "orange": "review", "red": "danger", "gray": "mute"}
        rows = "".join(f"<tr><td>{e((u['name'] + ' ' + u['version']).strip())}</td><td><b class='{tone[u['color']]}'>{words[u['color']]}</b></td><td>{e(u['detail'])}"
                       + (f"<code>{e(u['fix'])}</code>" if u["fix"] and u["color"] != "green" else "") + "</td></tr>" for u in updates["items"])
        total = f"{updates['score']} out of 100" if updates["score"] is not None else "can't tell"
        out.append(f"<h2>Update score: <span class='{tone[updates['color']]}'>{total}</span></h2><table><tr><th>What</th><th>State</th><th>Why</th></tr>{rows}</table>")
    if activity or calls:
        rows = "".join(f"<tr><td>{time.strftime('%b %d, %H:%M', time.localtime(r['time']))}</td><td>{e(str(r['source']))}</td>"
                       f"<td>{e(' '.join(r['asked'] + r['notes']))}</td><td>{'Asked you' if r['asked'] else 'Noted'}</td></tr>" for r in activity)
        out.append(f"<h2>Unusual activity</h2><p class=mute>{calls} recent actions recorded in Claude Code.</p>"
                   + (f"<table><tr><th>When</th><th>Used by</th><th>What happened</th><th>Result</th></tr>{rows}</table>" if rows
                      else "<p>Nothing unusual.</p>"))
    if clear:
        rows = "".join(f"<tr><td>{e(i.name)}</td><td>{KINDS[i.kind]}</td><td>{e(i.app)}</td><td>{STATUS[i.status]}</td></tr>" for i in clear)
        out.append(f"<h2>No known problems</h2><table><tr><th>Name</th><th>Type</th><th>App</th><th>Status</th></tr>{rows}</table>")
    if gone:
        out.append("<h2>No longer installed</h2><p>" + e(", ".join(f"{g['name']} ({g['app']})" for g in gone)) + "</p>")
    out.append('<h2>What this can’t tell you</h2><p class="mute">“No known problems” isn’t a promise of safety. This looks for known warning '
               "signs in files and settings. It can’t see what a connector’s own server does, and a cleverly worded skill can get past it. "
               "Keep your regular antivirus software on.</p></main></body></html>")
    return "".join(out)
