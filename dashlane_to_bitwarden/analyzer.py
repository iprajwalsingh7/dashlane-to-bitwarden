"""Field-combination analysis. Output holds row numbers, titles and masked logins only."""
import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from .parser import COLUMNS

EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def kind(v: str) -> str:
    s = v.strip()
    if not v:
        return "-"
    if EMAIL.fullmatch(s):
        return "email"
    if re.fullmatch(r"\+?[\d\s-]{10,14}", s):
        return "phone-like"
    return "digits" if s.isdigit() else "text"


def mask(v) -> str:
    if not v:
        return "(empty)"
    if EMAIL.fullmatch(v.strip()):
        local, domain = v.strip().split("@", 1)
        return f"{local[0]}***@{domain}"
    return f"{v[0]}*** ({len(v)} chars)"


def host(url) -> str:
    if not url:
        return ""
    try:
        h = urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return ""
    return h.lower().removeprefix("www.")


def review_reasons(r) -> list[str]:
    out = []
    if r.username and r.username2 and r.username != r.username2:
        out.append("two different logins")
    if r.username3:
        out.append("third login present")
    if not (r.username or r.username2 or r.username3):
        out.append("no login")
    if not r.password:
        out.append("no password")
    if r.password and r.password in (r.username, r.username2, r.username3):
        out.append("password equals a login")
    if not r.title:
        out.append("no title")
    if r.otpUrl and not r.otpUrl.lower().startswith("otpauth://"):
        out.append("unrecognised otpUrl")
    return out


def analyze(records) -> dict:
    def groups(key):
        d = defaultdict(list)
        for r in records:
            if key(r):
                d[key(r)].append(r.row)
        return {k: v for k, v in d.items() if len(v) > 1}

    def same(r):
        return tuple(getattr(r, c) for c in COLUMNS)

    return {
        "total": len(records),
        "populated": {c: sum(getattr(r, c) != "" for r in records) for c in COLUMNS},
        "edge_whitespace": {c: sum(getattr(r, c) != getattr(r, c).strip() for r in records)
                            for c in COLUMNS},
        "shapes": Counter((kind(r.username), kind(r.username2), kind(r.username3),
                           "yes" if r.password else "NO") for r in records).most_common(),
        "promoted": [r.row for r in records if not r.username and (r.username2 or r.username3)],
        "duplicate_titles": groups(lambda r: r.title),
        "duplicate_urls": groups(lambda r: r.url),
        "multi_record_sites": groups(lambda r: host(r.url)),
        "exact_duplicates": list(groups(same).values()),
        "review": [(r, review_reasons(r)) for r in records if review_reasons(r)],
    }
