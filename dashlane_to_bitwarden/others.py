"""Cards, IDs, personal info and secure notes.

Each becomes a Unit: one Bitwarden item plus the source rows it came from. Anything without a
native Bitwarden field is kept as a custom field, including columns this tool has never seen.
"""
import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .parser import SourceError, read_table
from .validator import encode, size_problems

FILES = ("payments", "ids", "personalInfo", "securenotes")
NOTE, CARD, IDENTITY = 2, 3, 4  # Bitwarden item types
SECTIONS = {NOTE: "secureNote", CARD: "card", IDENTITY: "identity"}
CARD_KEYS = ("cardholderName", "brand", "number", "expMonth", "expYear", "code")
IDENTITY_KEYS = ("title", "firstName", "middleName", "lastName", "address1", "address2", "address3",
                 "city", "state", "postalCode", "country", "company", "email", "phone", "ssn",
                 "username", "passportNumber", "licenseNumber")
SENSITIVE = {"number", "cc_number", "code", "account_number", "routing_number", "address_door_code"}
ID_TYPES = {"card": ("ID card", None), "license": ("Driver's license", "licenseNumber"),
            "passport": ("Passport", "passportNumber"),
            "social_security": ("Social security number", "ssn"), "tax_number": ("Tax number", None)}
PERSONAL = {
    "name": {"title": "title", "first_name": "firstName", "middle_name": "middleName",
             "last_name": "lastName", "login": "username"},
    "email": {"email": "email"},
    "number": {"phone_number": "phone"},
    "address": {"address": "address1", "city": "city", "state": "state", "zip": "postalCode",
                "country": "country"},
}


@dataclass(frozen=True)
class Unit:
    key: str  # such as "payments:2"; the number is the spreadsheet row
    kind: str
    item: dict
    sources: tuple
    reasons: tuple = ()

    def __repr__(self):
        return f"<Unit {self.key}>"


def load(folder) -> tuple[list[Unit], str, list[str]]:
    """Return the units, a hash of all files, and the names of files that were absent."""
    digest, units, absent = hashlib.sha256(), [], []
    for name in FILES:
        path = Path(folder) / f"{name}.csv"
        if not path.exists():
            absent.append(path.name)
            continue
        try:
            raw = path.read_bytes()
        except OSError as e:
            raise SourceError(f"Cannot read {path}: {e.strerror}") from None
        digest.update(f"{name}:{len(raw)}:".encode() + raw)
        units += build(name, raw)
    if len(absent) == len(FILES):
        raise SourceError(f"No {', '.join(FILES)} CSV files found in {folder}.")
    return units, digest.hexdigest(), absent


def build(name, raw) -> list[Unit]:
    header, rows = read_table(raw)
    needed = {"title", "note"} if name == "securenotes" else {"type"}
    if not needed <= set(header):
        raise SourceError(f"{name}.csv: unexpected header.")
    rows = [(n, dict(zip(header, v))) for n, v in rows if any(v)]
    if name == "personalInfo":
        return [_personal(rows)] if rows else []
    make = {"payments": _payment, "ids": _id, "securenotes": _note}[name]
    return [make(f"{name}:{n}", n, r) for n, r in rows]


def _item(type_, name, section, fields, notes=None):
    return {"type": type_, "folderId": None, "favorite": False, "reprompt": 0, "name": name,
            "notes": notes or None, "fields": fields, "passwordHistory": [], SECTIONS[type_]: section}


def _custom(row, used, prefix="Dashlane"):
    return [{"type": int(c in SENSITIVE), "name": f"{prefix} {c}", "value": v}
            for c, v in row.items() if v and c not in used]


def _generic(key, n, row, what):
    """Unknown record type: a secure note holding every value as a custom field."""
    name = row.get("name") or row.get("account_name") or f"Dashlane {what} row {n}"
    return Unit(key, f"other {what}", _item(NOTE, name, {"type": 0}, _custom(row, ())),
                ((n, row),), ("no matching Bitwarden type; kept as a secure note",))


def brand(number):
    """Bitwarden's label for the card network, or None if unclear."""
    s = re.sub(r"\D", "", number)
    if s.startswith("4"):
        return "Visa"
    if re.match(r"3[47]", s):
        return "Amex"
    if len(s) == 16 and (51 <= int(s[:2]) <= 55 or 2221 <= int(s[:4]) <= 2720):
        return "Mastercard"
    return None


def _payment(key, n, row):
    if row["type"] not in ("payment_card", "credit_card"):
        return _generic(key, n, row, "payment")
    card = dict.fromkeys(CARD_KEYS)
    get = lambda c: row.get(c) or None  # noqa: E731
    card.update(cardholderName=get("account_name"), number=get("cc_number"), code=get("code"),
                brand=brand(row.get("cc_number", "")), expYear=get("expiration_year"))
    used = {"type", "name", "account_name", "cc_number", "code", "expiration_year"}
    if re.fullmatch(r"0?[1-9]|1[0-2]", row.get("expiration_month", "")):
        card["expMonth"] = row["expiration_month"].lstrip("0")  # Bitwarden uses 1-12
        used.add("expiration_month")
    notes = row.get("note")
    reasons = [f"no {label}" for c, label in (("cc_number", "card number"), ("code", "security code"),
               ("expiration_month", "expiry month"), ("expiration_year", "expiry year"),
               ("account_name", "cardholder")) if not row.get(c)]
    name = row.get("name") or row.get("account_name") or f"Payment card row {n}"
    return Unit(key, "card", _item(CARD, name, card, _custom(row, used | {"note"}), notes),
                ((n, row),), tuple(reasons))


def _split_name(full):
    parts = full.split(" ")
    if len(parts) < 2 or "" in parts:
        return {"firstName": full or None}
    return {"firstName": parts[0], "middleName": " ".join(parts[1:-1]) or None, "lastName": parts[-1]}


def _id(key, n, row):
    if row["type"] not in ID_TYPES:
        return _generic(key, n, row, "ID")
    label, native = ID_TYPES[row["type"]]
    identity = dict.fromkeys(IDENTITY_KEYS)
    identity.update(_split_name(row.get("name", "")), state=row.get("state") or None)
    used = {"type", "name", "state"}
    if native:
        identity[native] = row.get("number") or None
        used.add("number")
    name = f"{label} - {row['name']}" if row.get("name") else label
    return Unit(key, "ID", _item(IDENTITY, name, identity, _custom(row, used)), ((n, row),),
                () if row.get("number") else ("no number",))


def _personal(rows):
    """One identity: the first of each kind fills native fields, the rest become custom fields."""
    identity, fields, seen = dict.fromkeys(IDENTITY_KEYS), [], Counter()
    for _, row in rows:
        kind = row["type"]
        seen[kind] += 1
        native = PERSONAL.get(kind, {}) if seen[kind] == 1 else {}
        for column, target in native.items():
            identity[target] = row.get(column) or None
        suffix = f" {seen[kind]}" if seen[kind] > 1 else ""
        fields += _custom(row, {"type", *native}, f"Dashlane {kind}{suffix}")
    full = " ".join(filter(None, (identity[k] for k in ("firstName", "middleName", "lastName"))))
    return Unit("personalInfo", "personal info", _item(IDENTITY, full or "Personal info", identity, fields),
                tuple(rows), ("several source rows combined into one identity",) if len(rows) > 1 else ())


def _note(key, n, row):
    return Unit(key, "secure note",
                _item(NOTE, row["title"] or f"Secure note row {n}", {"type": 0},
                      _custom(row, {"title", "note"}), row["note"]),
                ((n, row),), () if row["title"] else ("no title",))


def validate(unit) -> list[str]:
    """Check that every populated source value is present in the item. Names fields, never values."""
    item, section = unit.item, unit.item[SECTIONS[unit.item["type"]]]
    pool = Counter(v for v in [item["name"], item["notes"], *section.values(),
                               *(f["value"] for f in item["fields"])] if isinstance(v, str))
    if item["type"] == IDENTITY:
        pool[" ".join(filter(None, (section[k] for k in ("firstName", "middleName", "lastName"))))] += 1
    wanted, columns = Counter(), {}
    for row, source in unit.sources:
        for c, v in source.items():
            if not v or c == "type":
                continue
            if c == "expiration_month" and v not in pool:
                v = v.lstrip("0")
            wanted[v] += 1
            columns.setdefault(v, f"lost:row {row} {c}")
    bad = [columns[v] for v, n in wanted.items() if pool[v] < n]
    keys = {CARD: set(CARD_KEYS), IDENTITY: set(IDENTITY_KEYS), NOTE: {"type"}}[item["type"]]
    if set(section) != keys or not item["name"]:
        bad.append("schema")
    encode(item)
    return bad + size_problems(item, section)
