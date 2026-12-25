"""Map one Dashlane record to one Bitwarden login item. Values are copied verbatim."""
from .analyzer import host

LOGIN_COLUMNS = ("username", "username2", "username3")
TEXT, HIDDEN = 0, 1  # Bitwarden custom field types


def primary_column(r, choice="") -> str:
    """The chosen column, else the first populated one ('' when there is none)."""
    if choice:
        if choice not in LOGIN_COLUMNS or not getattr(r, choice):
            raise ValueError(f"Row {r.row}: primary column '{choice}' is invalid or empty.")
        return choice
    return next((c for c in LOGIN_COLUMNS if getattr(r, c)), "")


def item_name(r) -> str:
    return r.title or host(r.url) or f"Dashlane row {r.row}"


def is_totp(v: str) -> bool:
    return v.lower().startswith("otpauth://") and "secret=" in v.lower()


def to_item(r, choice="") -> dict:
    primary = primary_column(r, choice)
    login = getattr(r, primary) if primary else None
    fields = []

    def add(column, value, type_=TEXT):
        fields.append({"type": type_, "name": f"Dashlane {column}", "value": value})

    for c in LOGIN_COLUMNS:
        v = getattr(r, c)
        if c != primary and v and v != login:  # an identical value is already the username
            add(c, v)
    if r.category:
        add("category", r.category)
    if r.otpUrl and not is_totp(r.otpUrl):
        add("otpUrl", r.otpUrl, HIDDEN)

    return {
        "type": 1,
        "folderId": None,  # imported entries go in no folder
        "favorite": False,
        "reprompt": 0,
        "name": item_name(r),
        "notes": r.note or None,
        "fields": fields,
        "passwordHistory": [],
        "login": {
            "uris": [{"uri": r.url}] if r.url else [],
            "username": login,
            "password": r.password or None,
            "totp": r.otpUrl if is_totp(r.otpUrl) else None,
            "httpAuthenticationEnabled": False,
            "fido2Credentials": [],
        },
    }
