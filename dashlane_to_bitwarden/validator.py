"""Check proposed items against the source, independently of mapper.py's logic."""
import base64
import json

ITEM_KEYS = {"type", "folderId", "favorite", "reprompt", "name", "notes",
             "fields", "passwordHistory", "login"}
LOGIN_KEYS = {"uris", "username", "password", "totp",
              "httpAuthenticationEnabled", "fido2Credentials"}
# Conservative server limits, in characters AFTER encryption.
LIMITS = {"name": 1000, "username": 1000, "password": 5000, "uri": 10000,
          "notes": 10000, "field": 5000}
DEFAULT_LIMIT = 1000  # card and identity fields


def encode(item: dict) -> str:
    """The base64 JSON that `bw create item` reads from stdin."""
    return base64.b64encode(json.dumps(item).encode("utf-8")).decode("ascii")


def encrypted_length(v: str) -> int:
    padded = 16 * (len(v.encode("utf-8")) // 16 + 1)
    return 2 + 24 + 1 + 4 * -(-padded // 3) + 1 + 44


def size_problems(item, section) -> list[str]:
    sized = [("name", item["name"]), ("notes", item["notes"]), *section.items()]
    sized += [("field", f["value"]) for f in item["fields"]]
    return [f"too-long:{k}" for k, v in sized
            if isinstance(v, str) and encrypted_length(v) > LIMITS.get(k, DEFAULT_LIMIT)]


def validate(r, item) -> list[str]:
    """Return problem codes. They name fields, never values."""
    bad = []
    login = item.get("login") or {}
    if set(item) != ITEM_KEYS or set(login) != LOGIN_KEYS:
        return ["schema"]
    if any(set(f) != {"type", "name", "value"} for f in item["fields"]):
        bad.append("schema:fields")

    custom = {f["name"]: f["value"] for f in item["fields"]}
    uris = [u.get("uri") for u in login["uris"]]
    if (login["password"] or "") != r.password:
        bad.append("password")
    if uris != ([r.url] if r.url else []):
        bad.append("url")
    if (item["notes"] or "") != r.note:
        bad.append("notes")
    if not item["name"] or (r.title and item["name"] != r.title):
        bad.append("name")

    logins = [r.username, r.username2, r.username3]
    if any(logins) and login["username"] not in [v for v in logins if v]:
        bad.append("username")
    if not any(logins) and login["username"]:
        bad.append("username")
    for c in ("username", "username2", "username3"):
        v = getattr(r, c)
        if v and v != login["username"] and custom.get(f"Dashlane {c}") != v:
            bad.append(f"lost:{c}")
    if r.category and custom.get("Dashlane category") != r.category:
        bad.append("lost:category")
    if r.otpUrl and r.otpUrl not in (login["totp"], custom.get("Dashlane otpUrl")):
        bad.append("lost:otpUrl")

    bad += size_problems(item, {**login, "uris": None})
    bad += ["too-long:uri" for u in uris if encrypted_length(u) > LIMITS["uri"]]

    if json.loads(base64.b64decode(encode(item)).decode("utf-8")) != item:
        bad.append("encoding")
    return bad
