"""Exact, local comparison of expected and stored items. Returns field names only."""

SECTIONS = {1: "login", 2: "secureNote", 3: "card", 4: "identity"}


def mismatches(expected, actual, check_folder=True) -> list[str]:
    """Bitwarden stores empty text as null, so '' and None are equal; nothing else is relaxed."""
    section = SECTIONS[expected["type"]]
    e, a = expected[section], actual.get(section) or {}

    def text(v):
        return "" if v is None else v

    def fields(item):
        return sorted((text(f.get("name")), text(f.get("value")), f.get("type"))
                      for f in item.get("fields") or [])

    pairs = {
        "type": (expected["type"], actual.get("type")),
        "name": (expected["name"], actual.get("name")),
        "notes": (text(expected["notes"]), text(actual.get("notes"))),
        "custom fields": (fields(expected), fields(actual)),
    }
    if section == "login":
        pairs["url"] = ([u["uri"] for u in e["uris"]], [u.get("uri") for u in a.get("uris") or []])
        for k in ("username", "password", "totp"):
            pairs[k] = (text(e[k]), text(a.get(k)))
    else:
        for k in e:
            pairs[f"{section}.{k}"] = (text(e[k]), text(a.get(k)))
    if check_folder:
        pairs["folder"] = (expected["folderId"], actual.get("folderId"))
    return [name for name, (x, y) in pairs.items() if x != y]
