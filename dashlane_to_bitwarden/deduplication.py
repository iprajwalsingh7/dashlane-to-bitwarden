"""Compare proposed items with the existing vault. Read-only."""
from collections import defaultdict

from .analyzer import host
from .verification import mismatches

EXACT = "exact duplicate"
CATEGORIES = (EXACT, "same login and password, other details differ",
              "same site, different password", "same title, different username",
              "same URL, different username", "likely mis-mapped earlier import")


class VaultIndex:
    def __init__(self, items):
        self.by_title, self.by_host = defaultdict(list), defaultdict(list)
        for it in items:
            if it.get("type") != 1 or not it.get("login"):
                continue
            self.by_title[it.get("name") or ""].append(it)
            for h in {host(u.get("uri")) for u in it["login"].get("uris") or []} - {""}:
                self.by_host[h].append(it)

    def compare(self, r, item) -> list[tuple[str, str]]:
        """Return (category, existing item id) for every related vault entry."""
        h, name = host(r.url), item["name"]
        candidates = {i["id"]: i for i in self.by_title[name] + (self.by_host[h] if h else [])}
        return [(self._classify(r, item, e, h), i) for i, e in candidates.items()]

    @staticmethod
    def _classify(r, item, e, h):
        if not mismatches(item, e, check_folder=False):
            return EXACT
        user, pw = item["login"]["username"] or "", item["login"]["password"] or ""
        e_user, e_pw = e["login"].get("username") or "", e["login"].get("password") or ""
        logins = {v for v in (r.username, r.username2, r.username3) if v}
        if user == e_user:
            return CATEGORIES[1] if pw == e_pw else CATEGORIES[2]
        if ((not e_user and e_pw == pw) or (pw and e_user == pw)
                or (e_pw != pw and e_pw in logins) or (e_pw == pw and e_user in logins)):
            return CATEGORIES[5]
        return CATEGORIES[3] if e.get("name") == item["name"] else CATEGORIES[4]


OTHER_CATEGORIES = (EXACT, "same card number, other details differ",
                    "same type and name, other details differ")


def compare_other(item, vault) -> list[tuple[str, str]]:
    """The same comparison for cards, identities and secure notes."""
    out = []
    for e in vault:
        if e.get("type") != item["type"]:
            continue
        number = (item.get("card") or {}).get("number")
        if not mismatches(item, e, check_folder=False):
            out.append((EXACT, e["id"]))
        elif number and number == (e.get("card") or {}).get("number"):
            out.append((OTHER_CATEGORIES[1], e["id"]))
        elif e.get("name") == item["name"]:
            out.append((OTHER_CATEGORIES[2], e["id"]))
    return out
