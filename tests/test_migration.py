"""Synthetic data only. Run: python -m unittest discover -s tests"""
import contextlib
import copy
import csv
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dashlane_to_bitwarden import analyzer, mapper, others  # noqa: E402
from dashlane_to_bitwarden.bitwarden import Bitwarden, BitwardenError, VaultLocked  # noqa: E402
from dashlane_to_bitwarden.deduplication import CATEGORIES, EXACT, VaultIndex  # noqa: E402
from dashlane_to_bitwarden.cli import LoginApp, OtherApp, Stop  # noqa: E402
from dashlane_to_bitwarden.parser import COLUMNS, SourceError, parse_bytes  # noqa: E402
from dashlane_to_bitwarden.validator import validate  # noqa: E402
from dashlane_to_bitwarden.verification import mismatches  # noqa: E402

BASE = {"username": "a@example.com", "title": "Site", "password": "pw", "url": "https://example.com"}


def raw(*rows):
    s = io.StringIO(newline="")
    w = csv.DictWriter(s, COLUMNS, restval="")
    w.writeheader()
    w.writerows({**BASE, **r} for r in rows)
    return s.getvalue().encode()


def rec(**kw):
    return parse_bytes(raw(kw))[0]


class FakeBw:
    def __init__(self, items=()):
        self.vault, self.fail, self.cut = list(items), 0, 0

    def require_unlocked(self): pass
    def sync(self): pass
    def items(self): return copy.deepcopy(self.vault)

    def create(self, item):
        if self.fail:
            self.fail -= 1
            raise BitwardenError("failed")
        new = {**copy.deepcopy(item), "id": f"id-{len(self.vault)}"}
        self.vault.append(new)
        if self.cut:  # the server stored it but the reply never arrived
            self.cut -= 1
            raise BitwardenError("timed out")
        return new["id"]


class Mapping(unittest.TestCase):
    def check(self, r, **expected):
        item = mapper.to_item(r)
        self.assertEqual(validate(r, item), [])
        for k, v in expected.items():
            self.assertEqual(item["login"].get(k, item.get(k)), v)
        return item

    def test_username2_promoted_without_duplicate(self):
        self.assertEqual(self.check(rec(username="", username2="u2"), username="u2")["fields"], [])

    def test_both_usernames_preserved(self):
        item = self.check(rec(username2="u2"), username="a@example.com")
        self.assertEqual(item["fields"], [{"type": 0, "name": "Dashlane username2", "value": "u2"}])

    def test_primary_override(self):
        r = rec(username2="u2")
        item = mapper.to_item(r, "username2")
        self.assertEqual((item["login"]["username"], item["fields"][0]["value"]), ("u2", "a@example.com"))
        self.assertEqual(validate(r, item), [])
        with self.assertRaises(ValueError):
            mapper.to_item(rec(), "username3")

    def test_username3(self):
        self.assertEqual([f["value"] for f in self.check(rec(username2="b", username3="c"))["fields"]], ["b", "c"])
        self.check(rec(username="", username3="c"), username="c")

    def test_empty_fields(self):
        self.check(rec(password=""), password=None)
        self.check(rec(url=""), uris=[])
        self.check(rec(title=""), name="example.com")
        self.check(rec(username="", title="", url="", password=""), username=None, name="Dashlane row 2")

    def test_passwords_survive_exactly(self):
        for pw in ('a,b,"c"', '"', "пароль🔑é", "  lead and trail\t ", "e\u0301", "a\r\nb", "\\n%PATH%$x`'"):
            with self.subTest(pw=ascii(pw)):
                self.check(rec(password=pw), password=pw)

    def test_multiline_notes_category_otp(self):
        self.check(rec(note="one\r\ntwo\n\nthree"), notes="one\r\ntwo\n\nthree")
        self.check(rec(category="Work"), fields=[{"type": 0, "name": "Dashlane category", "value": "Work"}])
        uri = "otpauth://totp/x?secret=ABC"
        self.check(rec(otpUrl=uri), totp=uri)
        self.assertEqual(self.check(rec(otpUrl="junk"), totp=None)["fields"][0]["value"], "junk")

    def test_validator_catches_loss_and_change(self):
        r = rec(username2="u2", password=" pw ")
        item = mapper.to_item(r)
        item["fields"], item["login"]["password"] = [], "pw"
        self.assertEqual(set(validate(r, item)), {"password", "lost:username2"})
        self.assertIn("too-long:password", validate(rec(password="x" * 5000), mapper.to_item(rec(password="x" * 5000))))


class Verification(unittest.TestCase):
    def test_login_fields_compared_exactly(self):
        item = mapper.to_item(rec(password=" pw", note="n"))
        for field, value in (("password", "pw"), ("username", "A@example.com"), ("totp", "x")):
            changed = copy.deepcopy(item)
            changed["login"][field] = value
            self.assertEqual(mismatches(item, changed), [field])
        changed = {**copy.deepcopy(item), "notes": "n "}
        changed["login"]["uris"] = []
        self.assertEqual(mismatches(item, changed), ["notes", "url"])


class ParserAnalyzer(unittest.TestCase):
    def test_bad_input_rejected(self):
        for data in (b"a,b\r\n1,2\r\n", raw({}) + b"only,three,cols\r\n", b"\xff\xfe", b""):
            with self.assertRaises(SourceError):
                parse_bytes(data)

    def test_groups(self):
        a = analyzer.analyze(parse_bytes(raw({}, {}, {"username": "b@example.com"})))
        self.assertEqual(a["exact_duplicates"], [[2, 3]])
        self.assertEqual(a["duplicate_titles"], {"Site": [2, 3, 4]})
        self.assertEqual(a["multi_record_sites"], {"example.com": [2, 3, 4]})

    def test_repr_hides_password(self):
        self.assertNotIn("s3cret", repr(rec(password="s3cret")))


class Dedup(unittest.TestCase):
    def kinds(self, r, **login):
        e = {**mapper.to_item(r), "id": "x"}
        e["name"] = login.pop("name", e["name"])
        e["login"] = {**e["login"], **login}
        return [c for c, _ in VaultIndex([e]).compare(r, mapper.to_item(r))]

    def test_categories(self):
        r = rec(username2="u2")
        self.assertEqual(self.kinds(r), [EXACT])
        self.assertEqual(self.kinds(r, name="Other"), [CATEGORIES[1]])
        self.assertEqual(self.kinds(r, password="x"), [CATEGORIES[2]])
        self.assertEqual(self.kinds(r, username="z", password="x"), [CATEGORIES[3]])
        self.assertEqual(self.kinds(r, username="z", password="x", name="Other"), [CATEGORIES[4]])
        for bad in ({"username": None}, {"username": "pw", "password": "a@example.com"}, {"username": "u2"}):
            self.assertEqual(self.kinds(r, **bad), [CATEGORIES[5]])

    def test_title_alone_is_not_exact(self):
        self.assertNotIn(EXACT, self.kinds(rec(), username="b@example.com"))


class Flow(unittest.TestCase):
    app, total = LoginApp, 6

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root, self.bw = Path(t.name), FakeBw()
        self.csv = self.root / "credentials.csv"
        self.csv.write_bytes(raw({"password": " S3CRET-a "}, {"username2": "u2"}, {"username": "", "username2": "u2"},
                                 {"username": "b@example.com"}, {"username": "b@example.com"}, {"password": ""}))
        self.out = io.StringIO()

    def run_(self, name, *args, answer=None):
        app = self.app(self.root, self.root, self.bw,
                  ask=lambda p: p.split('"')[1] if answer is None else answer)
        with contextlib.redirect_stdout(self.out):
            return getattr(app, name)(*args)

    def through_test(self):
        self.run_("dry_run")
        self.run_("test_import", 3)
        self.assertEqual(self.run_("verify", True), 0)

    def test_full_run_and_no_leaks(self):
        self.run_("analyze")
        self.through_test()
        self.run_("import_all")
        self.assertEqual(self.run_("verify"), 0)
        self.assertEqual(len(self.bw.vault), self.total)  # both identical source records included
        self.run_("import_all")
        self.assertEqual(len(self.bw.vault), self.total)  # re-running creates nothing
        written = self.out.getvalue() + "".join(
            p.read_text(encoding="utf-8") for d in ("reports", "state") for p in (self.root / d).rglob("*") if p.is_file())
        self.assertNotIn("S3CRET", written)

    def test_gates(self):
        with self.assertRaises(Stop):
            self.run_("test_import")
        self.run_("dry_run", "hold", True)
        with self.assertRaises(Stop):  # offline dry-run does not unlock importing
            self.run_("test_import")
        self.run_("dry_run")
        with self.assertRaises(Stop):
            self.run_("import_all")
        with self.assertRaises(Stop):
            self.run_("test_import", 3, answer="yes")
        self.csv.write_bytes(self.csv.read_bytes().replace(b"S3CRET", b"other"))
        with self.assertRaises(Stop):
            self.run_("test_import")
        self.assertEqual(self.bw.vault, [])

    def test_lost_reply_is_adopted_not_repeated(self):
        self.through_test()
        self.bw.cut = 1
        self.assertEqual(self.run_("import_all"), 1)
        self.assertEqual(self.run_("verify"), 0)
        self.assertEqual(len(self.bw.vault), self.total)

    def test_failures_stop_and_resume(self):
        self.through_test()
        self.bw.fail = 3
        with self.assertRaises(Stop):
            self.run_("import_all")
        self.assertEqual(self.run_("verify"), 1)
        self.run_("import_all")
        self.assertEqual(self.run_("verify"), 0)

    def test_verify_detects_tampering_and_missing(self):
        self.through_test()
        self.run_("import_all")
        self.bw.vault[0]["name"] += " "  # only whitespace differs
        self.assertEqual(self.run_("verify"), 1)
        self.assertIn("- name: 1", self.out.getvalue())
        del self.bw.vault[0]
        self.assertEqual(self.run_("verify"), 1)

    def test_no_folder_and_extra_copy_detected(self):
        self.through_test()
        self.run_("import_all")
        self.assertEqual({i["folderId"] for i in self.bw.vault}, {None})
        self.bw.vault[0]["folderId"] = "f"
        self.assertEqual(self.run_("verify"), 1)
        self.bw.vault[0]["folderId"] = None
        self.assertEqual(self.run_("verify"), 0)
        self.bw.vault.append({**copy.deepcopy(self.bw.vault[0]), "id": "copy"})
        self.assertEqual(self.run_("verify"), 1)

    def test_empty_vault_is_flagged(self):
        self.run_("dry_run")
        self.assertIn("this vault is empty", self.out.getvalue())
        self.bw.vault, self.out = [{"id": "x", "type": 5, "name": "unrelated"}], io.StringIO()
        self.run_("dry_run")
        self.assertIn("Entries in this vault: 1", self.out.getvalue())
        self.assertNotIn("this vault is empty", self.out.getvalue())


def table(*rows):
    s = io.StringIO(newline="")
    w = csv.DictWriter(s, list(dict.fromkeys(k for r in rows for k in r)), restval="")
    w.writeheader()
    w.writerows(rows)
    return s.getvalue().encode()


CARD = {"type": "payment_card", "account_name": "A Person", "cc_number": "4000 0000 0000 0000", "code": "012",
        "expiration_month": "09", "expiration_year": "2031", "country": "US", "note": "", "name": "Main card"}
PAYMENTS = table(CARD, {"type": "bank", "account_name": "Bank", "account_number": "S3CRET-1", "routing_number": "9"},
                 {"type": "payment_card", "cc_number": "5100000000000000"})
IDS = table({"type": "license", "number": "S3CRET-2", "name": "Ann Mid Dle Person", "issue_date": "2020-1-2", "state": "X"},
            {"type": "social_security", "number": "S3CRET-3"}, {"type": "card", "number": "S3CRET-4", "name": "Ann"},
            {"type": "visa", "number": "S3CRET-5", "name": "Ann"})
PERSONAL = table({"type": "name", "title": "MX", "first_name": "Ann", "last_name": "Person", "login": "ann"},
                 {"type": "email", "email": "a@example.com", "item_name": "Home"},
                 {"type": "email", "email": "b@example.com", "item_name": "Work"},
                 {"type": "address", "address": "1 St", "city": "Y", "zip": "01", "country": "US"},
                 {"type": "address", "address": "2 St", "city": "Y", "zip": "02", "country": "US"},
                 {"type": "website", "url": "https://example.com"})
NOTES = table({"title": "N", "note": "  S3CRET,\r\n\"q\"\n\u00e9 ", "category": "Work", "new_column": "kept"},
              {"title": "", "note": "x", "category": ""})


class LoginFlow(Flow):
    def test_existing_exact_duplicates(self):
        old = {**mapper.to_item(rec(username="b@example.com")), "id": "old"}
        self.bw.vault = [old]
        self.through_test()
        self.run_("import_all")
        self.assertEqual(self.run_("verify"), 0)
        self.assertEqual(len(self.bw.vault), 5)
        self.assertEqual(self.bw.vault[0], old)

    def test_decisions_survive_dry_run(self):
        self.run_("dry_run")
        f = self.root / "reports" / "decisions.csv"
        rows = list(csv.DictReader(io.StringIO(f.read_text(encoding="utf-8-sig"))))
        for d in rows:
            if d["row"] == "3":
                d.update(primary="username2", action="hold")
        with open(f, "w", encoding="utf-8-sig", newline="") as h:
            w = csv.DictWriter(h, rows[0])
            w.writeheader()
            w.writerows(rows)
        with self.assertRaises(Stop):
            self.run_("test_import")
        self.run_("dry_run")
        app = self.app(self.root, self.root, self.bw)
        self.assertEqual(app.decisions()[3], {"primary": "username2", "action": "hold"})


class Others(unittest.TestCase):
    def units(self, name, raw):
        us = others.build(name, raw)
        for u in us:
            self.assertEqual(others.validate(u), [], u)
        return us

    def test_cards(self):
        card, bank, bare = self.units("payments", PAYMENTS)
        self.assertEqual(card.item["card"], {"cardholderName": "A Person", "brand": "Visa", "code": "012",
                                             "number": "4000 0000 0000 0000", "expMonth": "9", "expYear": "2031"})
        self.assertEqual((bank.item["type"], bare.item["card"]["brand"]), (2, "Mastercard"))
        self.assertIn({"type": 1, "name": "Dashlane account_number", "value": "S3CRET-1"}, bank.item["fields"])
        self.assertIn("no security code", bare.reasons)
        odd = self.units("payments", table({**CARD, "expiration_month": "13"}))[0]
        self.assertIsNone(odd.item["card"]["expMonth"])

    def test_ids(self):
        lic, ssn, card, unknown = self.units("ids", IDS)
        i = lic.item["identity"]
        self.assertEqual((i["firstName"], i["middleName"], i["lastName"], i["licenseNumber"]),
                         ("Ann", "Mid Dle", "Person", "S3CRET-2"))
        self.assertEqual((ssn.item["identity"]["ssn"], unknown.item["type"]), ("S3CRET-3", 2))
        self.assertEqual(card.item["fields"], [{"type": 1, "name": "Dashlane number", "value": "S3CRET-4"}])

    def test_personal_info_keeps_second_email_and_address(self):
        (u,) = self.units("personalInfo", PERSONAL)
        i, f = u.item["identity"], {x["name"]: x["value"] for x in u.item["fields"]}
        self.assertEqual((i["email"], i["address1"], i["username"]), ("a@example.com", "1 St", "ann"))
        self.assertEqual((f["Dashlane email 2 email"], f["Dashlane address 2 address"]), ("b@example.com", "2 St"))

    def test_notes_exact_and_unknown_columns_kept(self):
        a, b = self.units("securenotes", NOTES)
        self.assertEqual(a.item["notes"], '  S3CRET,\r\n"q"\n\u00e9 ')
        self.assertIn("kept", [f["value"] for f in a.item["fields"]])
        self.assertEqual(b.item["name"], "Secure note row 3")

    def test_validator_catches_loss(self):
        (u,) = others.build("personalInfo", PERSONAL)
        u.item["fields"].pop()
        self.assertTrue(others.validate(u))

    def test_verification_covers_every_native_field(self):
        for name, data in (("payments", PAYMENTS), ("ids", IDS), ("personalInfo", PERSONAL)):
            item = others.build(name, data)[0].item
            section = "card" if item["type"] == 3 else "identity"
            for k in item[section]:
                changed = copy.deepcopy(item)
                changed[section][k] = "changed"
                self.assertEqual(mismatches(item, changed), [f"{section}.{k}"])


class OtherFlow(Flow):
    """Runs every gate, resume and leak test again on the other data types."""
    app, total = OtherApp, 10

    def setUp(self):
        super().setUp()
        self.files = {"payments": PAYMENTS, "ids": IDS, "personalInfo": PERSONAL, "securenotes": NOTES}
        for name, data in self.files.items():
            (self.root / f"{name}.csv").write_bytes(data)
        self.csv = self.root / "ids.csv"


FAKE_CLI = '''
import base64, json, os, sys
sys.stdin.reconfigure(encoding="utf-8"); sys.stdout.reconfigure(encoding="utf-8")
a, d = sys.argv[2:], sys.argv[1]
assert os.environ["BW_NOINTERACTION"] == "true"
if a == ["create", "item"]:
    item = json.loads(base64.b64decode(sys.stdin.read())); item["id"] = "n1"
    if item["name"] == "LOCKED": sys.stderr.write("Vault is locked. S3CRET"); sys.exit(1)
    if item["name"] == "BOOM": sys.stderr.write("oops S3CRET"); sys.exit(1)
    open(d, "w", encoding="utf-8").write(json.dumps([item])); print(json.dumps(item, ensure_ascii=False))
elif a == ["list", "items"]: print(json.dumps(json.load(open(d, encoding="utf-8")), ensure_ascii=False))
'''


class Cli(unittest.TestCase):
    def test_real_subprocess_round_trip(self):
        with tempfile.TemporaryDirectory() as t:
            script = Path(t, "fake.py")
            script.write_text(FAKE_CLI, encoding="utf-8")
            bw = Bitwarden([sys.executable, str(script), str(Path(t, "db"))])
            item = mapper.to_item(rec(password=' ,"é🔑\r\n ', note="x\ny"))
            self.assertEqual(bw.create(item), "n1")
            self.assertEqual(mismatches(item, bw.items()[0]), [])
            with self.assertRaises(VaultLocked):
                bw.create({**item, "name": "LOCKED"})
            with self.assertRaises(BitwardenError) as c:
                bw.create({**item, "name": "BOOM"})
            self.assertNotIn("S3CRET", str(c.exception))
            for verb in ("delete", "edit"):
                with self.assertRaises(BitwardenError):
                    bw._run(verb, "item")


if __name__ == "__main__":
    unittest.main()
