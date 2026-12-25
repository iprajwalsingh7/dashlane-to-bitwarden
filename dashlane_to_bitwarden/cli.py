"""Dashlane to Bitwarden migration. Run `python main.py --help`."""
import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import analyzer, mapper, others
from .bitwarden import Bitwarden, BitwardenError, VaultLocked
from .deduplication import CATEGORIES, EXACT, OTHER_CATEGORIES, VaultIndex, compare_other
from .parser import COLUMNS, SourceError, load
from .validator import validate
from .verification import mismatches

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXPORT = Path.home() / "Downloads" / "dashlane-credential-export"


def cell(text):
    """Keep a title from breaking a Markdown table."""
    return " ".join(str(text).split()).replace("|", "\\|")


class Stop(Exception):
    """An expected, user-facing reason to stop."""


def write_atomic(path, text, encoding="utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding=encoding, newline="")
    os.replace(tmp, path)


class App:
    """The shared workflow. Subclasses supply the records, their mapping and their wording."""

    subfolder, flag, categories = "", "", ()
    decision_columns = ()

    def __init__(self, export=DEFAULT_EXPORT, root=ROOT, bw=None, ask=None):
        self.reports = root / "reports" / self.subfolder
        self.state_file = root / "state" / self.subfolder / "journal.json"
        self.decisions_file = self.reports / "decisions.csv"
        self._bw, self.ask = bw, ask or self._ask
        self.by_row, self.source_hash = self.read(Path(export))  # key -> source record
        self.keys = {str(k): k for k in self.by_row}
        self.state = {"plan": None, "test_verified": False, "entries": {}}
        if self.state_file.exists():
            self.state = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.entries = self.state["entries"]  # row -> {"status", "id", "test"}

    @property
    def bw(self):
        self._bw = self._bw or Bitwarden()
        return self._bw

    @staticmethod
    def _ask(prompt):
        if not sys.stdin.isatty():
            raise Stop("Confirmation needs an interactive terminal. Nothing was changed.")
        return input(prompt)

    def confirm(self, phrase):
        if self.ask(f'Type "{phrase}" to continue: ').strip() != phrase:
            raise Stop("Not confirmed. Nothing was changed.")

    def save(self):
        write_atomic(self.state_file, json.dumps(self.state, indent=1))

    def report(self, name, lines):
        write_atomic(self.reports / name, "\n".join(lines) + "\n")
        print(f"\nReport: {self.reports / name}")

    # ---- plan -----------------------------------------------------------
    def decisions(self) -> dict:
        if not self.decisions_file.exists():
            return {}
        out = {}
        with open(self.decisions_file, encoding="utf-8-sig", newline="") as f:
            for d in csv.DictReader(f):
                try:
                    row = self.keys.get(d["row"].strip())
                    primary, action = (d.get("primary") or "").strip(), (d["action"] or "").strip()
                except (KeyError, AttributeError):
                    raise Stop("decisions.csv has a damaged row; fix or delete the file.") from None
                if row is None or action not in ("", "import", "hold"):
                    raise Stop(f"decisions.csv row {d['row']}: unknown row, or action is not import/hold.")
                if row in out:
                    raise Stop(f"decisions.csv lists row {row} twice.")
                out[row] = {"primary": primary, "action": action}
        return out

    def digest(self, items, decisions, policy):
        actions = {str(k): v["action"] for k, v in decisions.items() if v["action"]}
        blob = json.dumps([self.source_hash, items, actions, policy], sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()

    def related(self, items, vault) -> dict:
        ours = {e["id"] for e in self.entries.values() if e.get("id")}
        return self.compare(items, [i for i in vault if i["id"] not in ours])

    @staticmethod
    def held(row, decisions, related, policy):
        action = decisions.get(row, {}).get("action", "")
        if action:
            return "your decision" if action == "hold" else ""
        exact = any(c == EXACT for c, _ in related.get(row, []))
        return EXACT if exact and policy == "hold" else ""

    # ---- commands -------------------------------------------------------
    def dry_run(self, policy="hold", offline=False):
        decisions = self.decisions()
        items = self.items(decisions)
        problems = {k: p for k in items if (p := self.validate(k, items[k]))}
        related, vault = {}, []
        if not offline:
            self.bw.require_unlocked()
            self.bw.sync()
            vault = self.bw.items()
            related = self.related(items, vault)
        held = {row: why for row in items if (why := self.held(row, decisions, related, policy))}
        review = {k: why for k in items if (why := self.reasons(k))}
        self._write_decisions(review, decisions)

        compared = Counter(c for v in related.values() for c in {c for c, _ in v})
        out = ["# Dry-run report", "", "The vault was not changed.", "",
               f"- Source records: {len(items)}", f"- Valid proposed items: {len(items) - len(problems)}",
               f"- Validation failures: {len(problems)}",
               *self.summary(decisions),
               f"- Extra values kept as custom fields: {sum(len(i['fields']) for i in items.values())}",
               f"- Records to review: {len(review)}", f"- Would import: {len(items) - len(held)}",
               f"- Held: {len(held)}", "", "## Existing vault comparison", ""]
        out += (["**Not done** (--offline). Importing stays blocked until a full dry-run."] if offline
                else [f"- Entries in this vault: {len(vault)}",
                      *([] if vault else ["- **WARNING: this vault is empty.** Check that it is the right "
                                          "account and server (bitwarden.com and bitwarden.eu are separate)."]),
                      *[f"- {c}: {compared[c]} source records" for c in self.categories]])
        print("\n".join(out))
        for row, p in problems.items():
            print(f"  row {row}: {', '.join(p)}")
        out += ["", "## Validation failures", "",
                *([f"- Row {k}: {', '.join(p)}" for k, p in problems.items()] or ["None."])]
        out += ["", "## Held records", "", *([f"- Row {k}: {w}" for k, w in held.items()] or ["None."])]
        out += ["", "## Related existing entries", "", "| Row | Title | Finding | Existing item id |",
                "|---:|---|---|---|"]
        out += [f"| {row} | {cell(items[row]['name'])} | {c} | {i} |" for row, v in related.items() for c, i in v]
        out += ["", "## Records to review", "", *self.review_table(review)]
        self.report("dry-run.md", out)
        print(f"Decisions: {self.decisions_file}")

        ok = not problems and not offline
        self.state["plan"] = {"digest": self.digest(items, decisions, policy), "policy": policy} if ok else None
        self.save()
        return 1 if problems else 0

    def _write_decisions(self, review, decisions):
        path = self.decisions_file
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(self.decision_columns)
            for row in (k for k in self.by_row if k in review or k in decisions):
                d = decisions.get(row, {"primary": "", "action": ""})
                w.writerow(self.decision_row(row, "; ".join(review.get(row, [])), d))
        os.replace(tmp, path)

    def _approved_plan(self):
        plan, decisions = self.state["plan"], self.decisions()
        if not plan:
            raise Stop(f"Run a full `python main.py dry-run{self.flag}` (vault unlocked) first.")
        if self.digest(self.items(decisions), decisions, plan["policy"]) != plan["digest"]:
            raise Stop("The CSV or decisions.csv changed since the dry-run. Run dry-run again.")
        return decisions, plan["policy"]

    def _candidates(self):
        """Sync, adopt interrupted creates, and return (items, rows still to import)."""
        decisions, policy = self._approved_plan()
        self.bw.require_unlocked()
        self.bw.sync()
        vault = self.bw.items()
        items = self.items(decisions)
        self._adopt(items, vault)
        related = self.related(items, vault)
        todo = [row for row in items if self.entries.get(str(row), {}).get("status") != "created"
                and not self.held(row, decisions, related, policy)]
        return items, todo

    def _adopt(self, items, vault):
        """A create that was cut off may still have reached the server; claim it, don't repeat it."""
        claimed = {e["id"] for e in self.entries.values() if e.get("id")}
        for row, e in self.entries.items():
            if e["status"] != "pending":
                continue
            match = next((i["id"] for i in vault if i["id"] not in claimed
                          and not mismatches(items[self.keys[row]], i)), None)
            if match:
                e.update(status="created", id=match)
                claimed.add(match)
        if self.entries:
            self.save()

    def _create(self, rows, items, test):
        failed = streak = 0
        for n, row in enumerate(rows, 1):
            entry = self.entries[str(row)] = {"status": "pending", "id": None, "test": test}
            self.save()  # recorded before the call, so an interruption is never lost
            try:
                entry["id"] = self.bw.create(items[row])
                entry["status"] = "created"
                streak = 0
            except VaultLocked:
                self.save()
                raise
            except BitwardenError as e:
                failed, streak = failed + 1, streak + 1
                print(f"  row {row}: {e}")
            self.save()
            if n % 25 == 0 or n == len(rows):
                print(f"  {n}/{len(rows)} processed, {failed} failed")
            if streak == 3:
                raise Stop("Three failures in a row; stopped. Re-run the command to resume.")
        return failed

    def test_import(self, count=3):
        items, todo = self._candidates()
        if any(e.get("test") for e in self.entries.values()):
            raise Stop("Test records already exist. Run verify-test.")
        rows = self.pick_test_rows(todo, count)
        if not rows:
            raise Stop("There is nothing to import.")
        print(f"Will create {len(rows)} entries (no folder):")
        for row in rows:
            print(f"  {self.label(row)}")
        self.confirm(f"IMPORT {len(rows)}")
        failed = self._create(rows, items, test=True)
        print(f"Now run: python main.py verify-test{self.flag}")
        return 1 if failed else 0

    def import_all(self):
        if not self.state["test_verified"]:
            raise Stop("Run test-import and a successful verify-test first.")
        items, todo = self._candidates()
        if not todo:
            print(f"Nothing left to import. Run: python main.py verify{self.flag}")
            return 0
        print(f"Will create {len(todo)} entries (no folder). Existing entries are not touched.")
        self.confirm(f"IMPORT {len(todo)}")
        failed = self._create(todo, items, test=False)
        print(f"Not complete until verified. Now run: python main.py verify{self.flag}")
        return 1 if failed else 0

    def verify(self, test_only=False):
        decisions, policy = self._approved_plan()
        self.bw.require_unlocked()
        self.bw.sync()
        vault = self.bw.items()
        items = self.items(decisions)
        if test_only:
            rows = [self.keys[k] for k, e in self.entries.items() if e.get("test")]
            if not rows:
                raise Stop("No test records exist. Run test-import first.")
        else:
            self._adopt(items, vault)
            rows = list(items)
        related, by_id = self.related(items, vault), {i["id"]: i for i in vault}
        verified, present, held, missing, failed, errors = [], [], [], [], {}, Counter()
        for row in rows:
            entry = self.entries.get(str(row), {})
            if entry.get("status") == "created":
                actual = by_id.get(entry["id"])
                if actual is None:
                    missing.append(row)
                elif bad := mismatches(items[row], actual):
                    failed[row] = bad
                    errors.update(bad)
                else:
                    verified.append(row)
            elif why := self.held(row, decisions, related, policy):
                (present if why == EXACT else held).append(row)
            else:
                missing.append(row)
        imported = [r for r in rows if self.entries.get(str(r), {}).get("status") == "created"]
        # An exact copy we did not record, beside one we did, means something was created twice.
        strays = 0 if policy == "import" else sum(
            c == EXACT for r in imported if decisions.get(r, {}).get("action") != "import"
            for c, _ in related[r])
        review = [r for r in rows if self.reasons(r)]
        ok = not missing and not failed and not held and not strays
        out = ["# " + ("Test verification report" if test_only else "Final reconciliation report"), "",
               "```text", f"{'Test records' if test_only else 'Dashlane source records'}: {len(rows)}",
               f"Imported successfully: {len(imported)}", f"Verified successfully: {len(verified)}",
               f"Already in vault (exact match, not re-imported): {len(present)}",
               f"Missing: {len(missing)}", f"Failed: {len(failed)}", f"Held by your decision: {len(held)}",
               f"Potential duplicates: {sum(1 for r in rows if related[r])}",
               f"Records requiring manual review: {len(review)}",
               f"Unexpected extra copies: {strays}", "```", "", "Field-level errors:",
               *([f"- {k}: {v}" for k, v in errors.items()] or ["- none"]), "",
               "RESULT: " + ("VERIFIED" if ok else "NOT COMPLETE")]
        print("\n".join(out))
        out += ["", f"Missing rows: {missing or 'none'}", "", f"Held rows: {held or 'none'}", "",
                "Failed rows: " + ("; ".join(f"{k} ({', '.join(v)})" for k, v in failed.items()) or "none")]
        self.report("test-verification.md" if test_only else "reconciliation.md", out)
        if test_only:
            self.state["test_verified"] = ok
        self.save()
        return 0 if ok else 1


class LoginApp(App):
    """credentials.csv"""

    categories = CATEGORIES
    decision_columns = ("row", "title", "reasons", *mapper.LOGIN_COLUMNS, "primary", "action")

    @staticmethod
    def read(export):
        records, digest = load(export / "credentials.csv")
        return {r.row: r for r in records}, digest

    def items(self, decisions) -> dict:
        try:
            return {r.row: mapper.to_item(r, decisions.get(r.row, {}).get("primary", ""))
                    for r in self.by_row.values()}
        except ValueError as e:
            raise Stop(str(e)) from None

    def validate(self, row, item):
        return validate(self.by_row[row], item)

    def reasons(self, row):
        return analyzer.review_reasons(self.by_row[row])

    def compare(self, items, vault):
        index = VaultIndex(vault)
        return {row: index.compare(self.by_row[row], item) for row, item in items.items()}

    def label(self, row):
        return f"row {row}: {mapper.item_name(self.by_row[row])}"

    def summary(self, decisions):
        source = Counter(mapper.primary_column(r, decisions.get(k, {}).get("primary", "")) or "none"
                         for k, r in self.by_row.items())
        return [f"- Username taken from {k}: {v}" for k, v in sorted(source.items())]

    def decision_row(self, row, reasons, d):
        r = self.by_row[row]
        return [row, r.title, reasons, *(analyzer.mask(getattr(r, c)) for c in mapper.LOGIN_COLUMNS),
                d["primary"] or mapper.primary_column(r), d["action"]]

    def review_table(self, review):
        yield "| Row | Title | username | username2 | username3 | Reasons |"
        yield "|---:|---|---|---|---|---|"
        for row, why in review.items():
            r = self.by_row[row]
            title = cell(r.title or f"(none; will be {mapper.item_name(r)})")
            logins = " | ".join(analyzer.mask(getattr(r, c)) for c in mapper.LOGIN_COLUMNS)
            yield f"| {row} | {title} | {logins} | {', '.join(why)} |"

    def pick_test_rows(self, todo, count):
        """Prefer the riskiest shapes, one of each, then fill up in source order."""
        def special(r):
            return r.password != r.password.strip() or any(c in r.password for c in ',"\\')
        tests = (lambda r: r.password != r.password.strip(), lambda r: r.username and r.username2,
                 lambda r: not r.username and r.username2, special, lambda r: r.note or r.category,
                 lambda r: not r.password, lambda r: not r.title)
        rows = []
        for t in tests:
            rows += [x for x in todo if x not in rows and t(self.by_row[x])][:1]
        return (rows + [x for x in todo if x not in rows])[:count]

    def analyze(self):
        a = analyzer.analyze(self.by_row.values())
        out = ["# Analysis report", "", f"Source records: {a['total']}", "",
               "| Column | Populated | Leading/trailing whitespace |", "|---|---:|---:|"]
        out += [f"| {c} | {a['populated'][c]} | {a['edge_whitespace'][c]} |" for c in COLUMNS]
        out += ["", "## Field combinations", "",
                "| Records | username | username2 | username3 | password |", "|---:|---|---|---|---|"]
        out += [f"| {n} | " + " | ".join(s) + " |" for s, n in a["shapes"]]
        out += ["", "## Summary", "",
                f"- Login taken from username2/username3 because username is empty: {len(a['promoted'])}",
                f"- Titles used more than once: {len(a['duplicate_titles'])}",
                f"- URLs used more than once: {len(a['duplicate_urls'])}",
                f"- Sites with several records: {len(a['multi_record_sites'])}",
                f"- Exact duplicate records: {len(a['exact_duplicates'])}",
                f"- Records to review: {len(a['review'])}"]
        print("\n".join(out))
        out += ["", "## Records to review", "", *self.review_table({r.row: why for r, why in a["review"]})]
        for title, key in (("Duplicate titles", "duplicate_titles"), ("Duplicate URLs", "duplicate_urls"),
                           ("Sites with several records", "multi_record_sites")):
            # URLs can carry tokens in their query string, so list only the site.
            out += ["", f"## {title}", ""]
            out += [f"- {analyzer.host(k) if 'URL' in title else k}: rows {', '.join(map(str, v))}"
                    for k, v in a[key].items()]
        self.report("analysis.md", out)


class OtherApp(App):
    """payments.csv, ids.csv, personalInfo.csv and securenotes.csv"""

    subfolder, flag, categories = "other", " --other", OTHER_CATEGORIES
    decision_columns = ("row", "kind", "reasons", "action")

    def read(self, export):
        units, digest, self.absent = others.load(export)
        return {u.key: u for u in units}, digest

    def items(self, decisions):
        return {k: dict(u.item) for k, u in self.by_row.items()}

    def validate(self, key, item):
        return others.validate(self.by_row[key])

    def reasons(self, key):
        return list(self.by_row[key].reasons)

    def compare(self, items, vault):
        return {k: compare_other(item, vault) for k, item in items.items()}

    def label(self, key):
        u = self.by_row[key]  # ID and personal-info names are people's names, so leave them out
        return f"{key}: {u.kind}" + (f", {u.item['name']}" if u.kind in ("card", "secure note") else "")

    def summary(self, decisions):
        rows = Counter()
        for u in self.by_row.values():
            rows[u.kind] += len(u.sources)
        kinds = Counter(u.kind for u in self.by_row.values())
        return [f"- {k}: {n} item(s) from {rows[k]} source row(s)" for k, n in kinds.items()] + [
            f"- Not in the export folder: {name}" for name in self.absent]

    def decision_row(self, key, reasons, d):
        return [key, self.by_row[key].kind, reasons, d["action"]]

    def review_table(self, review):
        yield "| Record | Kind | Reasons |"
        yield "|---|---|---|"
        for key, why in review.items():
            yield f"| {key} | {self.by_row[key].kind} | {', '.join(why)} |"

    def pick_test_rows(self, todo, count):
        """One of each kind first."""
        first = list({self.by_row[k].kind: k for k in reversed(todo)}.values())[::-1]
        return (first + [k for k in todo if k not in first])[:count]

    def analyze(self):
        review = {k: why for k in self.by_row if (why := self.reasons(k))}
        out = ["# Analysis report", "", f"Items to create: {len(self.by_row)}", "",
               *self.summary({}), "", "## Records to review", "", *self.review_table(review)]
        print("\n".join(out))
        self.report("analysis.md", out)


def main(argv=None):
    sys.stdout.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Dashlane to Bitwarden migration")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--other", action="store_true",
                        help="cards, IDs, personal info and secure notes instead of logins")
    shared.add_argument("--export", type=Path, default=DEFAULT_EXPORT, metavar="DIR",
                        help="folder with the Dashlane CSV files (default: %(default)s)")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("analyze", parents=[shared], help="analyse the CSV")
    d = sub.add_parser("dry-run", parents=[shared], help="build and validate items; never changes the vault")
    d.add_argument("--exact-duplicates", choices=("hold", "import"), default="hold",
                   help="what to do with records already in the vault exactly (default: hold)")
    d.add_argument("--offline", action="store_true", help="skip the vault comparison")
    t = sub.add_parser("test-import", parents=[shared], help="import a few records after confirmation")
    t.add_argument("--count", type=int, choices=range(1, 11), default=3, metavar="1-10")
    sub.add_parser("verify-test", parents=[shared], help="verify the test records")
    sub.add_parser("import", parents=[shared], help="import the remaining records after confirmation")
    sub.add_parser("verify", parents=[shared], help="full reconciliation")
    a = p.parse_args(argv)
    try:
        app = (OtherApp if a.other else LoginApp)(a.export)
        return {"analyze": app.analyze,
                "dry-run": lambda: app.dry_run(a.exact_duplicates, a.offline),
                "test-import": lambda: app.test_import(a.count),
                "verify-test": lambda: app.verify(test_only=True),
                "import": app.import_all, "verify": app.verify}[a.command]() or 0
    except (Stop, SourceError, BitwardenError) as e:
        print(f"STOPPED: {e}", file=sys.stderr)
    except KeyboardInterrupt:
        print("Interrupted. Progress is saved; re-run to resume.", file=sys.stderr)
    except Exception as e:  # never show details: they could contain a credential
        print(f"STOPPED: unexpected {type(e).__name__}.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
