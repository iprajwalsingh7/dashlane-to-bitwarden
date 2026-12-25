"""Read the Dashlane credentials CSV without altering a single value."""
import csv
import hashlib
import io
from dataclasses import dataclass
from pathlib import Path

COLUMNS = ("username", "username2", "username3", "title", "password",
           "note", "url", "category", "otpUrl")


class SourceError(Exception):
    pass


@dataclass(frozen=True)
class Record:
    row: int  # spreadsheet row: the header is row 1, the first record is row 2
    username: str
    username2: str
    username3: str
    title: str
    password: str
    note: str
    url: str
    category: str
    otpUrl: str

    def __repr__(self):  # keeps credentials out of tracebacks and test output
        return f"<Record row={self.row}>"


def read_table(raw: bytes) -> tuple[list[str], list[tuple[int, list[str]]]]:
    """Return the header and (spreadsheet row, values) pairs, with every value untouched."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SourceError("The CSV is not valid UTF-8.") from None
    # newline="" keeps line breaks inside quoted fields exactly as exported.
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    rows = []
    try:
        header = next(reader, None)
        if not header or len(set(header)) != len(header):
            raise SourceError("The CSV header is missing or repeats a column.")
        for row, values in enumerate(reader, start=2):
            if len(values) != len(header):
                raise SourceError(f"Row {row} has {len(values)} columns, expected {len(header)}.")
            rows.append((row, values))
    except csv.Error:
        raise SourceError(f"Malformed CSV near row {len(rows) + 2}.") from None
    return header, rows


def parse_bytes(raw: bytes) -> list[Record]:
    header, rows = read_table(raw)
    if tuple(header) != COLUMNS:
        raise SourceError(f"Unexpected CSV header; expected {', '.join(COLUMNS)}.")
    return [Record(row, *values) for row, values in rows]


def load(path) -> tuple[list[Record], str]:
    """Return the records and a SHA-256 of the file, used to detect changes."""
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        raise SourceError(f"Cannot read {path}: {e.strerror}") from None
    return parse_bytes(raw), hashlib.sha256(raw).hexdigest()
