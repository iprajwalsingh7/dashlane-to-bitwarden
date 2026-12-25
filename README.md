# dashlane-to-bitwarden

Move a Dashlane CSV export into Bitwarden without losing data, then prove it by comparing every
field with what Bitwarden actually stored.

It handles logins, payment cards, IDs, personal info and secure notes. It runs on your computer,
uses the official Bitwarden CLI, and needs nothing beyond Python's standard library.

## Why not use Bitwarden's built-in import?

It works for simple exports, but in the version checked (CLI 2026.11.2):

- **Blank usernames.** Dashlane can leave `username` empty and put the login in `username2`.
  The built-in import only uses `username`, so those entries get no username.
- **Overwritten personal info.** When it combines personal info into one identity, a second email
  or address replaces the first.

This tool handles both. Anything Bitwarden has no field for is kept as a custom field.

## Requirements

- Python 3.10 or newer
- [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`), logged in with `bw login`
- A Dashlane CSV export, unzipped into a folder

If your account is on the EU server, run `bw config server https://vault.bitwarden.eu` before
`bw login`. EU and US accounts are separate.

## Quick start

```
git clone <this repository's URL>
cd dashlane-to-bitwarden
```

Unlock your vault for the current window:

| Shell | Command |
|---|---|
| PowerShell | `$env:BW_SESSION = bw unlock --raw` |
| macOS / Linux | `export BW_SESSION="$(bw unlock --raw)"` |
| Windows cmd | `bw unlock`, then `set "BW_SESSION=<the key it prints>"` |

Then run these in order. The export folder defaults to `Downloads/dashlane-credential-export` in
your home folder; for any other location, add `--export DIR` to every command.

```
python main.py analyze        # look at the CSV only
python main.py dry-run        # build and check every item; the vault is not changed
python main.py test-import    # create 3 entries, after you type a confirmation
python main.py verify-test    # compare them with the source
python main.py import         # create the rest, after you type a confirmation
python main.py verify         # compare everything
```

The migration is finished only when `verify` prints `RESULT: VERIFIED`.

That covers logins. For cards, IDs, personal info and secure notes, run the same commands with
`--other`:

```
python main.py dry-run --other
python main.py test-import --other --count 4
python main.py verify-test --other
python main.py import --other
python main.py verify --other
```

Finally, run `bw lock` and **delete the Dashlane export**. It is unencrypted, and this tool never
deletes it for you.

## What goes where

### Logins

| Dashlane | Bitwarden |
|---|---|
| `title` | Name (the site name if empty) |
| `username` | Username. If empty, `username2`, then `username3` |
| Other logins | Custom fields, such as `Dashlane username2` |
| `password`, `url`, `note` | Password, URI, notes |
| `category` | Custom field |
| `otpUrl` | Authenticator key if it is an `otpauth://` link, otherwise a hidden custom field |

### Everything else (`--other`)

| Dashlane | Bitwarden |
|---|---|
| Payment cards | Card |
| Bank accounts and unknown payment types | Secure note with custom fields |
| Licence, passport, social security | Identity, using the matching number field |
| ID card, tax number | Identity, with the number in a hidden custom field |
| Personal info | One identity; second emails, addresses and so on become custom fields |
| Secure notes | Secure note |

Values are copied exactly, including spaces, line breaks and Unicode. Two are adapted to
Bitwarden's format: card expiry months lose their leading zero (`09` becomes `9`), and the full
name on an ID is split into first, middle and last.

Entries are created without a folder.

## Choosing what to import

`dry-run` writes `reports/decisions.csv` (`reports/other/decisions.csv` with `--other`), listing
the records worth a look. Edit it, then run `dry-run` again:

- `action`: `import`, `hold`, or empty for the default. To decide on a record that isn't listed,
  add a line with its `row`.
- `primary` (logins only): which column becomes the username.

Records that already exist in the vault exactly are not imported again. To import them anyway, use
`dry-run --exact-duplicates import`.

## If it stops partway

Run `import` again. Progress is saved after every entry. If Bitwarden stored an entry but its reply
was lost, the tool finds that entry instead of creating a second one. It stops by itself after three
failures in a row.

Don't edit or delete imported entries until `verify` has passed, or they will be reported as
mismatches.

## Security

- It never edits or deletes vault entries. Only `status`, `sync`, `list items` and `create item`
  are allowed.
- Secrets go to `bw` through stdin, never as command-line arguments.
- Passwords, card numbers and ID numbers are never printed, logged or written to a file.
- Reports do contain entry titles, site names and masked logins. The `reports/` and `state/`
  folders, and all CSV and JSON files, are git-ignored.
- It makes no network requests of its own; only `bw` talks to Bitwarden.

## Limitations

- Dashlane's CSV export does not include passkeys or attachments, so they can't be migrated.
- The credentials file must have these columns: `username`, `username2`, `username3`, `title`,
  `password`, `note`, `url`, `category`, `otpUrl`.
- Bank accounts, passports and tax numbers are tested with made-up data only.

## Development

```
python -m unittest discover -s tests
```

Tests use made-up data and a fake Bitwarden CLI. Never attach a real export to an issue.

Not affiliated with Dashlane or Bitwarden. Released under the [MIT License](LICENSE).
