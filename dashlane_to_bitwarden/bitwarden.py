"""Minimal Bitwarden CLI wrapper.

It can only read and create: there is no edit or delete path. Secrets travel by
stdin/stdout pipes, never by argument, and raw CLI output is never shown.
"""
import json
import os
import shutil
import subprocess

from .validator import encode

ALLOWED = {("status",), ("sync",), ("list", "items"), ("create", "item")}
# Only these known-safe phrases may be repeated from the CLI's error output.
SAFE_ERRORS = ("Vault is locked", "You are not logged in", "Rate limit exceeded",
               "ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "ECONNRESET", "Unauthorized")


class BitwardenError(Exception):
    pass


class VaultLocked(BitwardenError):
    pass


class Bitwarden:
    def __init__(self, command=None, timeout=180):
        if command is None:
            exe = shutil.which("bw")
            if not exe:
                raise BitwardenError("The Bitwarden CLI (bw) is not on PATH.")
            command = [exe]
        self.command, self.timeout = list(command), timeout

    def _run(self, *args, stdin="") -> str:
        if args not in ALLOWED:
            raise BitwardenError("Refusing a Bitwarden command outside the allow-list.")
        label = "bw " + " ".join(args)
        try:
            p = subprocess.run([*self.command, *args], input=stdin.encode("ascii"),
                               capture_output=True, timeout=self.timeout,
                               env={**os.environ, "BW_NOINTERACTION": "true"})
        except subprocess.TimeoutExpired:
            raise BitwardenError(f"{label} timed out.") from None
        except OSError:
            raise BitwardenError(f"{label} could not be started.") from None
        if p.returncode:
            err = (p.stderr + p.stdout).decode("utf-8", "replace")
            known = next((s for s in SAFE_ERRORS if s.lower() in err.lower()), None)
            if known in ("Vault is locked", "You are not logged in"):
                raise VaultLocked(known + ".")
            raise BitwardenError(f"{label} failed (exit {p.returncode}"
                                 f"{': ' + known if known else ''}).")
        try:
            return p.stdout.decode("utf-8")
        except UnicodeDecodeError:
            raise BitwardenError(f"{label} returned invalid UTF-8.") from None

    def _json(self, *args, stdin=""):
        try:
            return json.loads(self._run(*args, stdin=stdin))
        except json.JSONDecodeError:
            raise BitwardenError(f"bw {' '.join(args)} returned unreadable output.") from None

    def status(self) -> str:
        return self._json("status").get("status", "unknown")

    def require_unlocked(self):
        s = self.status()
        if s != "unlocked":
            raise VaultLocked(f"Vault is {s}. In this window run bw-unlock (cmd) or "
                              "$env:BW_SESSION = bw unlock --raw (PowerShell), then retry.")

    def sync(self):
        self._run("sync")

    def items(self) -> list[dict]:
        return self._json("list", "items")

    def create(self, item) -> str:
        new_id = self._json("create", "item", stdin=encode(item)).get("id")
        if not new_id:
            raise BitwardenError("bw create item returned no id.")
        return new_id
