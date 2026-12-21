#!/usr/local/bin/python3 -I
"""One run of Bitwarden's command-line client for OpsTend, and the idle wait between runs.

`opstend-vault-read idle` waits and does nothing else: it listens on no port and holds no
session. Without an argument it is one read. It gets on standard input::

    {"format": 1, "client_id": …, "client_secret": …, "password": …, "organisation": …,
     "key": …}

(`organisation` is its id or its name; `key` is 32 bytes in base64, fresh for this run)
and prints one line, either::

    {"format": 1, "sealed": "…"}
    {"format": 1, "error": "sign_in_failed" | "wrong_password" | "rate_limited" | "unreachable"}

It signs in only when it is not signed in, unlocks, synchronises, reads and locks again.
Entries are given out only when the account is a confirmed plain member (role "user") of
that organisation, because any other role sees more than what was shared with it.

`sealed` is base64 of a 12 byte nonce and the AES-256-GCM ciphertext (associated data
`opstend-vault-read/1`) of `{"organisations": [...], "collections": [...], "items": [...]}`.
Standard output may be written down by whatever runs the container, so no value leaves
this process in the clear; without a usable key nothing is read at all.

Nothing is logged: everything the client says may name or hold a credential.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

USER_ROLE = 2
CONFIRMED = 2
PORT = int(os.environ.get("VAULT_PORT", "8443"))  # the client keeps the address it signed in at
SERVER = os.environ.get("VAULT_SERVER", "app:80")
STEP_TIMEOUT = 30
SEALED_AS = b"opstend-vault-read/1"

# What the client or Vaultwarden say, in lower case, and what it means.
MEANINGS = (
    ("rate_limited", ("too many", "429")),
    ("wrong_password", ("master password", "decryption operation failed", "cryptography error")),
    ("sign_in_failed", ("client_secret", "client_id", "invalid_client", "invalid_grant")),
)


class RunFailedError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def meaning(said: str) -> str:
    said = said.lower()
    return next((c for c, words in MEANINGS if any(w in said for w in words)), "unreachable")


class Front:
    """TLS on localhost in this container's own network, plain HTTP to Vaultwarden: the
    client refuses anything but HTTPS, and Vaultwarden speaks HTTP inside its network."""

    def __init__(self, server: str, folder: Path, port: int) -> None:
        host, _, number = server.rpartition(":")
        self._to = (host, int(number))
        self.certificate = folder / "front.pem"
        self._key = folder / "front.key"
        self.port = port
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> Self:
        openssl = shutil.which("openssl")
        if openssl is None:
            raise RunFailedError("unreachable")
        subprocess.run(  # noqa: S603 - fixed arguments
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-days", "1", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
             "-keyout", str(self._key), "-out", str(self.certificate)],
            check=True, capture_output=True, timeout=STEP_TIMEOUT,
        )  # fmt: skip
        self._thread.start()
        if not self._ready.wait(10):
            raise RunFailedError("unreachable")
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        if self._loop is not None and self._stop is not None:
            self._loop.call_soon_threadsafe(self._stop.set)
        self._thread.join(5)

    def _serve(self) -> None:
        asyncio.run(self._run())

    async def _run(self) -> None:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.certificate, self._key)
        server = await asyncio.start_server(self._handle, "127.0.0.1", self.port, ssl=context)
        self.port = server.sockets[0].getsockname()[1]
        self._loop, self._stop = asyncio.get_running_loop(), asyncio.Event()
        self._ready.set()
        async with server:
            await self._stop.wait()
            server.close_clients()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            up_reader, up_writer = await asyncio.open_connection(*self._to)
        except OSError:
            writer.close()
            return
        await asyncio.gather(
            _pass(reader, up_writer), _pass(up_reader, writer), return_exceptions=True
        )


async def _pass(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


class Client:
    """`bw`, with what one run gives it in its environment and never as an argument."""

    def __init__(self, env: dict[str, str]) -> None:
        self.env = env

    def run(self, *args: str) -> str:
        """What the command printed. Raises `RunFailedError`."""
        try:
            done = subprocess.run(  # noqa: S603 - arguments are fixed words and ids
                ["bw", *args],  # noqa: S607 - from PATH, the image's own
                env=self.env,
                check=False,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=STEP_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RunFailedError("unreachable") from None
        if done.returncode:
            raise RunFailedError(meaning(done.stderr + done.stdout))
        return done.stdout.strip()

    def signed_in(self) -> bool:
        try:
            self.run("login", "--check")
        except RunFailedError:
            return False
        return True

    def listed(self, *args: str) -> list[dict[str, Any]]:
        found = json.loads(self.run("list", *args))
        if not isinstance(found, list):
            raise RunFailedError("unreachable")
        return found


def sign_in(client: Client, server: str, account: str) -> None:
    """Signed in as `account`, with at most one new sign-in."""
    if client.signed_in():
        if json.loads(client.run("status")).get("userId") == account:
            return
        client.run("logout")
    client.run("config", "server", server)
    client.run("login", "--apikey")


def read(client: Client, server: str, account: str, organisation: str) -> dict[str, Any]:
    sign_in(client, server, account)
    client.env["BW_SESSION"] = client.run("unlock", "--passwordenv", "BW_PASSWORD", "--raw")
    try:
        try:
            client.run("sync")
        except RunFailedError:
            if client.signed_in():
                raise
            # The server ended the session: the client signed itself out.
            del client.env["BW_SESSION"]
            sign_in(client, server, account)
            client.env["BW_SESSION"] = client.run("unlock", "--passwordenv", "BW_PASSWORD", "--raw")
            client.run("sync")
        return gather(client, organisation)
    finally:
        if "BW_SESSION" in client.env:
            client.run("lock")


def gather(client: Client, organisation: str) -> dict[str, Any]:
    organisations = [
        {"id": o["id"], "name": o["name"], "type": o["type"], "status": o["status"]}
        for o in client.listed("organizations")
    ]
    ours = [o for o in organisations if o["id"] == organisation]
    if not ours:
        named = [o for o in organisations if o["name"] == organisation]
        ours = [o for o in named if o["status"] == CONFIRMED] or named
    collections: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []
    if len(ours) == 1 and ours[0]["type"] == USER_ROLE and ours[0]["status"] == CONFIRMED:
        wanted = ours[0]["id"]
        collections = [
            {"id": c["id"], "name": c["name"], "organizationId": c["organizationId"]}
            for c in client.listed("collections")
            if c.get("organizationId") == wanted and c.get("id")
        ]
        items = [
            entry(i)
            for i in client.listed("items", "--organizationid", wanted)
            if i.get("organizationId") == wanted and i.get("type") in (1, 2)
        ]
    return {"organisations": organisations, "collections": collections, "items": items}


def entry(item: dict[str, Any]) -> dict[str, Any]:
    """A login or a note, as OpsTend takes it. An address set to "never match" is left out."""
    login = item.get("login") or {}
    return {
        "id": item["id"],
        "organizationId": item["organizationId"],
        "collectionIds": item.get("collectionIds") or [],
        "uris": [u["uri"] for u in login.get("uris") or [] if u.get("uri") and u.get("match") != 5],
        "username": login.get("username"),
        "password": login.get("password"),
        "totp": login.get("totp"),
        "fields": [
            {"name": f["name"], "value": f.get("value")}
            for f in item.get("fields") or []
            if f.get("name") and f.get("type") in (0, 1, 2)
        ],
        "revisionDate": item.get("revisionDate"),
    }


def sealing(key: str) -> AESGCM:
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32:
        raise RunFailedError("unreachable")
    return AESGCM(raw)


def seal(cipher: AESGCM, data: dict[str, Any]) -> str:
    nonce = os.urandom(12)
    sealed = cipher.encrypt(nonce, json.dumps(data).encode(), SEALED_AS)
    return base64.b64encode(nonce + sealed).decode()


def answer(asked: str) -> dict[str, Any]:
    try:
        doc = json.loads(asked)
        if doc["format"] != 1:
            raise RunFailedError("unreachable")
        client_id, organisation = str(doc["client_id"]), str(doc["organisation"])
        cipher = sealing(doc["key"])
        secrets = {
            "BW_CLIENTID": client_id,
            "BW_CLIENTSECRET": str(doc["client_secret"]),
            "BW_PASSWORD": str(doc["password"]),
        }
        # The way out of an application may be a proxy; Vaultwarden is beside us.
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        with (
            tempfile.TemporaryDirectory() as folder,
            Front(SERVER, Path(folder), PORT) as front,
        ):
            env |= secrets | {
                "NODE_EXTRA_CA_CERTS": str(front.certificate),
                "BW_NOINTERACTION": "true",
            }
            server = f"https://localhost:{front.port}"
            account = client_id.removeprefix("user.")
            data = read(Client(env), server, account, organisation)
            return {"format": 1, "sealed": seal(cipher, data)}
    except RunFailedError as failed:
        return {"format": 1, "error": failed.code}
    except Exception:  # whatever it says may hold a value
        return {"format": 1, "error": "unreachable"}


def idle() -> None:
    """Wait to be stopped. The runs happen in containers of their own beside this one."""
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: sys.exit(0))
    while True:
        signal.pause()


def main(args: list[str]) -> int:
    if args == ["idle"]:
        idle()
    if args == ["--version"]:
        print(f"vault-client {os.environ.get('VAULT_CLIENT_VERSION', '0.0.0')}")
        return 0
    if args:
        return 2
    said = answer(sys.stdin.read())
    print(json.dumps(said))
    return 0 if "sealed" in said else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
