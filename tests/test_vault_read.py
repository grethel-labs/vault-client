"""The run, against a stand-in for Bitwarden's client. Every value here is made up."""

import base64
import json
import os
import socket
import ssl
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import vault_read

ORG = "11111111-1111-1111-1111-111111111111"
USER = "33333333-3333-3333-3333-333333333333"
ASK = {
    "format": 1,
    "client_id": f"user.{USER}",
    "client_secret": "madeUpClientSecret",
    "password": "made-up master password",
    "organisation": "OpsTend",
    "key": base64.b64encode(bytes(range(32))).decode(),
}


def unsealed(said: dict[str, Any]) -> dict[str, Any]:
    """The answer as OpsTend sees it: a sealed one opened with the key it gave."""
    if "sealed" not in said:
        return said
    token = base64.b64decode(said["sealed"])
    opened = AESGCM(bytes(range(32))).decrypt(token[:12], token[12:], b"opstend-vault-read/1")
    return {"format": said["format"], "data": json.loads(opened)}


FAKE = """#!{python}
import json, os, sys
from pathlib import Path
from typing import Any

home = Path(os.environ["FAKE_BW"])
state = json.loads((home / "state.json").read_text())
args = sys.argv[1:]
proxies = [k for k in os.environ if k.lower().endswith("_proxy")]
with (home / "calls.jsonl").open("a") as log:
    log.write(json.dumps({{"args": args, "proxies": proxies}}) + "\\n")


def save():
    (home / "state.json").write_text(json.dumps(state))


def fail(text):
    sys.stderr.write(text)
    sys.exit(1)


command = " ".join(args[:2])
if command in state.get("fail", {{}}):
    fail(state["fail"][command])
if args[0] == "status":
    print(json.dumps({{"userId": state.get("user")}}))
elif command == "login --check":
    if not state.get("user"):
        fail("You are not logged in.")
elif command == "login --apikey":
    state["user"] = os.environ["BW_CLIENTID"].removeprefix("user.")
    save()
elif args[0] == "logout":
    state["user"] = None
    save()
elif args[0] == "unlock":
    print("made-up-session")
elif args[0] == "list":
    if args[1] in ("items", "collections", "organizations"):
        print(json.dumps(state[args[1]]))
elif args[0] in ("config", "sync", "lock"):
    pass
else:
    fail("unknown")
"""


def login(number: int, **more: object) -> dict[str, object]:
    return {
        "id": f"i{number}",
        "type": 1,
        "organizationId": ORG,
        "collectionIds": ["c1"],
        "revisionDate": "2026-12-21T05:00:00Z",
        "login": {
            "username": "made-up-user",
            "password": "made-up-pass",
            "totp": None,
            "uris": [
                {"uri": "https://netflix.com", "match": None},
                {"uri": "https://never.example", "match": 5},
            ],
        },
        "fields": [{"name": "opstend", "value": "netflix", "type": 0}],
        **more,
    }


@pytest.fixture
def bw(tmp_path, monkeypatch):
    fake = tmp_path / "bin" / "bw"
    fake.parent.mkdir()
    fake.write_text(FAKE.format(python=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    state = {
        "user": None,
        "organizations": [{"id": ORG, "name": "OpsTend", "type": 2, "status": 2}],
        "collections": [
            {"id": "c1", "name": "Household", "organizationId": ORG},
            {"id": "c2", "name": "elsewhere", "organizationId": "other"},
        ],
        "items": [login(1)],
    }
    (tmp_path / "state.json").write_text(json.dumps(state))
    (tmp_path / "calls.jsonl").write_text("")
    monkeypatch.setenv("FAKE_BW", str(tmp_path))
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("HTTPS_PROXY", "http://egress:3128")
    monkeypatch.setenv("http_proxy", "http://egress:3128")
    monkeypatch.setattr(vault_read, "PORT", 0)

    class Stand:
        def change(self, **more: object) -> None:
            now = json.loads((tmp_path / "state.json").read_text())
            (tmp_path / "state.json").write_text(json.dumps({**now, **more}))

        def calls(self) -> list[str]:
            lines = (tmp_path / "calls.jsonl").read_text().splitlines()
            return [" ".join(json.loads(x)["args"]) for x in lines]

        def proxies(self) -> list[str]:
            lines = (tmp_path / "calls.jsonl").read_text().splitlines()
            return [p for x in lines for p in json.loads(x)["proxies"]]

    return Stand()


def test_signs_in_unlocks_reads_and_locks(bw):
    got = unsealed(vault_read.answer(json.dumps(ASK)))
    data = got["data"]
    assert data["organisations"] == [{"id": ORG, "name": "OpsTend", "type": 2, "status": 2}]
    assert data["collections"] == [{"id": "c1", "name": "Household", "organizationId": ORG}]
    assert data["items"] == [
        {
            "id": "i1",
            "organizationId": ORG,
            "collectionIds": ["c1"],
            "uris": ["https://netflix.com"],
            "username": "made-up-user",
            "password": "made-up-pass",
            "totp": None,
            "fields": [{"name": "opstend", "value": "netflix"}],
            "revisionDate": "2026-12-21T05:00:00Z",
        }
    ]
    calls = bw.calls()
    assert calls.index("login --apikey") < calls.index("sync") < calls.index("lock")
    assert f"list items --organizationid {ORG}" in calls
    assert not any(ASK["password"] in c or ASK["client_secret"] in c for c in calls)
    assert bw.proxies() == []


def test_signs_in_only_once(bw):
    vault_read.answer(json.dumps(ASK))
    vault_read.answer(json.dumps(ASK))
    assert bw.calls().count("login --apikey") == 1


def test_another_account_signs_the_old_one_out(bw):
    bw.change(user="somebody-else")
    vault_read.answer(json.dumps(ASK))
    calls = bw.calls()
    assert calls.index("logout") < calls.index("login --apikey")


@pytest.mark.parametrize(("role", "status"), [(0, 2), (1, 2), (4, 2), (2, 1)])
def test_no_entry_leaves_when_the_account_may_see_more_than_shared(bw, role, status):
    bw.change(organizations=[{"id": ORG, "name": "OpsTend", "type": role, "status": status}])
    data = unsealed(vault_read.answer(json.dumps(ASK)))["data"]
    assert data["items"] == []
    assert not any(c.startswith("list items") for c in bw.calls())


def test_the_organisation_by_id_counts_over_its_name(bw):
    bw.change(
        organizations=[
            {"id": "other", "name": ORG, "type": 2, "status": 2},
            {"id": ORG, "name": "renamed", "type": 2, "status": 2},
        ]
    )
    vault_read.answer(json.dumps({**ASK, "organisation": ORG}))
    assert f"list items --organizationid {ORG}" in bw.calls()


@pytest.mark.parametrize(
    ("command", "said", "code"),
    [
        ("login --apikey", "client_id or client_secret is incorrect. Try again.", "sign_in_failed"),
        ("login --apikey", "Incorrect client_secret", "sign_in_failed"),
        ("login --apikey", "Too many login requests", "rate_limited"),
        ("login --apikey", "connect ECONNREFUSED 127.0.0.1:8443", "unreachable"),
        ("unlock --passwordenv", "Invalid master password.", "wrong_password"),
        ("unlock --passwordenv", "Cryptography error, The decryption operation failed",
         "wrong_password"),
        ("sync", "Syncing failed: made-up detail", "unreachable"),
    ],
)  # fmt: skip
def test_a_failure_says_only_its_code(bw, command, said, code):
    bw.change(fail={command: said})
    assert vault_read.answer(json.dumps(ASK)) == {"format": 1, "error": code}


def test_a_session_the_server_ended_is_signed_in_again_once(bw, monkeypatch):
    bw.change(user=USER, fail={"sync": "Unauthorized"})
    original = vault_read.Client.run
    seen: list[bool] = []

    def run(self, *args):
        if args == ("sync",) and not seen:
            seen.append(True)
            bw.change(user=None)
        elif args == ("sync",):
            bw.change(fail={})
        return original(self, *args)

    monkeypatch.setattr(vault_read.Client, "run", run)
    assert "sealed" in vault_read.answer(json.dumps(ASK))
    assert bw.calls().count("login --apikey") == 1


@pytest.mark.parametrize("asked", ["", "made-up", "[]", '{"format": 2}', '{"format": 1}'])
def test_a_question_that_is_not_as_agreed(bw, asked):
    assert vault_read.answer(asked) == {"format": 1, "error": "unreachable"}
    assert bw.calls() == []


def test_run_as_a_program_prints_one_line_and_nothing_else(bw, tmp_path):
    done = subprocess.run(
        [sys.executable, "-I", vault_read.__file__],
        input=json.dumps(ASK),
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "VAULT_PORT": "0"},
        timeout=60,
    )
    assert done.returncode == 0
    assert done.stderr == ""
    assert json.loads(done.stdout)["format"] == 1


def test_the_front_turns_tls_on_localhost_into_plain_http(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as server:

        def echo() -> None:
            conn, _ = server.accept()
            with conn:
                conn.sendall(conn.recv(100).upper())

        threading.Thread(target=echo, daemon=True).start()
        with vault_read.Front(f"127.0.0.1:{server.getsockname()[1]}", tmp_path, 0) as front:
            context = ssl.create_default_context(cafile=str(front.certificate))
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            with (
                socket.create_connection(("127.0.0.1", front.port), timeout=10) as raw,
                context.wrap_socket(raw, server_hostname="localhost") as tls,
            ):
                tls.sendall(b"hello")
                assert tls.recv(100) == b"HELLO"
    assert Path(front.certificate).exists()


def test_the_answer_leaves_only_sealed(bw):
    first = vault_read.answer(json.dumps(ASK))
    assert sorted(first) == ["format", "sealed"]
    line = json.dumps(first)
    assert not any(v in line for v in ("made-up-user", "made-up-pass", "Household", "OpsTend"))
    assert vault_read.answer(json.dumps(ASK))["sealed"] != first["sealed"]


@pytest.mark.parametrize("key", [None, "", "not base64!", base64.b64encode(b"short").decode(), 7])
def test_nothing_is_read_without_a_key_to_seal_it(bw, key):
    asked = {k: v for k, v in ASK.items() if k != "key"} | ({} if key is None else {"key": key})
    assert vault_read.answer(json.dumps(asked)) == {"format": 1, "error": "unreachable"}
    assert bw.calls() == []
