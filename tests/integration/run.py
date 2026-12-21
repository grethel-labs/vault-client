"""The image against a real Vaultwarden, run as OpsTend runs it.

Made-up accounts are created in the real web vault (the person's own way), then the
image is started as the idle service of an application and the read as a one-off
container beside it. Usage: python tests/integration/run.py IMAGE [docker|podman]
"""

import base64
import hashlib
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vault_read import Front  # noqa: E402

IMAGE = sys.argv[1]
ENGINE = sys.argv[2] if len(sys.argv) > 2 else "docker"
PEOPLE = ("admin", "opstend", "anna", "ben")
PASSWORDS = {who: "Made-up-" + secrets.token_urlsafe(18) for who in PEOPLE}
API = "http://127.0.0.1:8081"
WEB = "https://localhost:8443"  # the web vault insists on HTTPS; the image's own front gives it
RUN = "vc-" + secrets.token_hex(3)


def engine(*args: str, stdin: str | None = None, check: bool = True) -> str:
    done = subprocess.run(
        [ENGINE, *args], input=stdin, capture_output=True, text=True, check=False, timeout=600
    )
    if check and done.returncode:
        raise SystemExit(f"{ENGINE} {args[0]} failed: {done.stderr[-800:]}")
    return done.stdout.strip()


def email(who: str) -> str:
    return f"{who}@example.org"


def vaultwarden() -> str:
    image = dict(
        line.split("=", 1)
        for line in (ROOT / "client.env").read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )["VAULTWARDEN_IMAGE"]
    engine("network", "create", "--internal", f"{RUN}-app")
    engine("network", "create", f"{RUN}-web")
    engine(
        "run", "-d", "--name", f"{RUN}-vw", "--network", f"{RUN}-web", "-p", "127.0.0.1:8081:80",
        "-v", f"{RUN}-vwdata:/data", "-e", "SIGNUPS_ALLOWED=true", "-e", f"DOMAIN={WEB}",
        "-e", "LOGIN_RATELIMIT_MAX_BURST=200", image,
    )  # fmt: skip
    engine("network", "connect", "--alias", "app", f"{RUN}-app", f"{RUN}-vw")
    wait_alive()
    return image


def wait_alive() -> None:
    for _ in range(60):
        try:
            urllib.request.urlopen(f"{API}/alive", timeout=2)
            return
        except OSError:
            time.sleep(1)
    raise SystemExit("Vaultwarden did not answer")


# -- the web vault -----------------------------------------------------------------------


def dismiss(page: Page, name: str) -> None:
    button = page.get_by_role("button", name=name, exact=True).or_(
        page.get_by_role("link", name=name, exact=True)
    )
    if button.count():
        button.first.click()
        page.wait_for_timeout(1000)


def open_form(page: Page, url: str) -> None:
    """Load a page of the web vault until its e-mail field is there. The engine is still
    setting up the networks just after Vaultwarden starts, and Chromium drops what it is
    loading when the host's interfaces change (net::ERR_NETWORK_CHANGED)."""
    for attempt in range(3):
        try:
            page.goto(url)
            page.locator("input[type=email]").first.wait_for(timeout=20000)
            return
        except PlaywrightError as failed:
            if attempt == 2:
                raise
            print(f"  loading {url} again: {str(failed).splitlines()[0]}", flush=True)
            page.goto("about:blank")


def shown(page: Page, events: list[str]) -> str:
    """What the sign-up page showed; no secret is on it (passwords stay in their fields)."""
    body = page.locator("body").inner_text()[:600]
    return "\n".join([f"at {page.url}", body, *events[-30:]])


def register(page: Page, who: str) -> None:
    events: list[str] = []
    page.on("console", lambda m: events.append(f"console {m.type}: {m.text[:300]}"))
    page.on("requestfailed", lambda q: events.append(f"failed {q.url[:200]}: {q.failure}"))
    page.on("pageerror", lambda e: events.append(f"page error: {str(e)[:300]}"))
    try:
        fill_signup(page, who)
    except Exception:
        print(shown(page, events), file=sys.stderr, flush=True)
        raise


def fill_signup(page: Page, who: str) -> None:
    open_form(page, f"{WEB}/#/signup")
    page.locator("input[type=email]").first.fill(email(who))
    page.locator("input[formcontrolname=name]").fill(who)
    page.get_by_role("button", name="Continue").click()
    boxes = page.locator("input[type=password]")
    boxes.nth(1).wait_for()
    boxes.nth(0).fill(PASSWORDS[who])
    boxes.nth(1).fill(PASSWORDS[who])
    breach = page.get_by_role("checkbox", name=re.compile("breach", re.I))
    if breach.count() and breach.first.is_checked():
        breach.first.uncheck()
    page.get_by_role("button", name=re.compile("Create account", re.I)).click()
    page.wait_for_timeout(6000)


def login(page: Page, who: str) -> None:
    open_form(page, f"{WEB}/#/login")
    page.locator("input[type=email]").first.fill(email(who))
    page.get_by_role("button", name="Continue").click()
    page.locator("input[type=password]").first.fill(PASSWORDS[who])
    page.get_by_role("button", name="Log in", exact=True).click()
    page.wait_for_timeout(6000)
    dismiss(page, "Add it later")
    dismiss(page, "Skip to web app")
    dismiss(page, "Skip")


def create_organisation(page: Page) -> str:
    page.goto(f"{WEB}/#/create-organization")
    page.wait_for_timeout(3000)
    dismiss(page, "Skip")
    page.locator("input[formcontrolname=name]").fill("OpsTend")
    page.locator("input[formcontrolname=billingEmail], input[formcontrolname=email]").first.fill(
        email("admin")
    )
    page.get_by_role("button", name="Submit").click()
    page.wait_for_url(re.compile(r"organizations/[0-9a-f-]{36}"))
    found = re.search(r"organizations/([0-9a-f-]{36})", page.url)
    assert found
    return found[1]


def invite(page: Page, organisation: str) -> None:
    page.goto(f"{WEB}/#/organizations/{organisation}/members")
    page.wait_for_timeout(4000)
    dismiss(page, "Skip")
    page.get_by_role("button", name=re.compile("Invite member", re.I)).first.click()
    page.locator("input[formcontrolname=emails]").fill(
        ", ".join(email(w) for w in PEOPLE if w != "admin")
    )
    page.locator("button[type=submit]").filter(has_text=re.compile("Invite|Save")).first.click()
    page.wait_for_timeout(5000)


def api_key(page: Page) -> tuple[str, str]:
    page.goto(f"{WEB}/#/settings/security/security-keys")
    page.wait_for_timeout(4000)
    dismiss(page, "Skip")
    page.get_by_role("button", name=re.compile("View API key", re.I)).click()
    dialog = page.get_by_role("dialog")
    dialog.locator("input[type=password]").fill(PASSWORDS["opstend"])
    dialog.locator("button[type=submit]").click()
    page.wait_for_timeout(4000)
    said = dialog.inner_text()
    client_id = re.search(r"user\.[0-9a-f-]{36}", said)
    secret = re.search(r"client_secret:\s*([A-Za-z0-9]{20,})", said)
    assert client_id, "no client_id shown"
    assert secret, "no client_secret shown"
    return client_id[0], secret[1]


# -- a person with the client, and raw API for what only the web vault can do -------------


def person(who: str, *commands: list[Any]) -> list[str]:
    said = engine(
        "run", "--rm", "-i", "--network", f"{RUN}-app", "-v", f"{RUN}-{who}:/data",
        "-v", f"{ROOT / 'tests/integration/person.py'}:/person.py:ro",
        "-e", f"WHO={email(who)}", "-e", f"BW_PASSWORD={PASSWORDS[who]}",
        "--entrypoint", "python3", IMAGE, "/person.py",
        stdin=json.dumps(commands),
    )  # fmt: skip
    return list(json.loads(said))


def call(method: str, path: str, token: str = "", body: Any = None, form: Any = None) -> Any:
    headers = {"Bitwarden-Client-Name": "web", "Bitwarden-Client-Version": "2026.10.1",
               "Device-Type": "8", "User-Agent": "integration-test"}  # fmt: skip
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=30) as answer:
        raw = answer.read()
    return json.loads(raw) if raw else {}


def token(who: str) -> str:
    mail, password = email(who), PASSWORDS[who].encode()
    kdf = call("POST", "/identity/accounts/prelogin", body={"email": mail})
    assert kdf["kdf"] == 0, "PBKDF2 expected"
    master = hashlib.pbkdf2_hmac("sha256", password, mail.encode(), kdf["kdfIterations"])
    hashed = base64.b64encode(hashlib.pbkdf2_hmac("sha256", master, password, 1)).decode()
    given = call("POST", "/identity/connect/token", form={
        "grant_type": "password", "username": mail, "password": hashed,
        "scope": "api offline_access", "client_id": "web", "deviceType": "8",
        "deviceIdentifier": str(uuid.uuid4()), "deviceName": "test",
    })  # fmt: skip
    return str(given["access_token"])


def set_role(organisation: str, role: int, readable: list[str]) -> None:
    admin = token("admin")
    users = call("GET", f"/api/organizations/{organisation}/users", admin)["data"]
    member = next(u for u in users if u["email"] == email("opstend"))
    collections = [
        {"id": c, "readOnly": True, "hidePasswords": False, "manage": False} for c in readable
    ]
    call("PUT", f"/api/organizations/{organisation}/users/{member['id']}", admin, body={
        "type": role, "permissions": {}, "collections": [] if role == 1 else collections,
        "groups": [], "accessSecretsManager": False,
    })  # fmt: skip


# -- the run, as OpsTend does it ----------------------------------------------------------

SEALED = ("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
          "--security-opt", "no-new-privileges")  # fmt: skip


def start_idle() -> None:
    engine("run", "-d", "--name", f"{RUN}-client", "--network", f"{RUN}-app", *SEALED,
           "-v", f"{RUN}-data:/data", IMAGE)  # fmt: skip


def listening() -> list[str]:
    tables = engine("exec", f"{RUN}-client", "cat", "/proc/net/tcp", "/proc/net/tcp6")
    # state 0A is LISTEN; Docker's own name server listens on 127.0.0.11
    return [
        line for line in tables.splitlines()
        if line.split()[3:4] == ["0A"] and not line.split()[1].startswith("0B00007F")
    ]  # fmt: skip


def resting_state() -> str:
    said = engine("exec", f"{RUN}-client", "bw", "status")
    return str(json.loads(said[said.index("{") :])["status"])


def read(ask: dict[str, Any]) -> dict[str, Any]:
    """One run with a key of its own, as OpsTend asks; a sealed answer comes back opened."""
    key = AESGCM.generate_key(256)
    said = engine(
        "run", "--rm", "-i", "--network", f"{RUN}-app", *SEALED, "--volumes-from", f"{RUN}-client",
        "--entrypoint", "opstend-vault-read", IMAGE,
        stdin=json.dumps({**ask, "key": base64.b64encode(key).decode()}), check=False,
    )  # fmt: skip
    answer = dict(json.loads(said))
    if "sealed" not in answer:
        return answer
    assert "made-up-" not in said, "a value left the container in the clear"
    token = base64.b64decode(answer["sealed"])
    opened = AESGCM(key).decrypt(token[:12], token[12:], b"opstend-vault-read/1")
    return {"format": answer["format"], "data": json.loads(opened)}


def names(answer: dict[str, Any]) -> list[str]:
    assert "data" in answer, answer
    return sorted(i["username"] for i in answer["data"]["items"])


def step(text: str) -> None:
    print(f"- {text}", flush=True)


def main() -> None:
    vaultwarden()
    with (
        tempfile.TemporaryDirectory() as folder,
        Front("127.0.0.1:8081", Path(folder), 8443),
        sync_playwright() as playwright,
    ):
        browser = playwright.chromium.launch()

        def fresh() -> Page:
            page = browser.new_context(locale="en-US", ignore_https_errors=True).new_page()
            page.set_default_timeout(30000)
            return page

        for who in PEOPLE:
            register(fresh(), who)
        step("four made-up accounts")
        page = fresh()
        login(page, "admin")
        organisation = create_organisation(page)
        invite(page, organisation)
        step("organisation and invitations")
        page = fresh()
        login(page, "opstend")
        client_id, client_secret = api_key(page)
        step("the account's API key")
        browser.close()

    members = json.loads(person("admin", ["list", "org-members", "--organizationid",
                                          organisation])[0])  # fmt: skip
    ids = {m["email"].split("@")[0]: m["id"] for m in members}
    person("admin", *[["confirm", "org-member", ids[w], "--organizationid", organisation]
                      for w in PEOPLE if w != "admin"])  # fmt: skip

    def collection(name: str, *who: str) -> list[Any]:
        users = [{"id": ids[w], "readOnly": w == "opstend", "hidePasswords": False,
                  "manage": False} for w in who]  # fmt: skip
        body = {"organizationId": organisation, "name": name, "groups": [], "users": users}
        return ["create", "org-collection", {"json": body}, "--organizationid", organisation]

    made = person(
        "admin",
        collection("Household", "opstend", "anna", "ben"),
        collection("anna", "opstend", "anna"),
        collection("ben", "ben"),
    )
    household, anna, ben = (json.loads(m)["id"] for m in made)

    def item(name: str, collection_id: str | None) -> list[Any]:
        body: dict[str, Any] = {
            "type": 1, "name": name, "fields": [], "notes": None,
            "login": {"username": name, "password": "made-up-" + secrets.token_hex(8),
                      "uris": [{"uri": "https://www.netflix.com/login", "match": None}]},
        }  # fmt: skip
        if collection_id:
            body |= {"organizationId": organisation, "collectionIds": [collection_id]}
        return ["create", "item", {"json": body}]

    person("admin", item("household-entry", household), item("anna-entry", anna),
           item("ben-entry", ben))  # fmt: skip
    person("ben", item("ben-private", None))
    step("collections and entries")

    start_idle()
    time.sleep(2)
    assert listening() == [], "the idle container listens"
    assert resting_state() == "unauthenticated"
    step("idle: no port, not signed in")

    ask = {"format": 1, "client_id": client_id, "client_secret": client_secret,
           "password": PASSWORDS["opstend"], "organisation": "OpsTend"}  # fmt: skip
    first = read(ask)
    assert names(first) == ["anna-entry", "household-entry"], names(first)
    assert sorted(c["name"] for c in first["data"]["collections"]) == ["Household", "anna"]
    assert first["data"]["organisations"][0]["type"] == 2
    assert resting_state() == "locked"
    assert listening() == []
    step("reads what is shared with it and nothing else; locked afterwards")

    ask["organisation"] = organisation
    entry = json.loads(person("admin", ["list", "items", "--search", "household-entry"])[0])[0]
    entry["login"]["password"] = "made-up-changed"
    person("admin", ["edit", "item", entry["id"], {"json": entry}])
    second = read(ask)
    passwords = {i["username"]: i["password"] for i in second["data"]["items"]}
    assert passwords["household-entry"] == "made-up-changed"
    step("a changed password arrives")

    set_role(organisation, 1, [])
    assert read(ask)["data"]["items"] == [], "entries left although the role is admin"
    set_role(organisation, 2, [household, anna])
    assert names(read(ask)) == ["anna-entry", "household-entry"]
    step("no entry leaves a role that sees more than shared")

    assert read({**ask, "password": "made-up wrong"}) == {"format": 1, "error": "wrong_password"}
    engine("rm", "-f", f"{RUN}-client")
    engine("volume", "rm", f"{RUN}-data")
    start_idle()
    wrong = read({**ask, "client_secret": "madeUpWrongSecret"})
    assert wrong == {"format": 1, "error": "sign_in_failed"}, wrong
    assert names(read(ask)) == ["anna-entry", "household-entry"]
    step("wrong password and wrong secret are told apart")

    engine("stop", f"{RUN}-vw")
    away = read(ask)
    assert away == {"format": 1, "error": "unreachable"}, away
    assert resting_state() == "locked"
    step("Vaultwarden away: unreachable, nothing answered from before")

    logs = engine("logs", f"{RUN}-client")
    for secret in (client_secret, *PASSWORDS.values()):
        assert secret not in logs
    step("nothing in the log")


def cleanup() -> None:
    for name in (f"{RUN}-client", f"{RUN}-vw"):
        engine("rm", "-f", name, check=False)
    for who in (*PEOPLE, "data", "vwdata"):
        engine("volume", "rm", "-f", f"{RUN}-{who}", check=False)
    for net in (f"{RUN}-app", f"{RUN}-web"):
        engine("network", "rm", net, check=False)


if __name__ == "__main__":
    try:
        main()
    finally:
        cleanup()
    print("passed")
