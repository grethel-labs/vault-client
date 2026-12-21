# vault-client

Bitwarden's command-line client as one short, sealed run, so that
[OpsTend](https://github.com/grethel-labs/opstend) can read the subscription credentials
a household shares with it in [Vaultwarden](https://github.com/dani-garcia/vaultwarden).

No server, no open port, nothing stays unlocked: each read starts a container of this
image beside Vaultwarden, which signs in (only when it is not signed in), unlocks,
synchronises, reads, locks and ends.

## How it runs

The image has two uses:

| Command | What it does |
| --- | --- |
| `opstend-vault-read idle` (default) | Waits. Listens on nothing, holds no session. It owns the data volume. |
| `opstend-vault-read` | One read: a JSON question on standard input, one JSON line on standard output. |

Question:

```json
{"format": 1, "client_id": "user.…", "client_secret": "…", "password": "…",
 "organisation": "id or name", "key": "base64 of 32 bytes, fresh for this run"}
```

Answer: `{"format": 1, "sealed": "…"}` or
`{"format": 1, "error": "sign_in_failed" | "wrong_password" | "rate_limited" | "unreachable"}`.

Whatever runs a container may write its standard output down (journald, log files), so
the answer is never there in the clear: `sealed` is base64 of a 12 byte nonce and the
AES-256-GCM ciphertext, with the associated data `opstend-vault-read/1`, of
`{"organisations": …, "collections": …, "items": …}` under the caller's key. Without a
usable key nothing is read.

The read container needs the data volume of the idle one and Vaultwarden on its network
(`VAULT_SERVER`, default `app:80`, plain HTTP). The client refuses HTTP, so the run puts
TLS in front of it on `localhost`, inside its own network only.

## What it gives out, and what it keeps

- Entries leave only when the account is a **confirmed plain member** (role *User*) of the
  organisation asked for. Owners, admins and managers see more than what was shared with
  them; for such an account the answer has no entries.
- It never writes to the vault. Give the account *Can view* on the collections.
- The volume holds the client's data, including the API key's secret in the clear, never
  the master password. Do not back it up; a new volume signs in again.
- Nothing is logged. Errors are codes, not the client's own words.

## The client in the image

Bitwarden CLI, the GPL build (`bw-oss`), unchanged, version and SHA-256 fixed in
[client.env](client.env). It is licensed under the GNU GPL version 3
([LICENSE_GPL.txt](LICENSE_GPL.txt), also in the image under
`/usr/share/doc/vault-client/`). Its source is the tag `cli-v<version>` of
[bitwarden/clients](https://github.com/bitwarden/clients), and every release here attaches
the source archive of that tag. The code of this repository is Apache-2.0
([NOTICE](NOTICE)). This project is not affiliated with Bitwarden.

`client.env` also names the Vaultwarden release the client is tested with. An update of
either is tested against the other in CI before it is released.

## Development

```sh
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
./build.sh -t vault-client:ci
uv run playwright install --with-deps chromium
uv run python tests/integration/run.py vault-client:ci   # ENGINE as second argument
```

The integration test starts a real Vaultwarden, makes up accounts in its web vault, and
runs the image the way OpsTend does.
