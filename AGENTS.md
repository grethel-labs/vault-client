# Working in vault-client

- Keep claims aligned with tested behavior. The integration test is the proof.
- Never log, print or store a credential. Errors carry codes only.
- The image stays without a listening port and without an unlocked state at rest.
- Test accounts are made up at run time; never put a secret in Git.
- A change of the client or Vaultwarden version changes `client.env` and passes the
  integration test.
- Run `uv sync --locked`, `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy` and `uv run pytest`. The pull request title is a Conventional Commit
  (`feat:`, `fix:`, `docs:` ...): squash-merged, it decides the release (see CHANGELOG.md).
