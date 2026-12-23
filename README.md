# jfm

Single-container mail platform under implementation. The initial Unix-socket broker
and image assembly are present; there is no qualified mailserver release yet.

Rules for working in this repository: [AGENTS.md](AGENTS.md)

## Check the repository

Requires [uv](https://docs.astral.sh/uv/), ShellCheck, Node.js, `flock` and `setsid`.

```sh
uv sync --locked
tools/run-limited.sh uv run --no-sync ruff check
uv run --no-sync ruff format --check
tools/run-limited.sh uv run --no-sync pytest -q tests/broker tests/broker_security_contracts
shellcheck -x tools/*.sh
```

## Current implementation boundary

The broker validates framed requests and caller UIDs, accepts only closed data
schemas, handles generation files and records operations for replay. Tests exercise
real local Unix sockets and isolated files; supervisor behavior is simulated.
These checks do not establish running-engine adoption or release-image security.

Setup, certificate, DKIM, backup and restore operations without an implementation
are refused. The operation journal currently retains at most 1,000 records per
caller; a full journal refuses new changes rather than deleting idempotency or
recovery evidence. Existing results remain queryable and replayable. A safe retention
and reclamation contract is still needed before long-running production use; do not
delete journal files to bypass this limit.

## License

[Mozilla Public License 2.0](LICENSE). The planned `gillbates-*` libraries are
proprietary and not covered by it.
