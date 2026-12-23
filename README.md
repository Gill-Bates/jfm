# jfm

Single-container mail platform, in planning. There is no product code and no release yet.

Rules for working in this repository: [AGENTS.md](AGENTS.md)

## Check the repository

Requires [uv](https://docs.astral.sh/uv/), ShellCheck, Node.js, `flock` and `setsid`.

```sh
uv sync --locked
tools/run-limited.sh uv run --no-sync ruff check
shellcheck -x tools/*.sh
```

## License

[Mozilla Public License 2.0](LICENSE). The planned `gillbates-*` libraries are
proprietary and not covered by it.
