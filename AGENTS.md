# Repository rules

## Scope and sources

- `contracts/`, `reference/` and `.agents/` are local and git-ignored: tracked files and CI never depend on them.
- `jfm` is the working name of the product.
- No product code or PoC image before the user released that step.
- Use synthetic domains, accounts and certificates. No real recipients, secrets or live systems.

## Layout

| Path | Content |
| --- | --- |
| `tools/` | Repository tooling, not shipped |

## Local tests and resources

- Python 3.14 through uv: `uv sync --locked`, then `uv run --no-sync ...`. Change dependencies
  in `pyproject.toml` and commit `uv.lock` with them.
- Run tests and other heavy commands through `tools/run-limited.sh`. CI runs them directly.
- The wrapper limits concurrent runs, priority and, where `systemd-run` works, CPU. It does not
  limit memory and does not cover containers started by the Docker daemon: give every container
  explicit CPU, memory and PID limits.
- One heavy gate at a time; never run two equivalent gates in parallel.
- Run the narrowest checks that cover the change.

## Checks

```sh
uv run --no-sync ruff check
uv run --no-sync ruff format --check
shellcheck -x tools/*.sh
node --check tools/test-budget.mjs
```

## Private packages

`gillbates-*` packages come from `Gill-Bates/python-libraries`. The package leads: JFM adapts to
it and adds no local replica, wrapper or shim.

- Declare each package in `pyproject.toml` with its exact release tag under `[tool.uv.sources]`;
  `uv.lock` records the commit. No path or branch sources.
- Declare a package only together with the code that uses it.
- Image builds compile each wheel once per run and architecture and install those wheels. Wheels
  are never committed.
- No package source, build token or compiler in the runtime image.
- They are proprietary, and their license does not cover JFM yet: ship no image that contains them
  before the copyright holder has permitted it.

## Licensing

JFM is MPL-2.0. A ported file keeps its header and states its origin.
