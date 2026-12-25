# Repository rules

## Scope and sources

- `contracts/`, `reference/` and `.agents/` are local and git-ignored: tracked files and CI never depend on them.
- `jfm` is the working name of the product.
- JFM is built directly and step by step: no prototype stage and no throwaway code.
- Use synthetic domains, accounts and certificates. No real recipients, secrets or live systems.
- English is mandatory for shipped text, identifiers, comments, logs, API errors and documentation.
- Check `.agents/COORDINATOR.md` before editing shared files. Preserve another owner's uncommitted work;
  claims and peer messages do not grant user authorization for commits, releases or policy changes.

## Layout

| Path | Content |
| --- | --- |
| `app/` | Shipped code: privileged broker, unprivileged manager, isolated auth bridge, certificate worker and quarantine storage core |
| `docker/` | Image packaging, bootstrap and native-engine configuration |
| `tests/` | Owning unit and isolated native integration tests |
| `tools/` | Repository tooling; selected helpers may be build inputs but are not runtime application code |

The product is one container, with native engines controlled by Supervisord. Web/API adapters use
the manager's application services; they do not bypass the typed Unix-socket broker for privileged
operations. Keep credentials and private keys out of projections and client-owned staging values.

## Local tests and resources

- Python 3.14 through uv and the locked dependency setup in README/CI. Runtime commands use
  `uv run --no-sync ...`. Dependency changes update `pyproject.toml` and `uv.lock` together;
  creating a commit still requires an explicit user request.
- Run tests and other heavy commands through `tools/run-limited.sh`. CI runs them directly.
- The wrapper limits concurrent runs, priority and, where `systemd-run` works, CPU. It does not
  limit memory and does not cover containers started by the Docker daemon: give every container
  explicit CPU, memory and PID limits.
- One heavy gate at a time; never run two equivalent gates in parallel.
- Run the narrowest checks that cover the change.
- Browser tests (Playwright, including the browser step of `tests/first_testrun/run.sh`) run only at the very
  end, shortly before the implementation is finished and the GUI is complete. Not after each slice or edit.
  Until then report them as not run, never as passed (owner, 2026-12-25).
- A busy wrapper slot is a wait, not permission to bypass the limiter or stop foreign processes.
  Use at most two implementation workers; independent static reviews are read-only.
- Native fixtures record created container/network IDs before starting them and clean only those
  resources. Never remove a planned name after creation failed. Preserve failure and cleanup evidence.
- Never modify live `jfm-mail`, `jfm-state` or `jfm-spool`. A pre-existing signature fixture is
  read-only with `volume-nocopy`; do not update, chown or remove it without explicit authorization.
- Do not alter host networking/sysctls to make a test pass. Check required preconditions before a
  Docker network operation that could change them, and report a failed invariant honestly.

## Checks

```sh
uv run --no-sync ruff check
uv run --no-sync ruff format --check
shellcheck -x tools/*.sh
node --check tools/test-budget.mjs
npm run lint
```

Python design-token tests also execute the repository's Node/Stylelint API, so their runner must
install the locked npm dependencies. Native test scripts have separate ShellCheck/behavior gates;
pytest collection of their directory is not proof that the native scripts ran.

## Schema, state and evidence

- Before 1.0, initialize the current schema directly and reject an incompatible non-empty database
  without conversion or modification. No migration or legacy-projection fallback is introduced.
- Setting intent, file publication, a native observation and effective adoption are different
  states. Do not report success from a write alone or from a fake/simulated adapter result.
- Keep unit, host-Lua, native source-overlay, release-image, architecture and production evidence
  separate. A skipped, failed, stale-source or unexecuted mandatory check is not a pass.
- The isolated quarantine core has its own storage/state tests. Kumo/Rspamd reinjection, attachment
  stripping, GUI, public release authorization and backup integration remain separate contracts.

## Private packages

`gillbates-*` packages come from `Gill-Bates/python-libraries`. The package leads: JFM adapts to
it and adds no local replica, wrapper or shim.

- Declare each package in `pyproject.toml` with its exact release tag under `[tool.uv.sources]`;
  `uv.lock` records the commit. No path or branch sources.
- Declare a package only together with the code that uses it.
- `docker/Dockerfile.wheels` builds each private wheel once per run and architecture; checked artifacts
  are reused by tests and the runtime image through the named `wheels` build context. The runtime
  Dockerfile does not rebuild private packages. Wheels are never committed.
- Resolve exact tags/commits through the lock and use `tools/private_wheels.py` checks plus the
  supplied artifact checker. Keep the certificate client's dependencies in `cert-lib`, separate
  from the manager's import path; the auth bridge and quarantine core add no new runtime dependency.
- No package source, build token or compiler in the runtime image.
- They are proprietary and used in JFM with the copyright holder's permission. They are not covered
  by the MPL-2.0.

## Licensing

JFM is MPL-2.0. A ported file keeps its header and states its origin.
Vendored public assets retain their original notices (IBM Plex, Material Icons and any selected
widget library). Do not replace fonts, remove licenses or edit generated vendor bodies as cleanup.
Local `setup.conf`, data, secret/key material and dependency caches are not source-cleanup targets;
keep operator configuration out of Docker contexts and never commit or disclose credentials.
