<p align="center">
  <img src=".github/img/jfm_black.svg#gh-light-mode-only" width="200" alt="JFM logo">
  <img src=".github/img/jfm_white.svg#gh-dark-mode-only" width="200" alt="JFM logo">
</p>

# jfm

Single-container mail platform under implementation. The initial Unix-socket broker,
internal FastAPI manager and image assembly are present; there is no qualified mailserver release yet.

Rules for working in this repository: [AGENTS.md](AGENTS.md)

## Check the repository

Requires [uv](https://docs.astral.sh/uv/), ShellCheck, Node.js, `flock` and `setsid`.
The following commands require the checked `wheel-artifact/` from the private wheel build.

```sh
uv sync --locked --only-group dev
uv run --no-sync python -B tools/private_wheels.py verify wheel-artifact
uv pip install --python .venv/bin/python --no-deps --require-hashes -r docker/manager-requirements.txt
uv run --no-project --with pip==26.3.1 python -m pip --python .venv/bin/python install --no-deps --no-index --no-compile wheel-artifact/wheels/*.whl
tools/run-limited.sh uv run --no-sync ruff check
uv run --no-sync ruff format --check
tools/run-limited.sh uv run --no-sync pytest -q tests/broker tests/broker_security_contracts tests/build tests/management tests/poc/image
shellcheck -x tools/*.sh docker/rootfs/usr/local/sbin/jfm-start docker/rootfs/usr/local/sbin/jfm-health
```

## Current implementation boundary

Application code lives under `app/`: `app/broker/` is the privileged Unix-socket broker and
`app/manager/` is the unprivileged FastAPI application. Tests, Docker packaging and development tools
stay in their root-level directories. Both processes share the image, not their OS privileges.

The broker validates framed requests and caller UIDs, accepts only closed data
schemas, handles generation files and records operations for replay. Tests exercise
real local Unix sockets and isolated files; supervisor behavior is simulated.
These checks do not establish running-engine adoption or release-image security.

Supervisord starts the broker as root and the manager as `jfm-manager` (UID 10001).
Broker journals, projections and caller staging use the persistent `/var/lib/jfm`
volume. The manager binds only to `127.0.0.1:8080` inside the container; Compose
publishes no manager port. `GET /health/live` reports manager liveness, unknown mail
status and `production_ready: false`. Setup and administration endpoints are unavailable.
The image health command checks mandatory process liveness, not mail delivery.

The image installs manager dependencies from the hash-checked export
`docker/manager-requirements.txt`. After changing runtime dependencies, regenerate it:

```sh
uv export --locked --no-dev --no-emit-project --no-emit-package gillbates-sqlite-toolkit --no-header --no-annotate --output-file docker/manager-requirements.txt
```

CI checks that the export matches `uv.lock`. Manager tests include independent server
startup and graceful shutdown; image assembly, real engine adoption, process permissions
and ARM64 runtime qualification remain separate checks.

## Native manager testing

With the locked dependencies installed, start the manager outside Docker:

```sh
uv run --no-sync python run.py
```

The manager listens on `http://127.0.0.1:8000`; `/health/live` reports its status. Local SQLite state
is kept in `.local/manager/management.sqlite`, separate from the container volume and ignored by Git.
Use `--port`, `--database` or `--log-level` to change the local configuration. This starts only the
manager, not the broker or mail engines. The GUI and administrative routes are not implemented yet.

## Private wheel artifacts

CI builds the pinned proprietary toolkit once per native architecture with `docker/Dockerfile.wheels`.
The `PYTHON_LIBRARIES_TOKEN` Actions secret supplies read access only to that build job. Each artifact
contains checked compiled wheels, the shared checker and a SHA-256 file list. Regression jobs and the
runtime image verify and reuse that artifact; they neither build private source nor receive its token.

For a local image build, supply a checked artifact as the named `wheels` context:

```sh
uv run --no-sync python -B tools/private_wheels.py verify wheel-artifact
docker buildx build --build-context wheels=./wheel-artifact -f docker/Dockerfile --load -t jfm-mail:local .
```

The runtime keeps manager data in the private `/var/lib/jfm/manager` directory. Startup opens the
database through the pinned toolkit and refuses an incompatible schema; shutdown closes the store.

Setup, certificate, DKIM, backup and restore operations without an implementation
are refused. The operation journal currently retains at most 1,000 records per
caller. Pending, accepted and uncertain operations are protected; the oldest completed
records make room at capacity. A journal filled with unresolved operations refuses new
changes. Results are queryable and replayable while retained, not indefinitely after
completed-record eviction. Do not delete unresolved journal files to bypass the limit.

## License

[Mozilla Public License 2.0](LICENSE). The planned `gillbates-*` libraries are
proprietary and not covered by it.
