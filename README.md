<p align="center">
  <img src=".github/img/jfm_black.svg#gh-light-mode-only" width="200" alt="JFM logo">
  <img src=".github/img/jfm_white.svg#gh-dark-mode-only" width="200" alt="JFM logo">
</p>

# jfm

Single-container mail platform under implementation. The initial Unix-socket broker,
internal FastAPI manager and image assembly are present; there is no qualified mailserver release yet.

Rules for working in this repository: [AGENTS.md](AGENTS.md)

## Check the repository

Requires [uv](https://docs.astral.sh/uv/), ShellCheck, Node.js, npm, OpenSSL, `flock` and `setsid`.
The following commands require the checked `wheel-artifact/` from the private wheel build.

```sh
uv sync --locked --only-group dev --no-install-package gillbates-acme-client
uv run --no-sync python -B tools/private_wheels.py verify wheel-artifact
uv pip install --python .venv/bin/python --no-deps --require-hashes -r docker/manager-requirements.txt
uv run --no-project --with pip==26.3.1 python -m pip --python .venv/bin/python install --no-deps --no-index --no-compile wheel-artifact/wheels/*.whl
tools/run-limited.sh uv run --no-sync ruff check
uv run --no-sync ruff format --check
tools/run-limited.sh uv run --no-sync pytest -q tests/broker tests/broker_security_contracts tests/build tests/management tests/certificates tests/poc/image
shellcheck -x tools/*.sh docker/rootfs/usr/local/sbin/jfm-start docker/rootfs/usr/local/sbin/jfm-health docker/rootfs/usr/local/sbin/jfm-rspamd
```

GUI lint and browser tests (Chromium; `JFM_BROWSERS=chromium,firefox` adds Firefox):

```sh
npm ci
npx playwright install chromium
npm run lint
tools/run-limited.sh npm run test:browser
```

## Current implementation boundary

Application code lives under `app/`: `app/broker/` is the privileged Unix-socket broker and
`app/manager/` is the unprivileged FastAPI application, which holds the administrator accounts and
sessions behind the [administrator API](#administrator-access). Tests, Docker packaging and development tools
stay in their root-level directories. Both processes share the image, not their OS privileges.

The broker validates framed requests and caller UIDs, accepts only closed data
schemas, handles generation files and records operations for replay. Tests exercise
real local Unix sockets and isolated files; supervisor behavior is simulated.
These checks do not establish running-engine adoption or release-image security.

Supervisord starts the broker as root and the manager as `jfm-manager` (UID 10001).
Broker journals, projections and caller staging use the persistent `/var/lib/jfm`
[data directory](#data-directory). The manager serves plain HTTP on container port 8080, which Compose publishes to host
loopback for your [reverse proxy](#reverse-proxy). `GET /health/live` reports manager liveness, unknown mail
status and `production_ready: false`. The setup wizard is available at `/wizard`.
Run the container in a Docker bridge network with IPv6 enabled, as `docker/compose.yaml` does (Docker
Engine 27 or later assigns the internal IPv6 range itself). In a network without IPv6, Docker hands
IPv6 clients over with its own gateway address, so block lists, SPF and login limits judge the wrong
sender. Your own external network needs `enable_ipv6` too. Host networking is not supported: the
internal services would share the host's loopback, and Docker refuses the required port setting there.
The image health command checks mandatory process liveness and needs an answer from the web backend
and the local resolver. It does not check mail delivery.

The container runs its own validating DNS resolver (Unbound) on loopback for mail filtering and
delivery. It resolves directly from the DNS root, so outbound UDP and TCP port 53 to arbitrary
servers must be allowed; host and public resolvers are not used. DNSSEC trust anchors are updated
with the image.

### Data directory

`docker/compose.yaml` mounts `./data` of the repository as `/var/lib/jfm`, so databases, mail and
keys are visible on the host. The SMTP spool stays in the `jfm-spool` volume. `data/` is ignored by
Git and is not part of the image.

| Path below `./data/` | Content | Owner in the container |
| --- | --- | --- |
| `manager/` | Management database | `jfm-manager` (10001) |
| `metrics/` | Time-series databases (not written yet) | root |
| `geolite2/` | GeoLite2 databases (not downloaded yet) | root |
| `backup/` | Backup artifacts (no backups yet) | `jfm-backup` (10005) |
| `logs/` | CrowdSec security log (not written yet) | root |

Mail, keys and engine state lie in further directories next to these. Start with a missing or empty
`data/` on a Linux file system that keeps ownership. The start refuses a subdirectory that is a
link, is not a directory or has another owner; it does not change it. Host accounts with the same
numeric IDs can read the matching directories.

### Installation claim

A first start on an empty data directory creates a one-time claim token that is valid for 60 minutes.
The broker owns the claim state, so a restart or a lost manager database does not reopen it. The
token is entered on the `/claim` page described under [Administrator access](#administrator-access).

As root inside the container, print a new token while the installation is unclaimed. This
invalidates the previous one:

```sh
docker exec <container> python3 -I -B /opt/jfm/app/broker/claim_cli.py issue
```

A data volume that already has content but no usable claim state counts as claimed. This also
applies after an interrupted first start. Run the same command with `repair` in place of `issue`:

- A state recorded as claimed stays claimed; no token is issued.
- A state that is missing, is not a valid claim record or has no usable verifier key gets a new
  claim and token, unless it records `claimed`. **This makes the installation claimable
  again**, also if it had been claimed before. The claim request with the new token then sets the
  named administrator, also where the management database still holds one.
- A state file that is intact, or cannot be read safely (owner, mode, links, I/O error), is left
  unchanged and the command names the cause.

### Administrator access

The manager serves a GUI and, under `/api/v1/auth`, the JSON API it uses. Open `/claim` for the
first claim, over the `https` address of your reverse proxy, afterwards `/login`. The dashboard shows the installation ownership; everything the
manager cannot observe yet is shown as unknown. Apart from `/health/live`, only the claim and login
pages, their static assets, the claim routes and login are reachable without a session. Before the
claim only the claim page, its assets, the claim routes and `/health/live` answer; `/` and `/login`
redirect to `/claim`.

- Claim: `POST /api/v1/auth/claim` with `token`, `name`, `password` and a `request_key` of your
  choice. After an interrupted first claim, repeat it with the same token and request key while the
  token is still valid (60 minutes from issue). Afterwards use `recover` below.
- Names have 3 to 64 characters of `a-z 0-9 . _ @ -`; passwords have 12 to 128 characters.
- Every request that changes state needs the `Origin` header of the public address and, with a
  session, the `X-CSRF-Token` returned by login or `GET /api/v1/auth/session`.
- Sessions end after 30 minutes without use, and after the lifetime set on the Settings page (12 hours by default, or 1
  to 7 days). A password change ends all others.
- Failed attempts are answered with a growing delay (`429` with `Retry-After`); no account is
  locked permanently. A flood that fills the counter table makes further attempts fail with `429`
  until it has stopped; `recover` clears the counters.

#### Public address and trusted proxies

No environment variable configures them. The claim stores the address it was made through; plain
`http` is accepted for loopback hosts only. Change both on the **Settings** page:

- A new public address takes effect only after you sign in through it and confirm it there within
  5 minutes. Until then the old address stays in force; afterwards it is refused.
- Trusted proxies are single IP addresses (loopback is refused) whose `X-Forwarded-For` names the
  client for the login limits. The page shows the client address before and after a change.

If the stored address is wrong, or a change between `http` and `https` on localhost is wanted, set it
from the container:

```sh
docker exec <container> python3 -I /opt/jfm/app/manager/admin_cli.py settings show
docker exec <container> python3 -I /opt/jfm/app/manager/admin_cli.py settings set-public-url https://mail.example.test
docker exec <container> python3 -I /opt/jfm/app/manager/admin_cli.py settings set-trusted-proxies 172.30.0.2
docker exec <container> python3 -I /opt/jfm/app/manager/admin_cli.py settings reset-trusted-proxies
```

If an administrator exists and no address is stored, only `/health/live` answers and the manager log
names the command.

To restore access after a claim without administrator, a lost database or a forgotten password:

```sh
docker exec -it <container> python3 -I /opt/jfm/app/manager/admin_cli.py recover --name admin
```

It sets the password of that administrator, creating the account if missing, and revokes all
sessions. Other administrator accounts keep their passwords, and the command lists their names. It refuses while the installation is
unclaimed, for example after `claim_cli.py repair` issued a new token. Then send the claim request
with that token: it has the same effect for the named administrator. Its reply lists the other
administrators whose passwords remain valid. If that request is interrupted,
run `recover`; do not rely on repeating it.

After a lost database no public address is stored and `recover` says so; set it with
`settings set-public-url` (above).

Restart the container if the database file was removed while it was running.

Session tokens are verified with `/var/lib/jfm/manager/session-key`. If that file is lost or
replaced, sessions are invalid and authentication answers `503` until the command above has run.

The image installs manager dependencies from the hash-checked export
`docker/manager-requirements.txt`. After changing runtime dependencies, regenerate it:

```sh
uv export --locked --no-dev --no-emit-project --no-emit-package gillbates-sqlite-toolkit --no-header --no-annotate --output-file docker/manager-requirements.txt
```

CI checks that the export matches `uv.lock`. Manager tests include independent server
startup and graceful shutdown; image assembly, real engine adoption, process permissions
and ARM64 runtime qualification remain separate checks.

#### Reverse proxy

The manager web interface terminates no TLS. Put your own HTTPS reverse proxy in front of port 8080.

The proxy has to:

- pass the `Host` header of the public address unchanged, else every request except `/health/live`
  answers `400`;
- append the client address to `X-Forwarded-For` or overwrite the header with it, else all clients
  share the proxy's address for the login delay.

The trusted proxies are the addresses the container sees as the peer, shown on the Settings page.

Recommended: run the proxy as a container in a Docker network shared with the `jfm` service alone.
Add that network in a Compose override, give the proxy a fixed address in it, enter this address
and point the proxy at `http://jfm:8080`.

A proxy on the Docker host connects to `127.0.0.1:8080`. The peer is then usually the gateway of
the Compose network, shown by
`docker network inspect jfm_default --format '{{(index .IPAM.Config 0).Gateway}}'`. Every local
user of the host appears with that same trusted address and can forge `X-Forwarded-For`, which
defeats the login delay per client. Docker can assign another gateway when it creates the network
again.

Never publish port 8080 on all host addresses: it is unencrypted, so passwords and session cookies
would cross the network in the clear, and Docker's published ports bypass host firewalls such as
`ufw`. A proxy on another host needs a tunnel or an encrypted private network that you provide.

Two failures need a container restart (`docker restart jfm-mail`), because port 8080 stays reserved
and is not bound again:

| Failure | How to recognise it |
| --- | --- |
| The manager shut its listening socket down | `docker logs jfm-mail` repeats `accept()` tracebacks with `Invalid argument` until the container restarts; health check `web: no answer from the manager`; after a manager restart, `status manager` shows `FATAL` |
| The root process that hands the socket to the manager died | The running manager keeps serving; after a manager restart, `status manager` shows `FATAL` and the health check fails |

A normal stop, crash or restart of the manager recovers without one.

#### Certificate challenge (HTTP-01)

Only needed with the TLS mode "ACME HTTP-01". In manual mode the container closes every connection
to its port 80 unanswered.

- Point the DNS `A` record, and `AAAA` if used, of the mail host name at the server that receives
  port 80 from the Internet.
- Let the reverse proxy forward `/.well-known/acme-challenge/` for that host name over plain HTTP to
  `127.0.0.1:8081` (a proxy in the shared Docker network: `http://jfm:80`). The path is passed
  unchanged.
- A redirect from HTTP to HTTPS is followed by the CA. In that case the proxy has to forward the same
  path on its HTTPS listener too, and needs a certificate it can serve there.
- Without a reverse proxy on port 80, replace `"127.0.0.1:8081:80"` in `docker/compose.yaml` with
  `"80:80"`. This port answers challenge requests only and is meant to be public.

Test with the directory "Let's Encrypt staging" first: it checks DNS and the path without using up
the production rate limits, and its certificate is never published.

## Native manager testing

With the locked dependencies installed, start the manager outside Docker:

```sh
uv run --no-sync python run.py
```

The manager listens on `http://127.0.0.1:8000`; `/health/live` reports its status. The SQLite state is kept in
`data/manager/management.sqlite`, the same layout the container uses, and ignored by Git. A start outside Docker
leaves files of your user there; the container refuses them, so remove `data/manager` before its first start.
Use `--port`, `--database` or `--log-level` to change the local configuration. This starts only the
manager; a simulated broker stands in for the mail engines. Until an administrator exists, each start prints a new
one-time token for `/claim`. Its public address is fixed to `http://127.0.0.1:<port>`.

## Private wheel artifacts

CI builds the pinned proprietary packages once per native architecture with `docker/Dockerfile.wheels`.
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

Setup, certificate, backup and restore operations without an implementation are refused. The
broker generates, lists and retires DKIM keys; nothing signs with them yet. The operation
journal currently retains at most 1,000 records per caller. Pending, accepted and uncertain
operations are protected; the oldest completed records make room at capacity. A journal
filled with unresolved operations refuses new changes. Results are queryable and replayable
while retained, not indefinitely after completed-record eviction. Do not delete unresolved
journal files to bypass the limit.

## License

[Mozilla Public License 2.0](LICENSE). The `gillbates-*` libraries are
proprietary and not covered by it.
