#!/usr/bin/env bash
#
# tools/run-limited.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Adapted from justUp! (MIT).
# Ported from Gill-Bates/dms-manager tools/run-limited.sh (MPL-2.0).
#

# Purpose: Run one heavy local test command under a shared host-wide semaphore and CPU budget.
# The CPU quota covers this process tree only, not containers started by the Docker daemon.

DEPENDENCIES=(flock setsid stat mkdir chmod sleep kill id node)

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WAIT_SECONDS="${JFM_TEST_WAIT:-3600}"
LOAD_WAIT_SECONDS="${JFM_TEST_LOAD_WAIT:-60}"
CGROUP_MODE="${JFM_TEST_CGROUP:-auto}"
# Long enough for a trapped 'docker compose down' to finish before SIGKILL.
STOP_GRACE_SECONDS=60
SLOTS=1 CPUS=1 WORKERS=1 BUSY=false
CGROUP_OK=false
CGROUP_UNIT=""
CGROUP_SYSTEMCTL=()

PREFIX=()
CGROUP_PREFIX=()
CHILD_PID=""
WATCHDOG_PID=""
RECEIVED_SIGNAL=""

function usage() {
    cat <<'EOF'
Usage: tools/run-limited.sh [--] COMMAND [ARGS...]

Runs COMMAND once a shared test slot is free, at nice 10 and, where systemd-run --scope works,
inside a cgroup with a CPUQuota. Slot count and cores per run are derived from this machine by
tools/test-budget.mjs. Arguments are passed on unchanged. Without a verifiable CPU quota only one
run at a time is allowed unless JFM_TEST_SLOTS is set.

Environment:
  JFM_TEST_WAIT       seconds to wait for a free slot (default 3600; 0 = fail at once)
  JFM_TEST_LOAD_WAIT  seconds to wait for a busy machine after acquiring a slot (default 60)
  JFM_TEST_CGROUP     auto (default) or off
  JFM_TEST_LOCK_DIR   lock directory (default ${TMPDIR:-/tmp}/jfm-test-slots-$UID)
  Budget overrides are listed in tools/test-budget.mjs.
The command receives JFM_RUN_LIMITED=1, JFM_TEST_RUN_CORES and JFM_TEST_WORKERS
(the worker count from CPU, load and RAM at start).

Exit codes: the command's own; 124 = no slot in time; 125 = setup error; 130/143 = SIGINT/SIGTERM.

Dependencies: flock, setsid, stat, node (optional: nice, ionice, systemd-run)

Examples:
  tools/run-limited.sh uv run --no-sync ruff check
EOF
    exit 1
}

function main() {
    if (( $# > 0 )) && [[ "$1" == "--" ]]; then
        shift
    fi
    case "${1:-}" in
    "" | -h | --help)
        usage
        ;;
    esac

    exit_on_missing_tools "${DEPENDENCIES[@]}"
    validate_settings

    if [[ -n "${JFM_RUN_LIMITED:-}" ]]; then
        # The outer wrapper already holds the slot and the budget.
        exec "$@"
    fi

    load_budget
    detect_cgroup_scope
    prepare_lock_dir || exit 125
    acquire_slot
    wait_for_calm_machine
    export JFM_RUN_LIMITED=1 JFM_TEST_RUN_CORES="$CPUS" JFM_TEST_WORKERS="$WORKERS"
    build_prefix
    run_command "$@"
}

function exit_on_missing_tools() {
    local cmd
    for cmd in "$@"; do
        if command -v "$cmd" &>/dev/null; then
            continue
        fi
        printf "Error: Required tool '%s' is not installed or not in PATH\n" "$cmd" >&2
        exit 125
    done
}

function validate_settings() {
    local name value
    for name in JFM_TEST_WAIT JFM_TEST_LOAD_WAIT; do
        value="${!name:-0}"
        if [[ ! "$value" =~ ^[0-9]{1,7}$ ]]; then
            printf "Error: %s must be a non-negative integer, got '%s'\n" "$name" "$value" >&2
            exit 125
        fi
    done
    WAIT_SECONDS=$((10#$WAIT_SECONDS))
    LOAD_WAIT_SECONDS=$((10#$LOAD_WAIT_SECONDS))
    if [[ "$CGROUP_MODE" != "auto" && "$CGROUP_MODE" != "off" ]]; then
        printf "Error: JFM_TEST_CGROUP must be 'auto' or 'off', got '%s'\n" "$CGROUP_MODE" >&2
        exit 125
    fi
}

# Reads the computed budget; the key=value lines are parsed, never evaluated.
function load_budget() {
    local output key value
    if ! output="$(node "$SCRIPT_DIR/test-budget.mjs")"; then
        exit 125
    fi
    while IFS='=' read -r key value; do
        case "$key" in
        busy) BUSY="$value" ;;
        slots) [[ "$value" =~ ^[0-9]+$ ]] && SLOTS="$value" ;;
        runCores) [[ "$value" =~ ^[0-9]+$ ]] && CPUS="$value" ;;
        playwrightWorkers) [[ "$value" =~ ^[0-9]+$ ]] && WORKERS="$value" ;;
        esac
    done <<<"$output"
}

function wait_for_calm_machine() {
    local waited=0
    while [[ "$BUSY" == "true" ]] && (( waited < LOAD_WAIT_SECONDS )) && [[ -z "$RECEIVED_SIGNAL" ]]; do
        if (( waited % 30 == 0 )); then
            printf "run-limited: machine is busy, waiting up to %s s before starting with %s core(s)\n" \
                "$LOAD_WAIT_SECONDS" "$CPUS" >&2
        fi
        sleep 1
        waited=$((waited + 1))
        if (( waited % 5 == 0 )); then
            load_budget
        fi
    done
    exit_if_signalled
    printf "run-limited: budget: %s core(s)\n" "$CPUS" >&2
}

function exit_if_signalled() {
    if [[ -n "$RECEIVED_SIGNAL" ]]; then
        printf "run-limited: interrupted before the command started\n" >&2
        exit "$([[ "$RECEIVED_SIGNAL" == INT ]] && echo 130 || echo 143)"
    fi
}

function prepare_lock_dir() {
    LOCK_DIR="${JFM_TEST_LOCK_DIR:-${TMPDIR:-/tmp}/jfm-test-slots-$(id -u)}"
    if [[ -L "$LOCK_DIR" ]]; then
        printf "Error: lock directory '%s' is a symlink\n" "$LOCK_DIR" >&2
        return 1
    fi
    if [[ ! -d "$LOCK_DIR" ]]; then
        # shellcheck disable=SC2174 # only the deepest directory needs 0700, chmod below enforces it
        mkdir -p -m 0700 -- "$LOCK_DIR" 2>/dev/null || [[ -d "$LOCK_DIR" ]] || {
            printf "Error: cannot create lock directory '%s'\n" "$LOCK_DIR" >&2
            return 1
        }
    fi
    if [[ "$(stat -c %u -- "$LOCK_DIR")" != "$(id -u)" ]]; then
        printf "Error: lock directory '%s' is not owned by the current user\n" "$LOCK_DIR" >&2
        return 1
    fi
    chmod 0700 -- "$LOCK_DIR" || {
        printf "Error: cannot set mode 0700 on '%s'\n" "$LOCK_DIR" >&2
        return 1
    }
}

# Counts held slot locks and the smallest slot count any holder recorded (globals HELD, LIMIT).
function scan_slots() {
    local file base recorded
    HELD=0
    LIMIT="$SLOTS"
    for file in "$LOCK_DIR"/slot-*.lock; do
        [[ -f "$file" && ! -L "$file" ]] || continue
        if ( flock -n 7 ) 7<"$file" 2>/dev/null; then
            continue
        fi
        HELD=$((HELD + 1))
        base="${file%.lock}"
        recorded="$(cat -- "$base.n" 2>/dev/null)"
        if [[ "$recorded" =~ ^[0-9]+$ ]] && (( recorded >= 1 && recorded < LIMIT )); then
            LIMIT="$recorded"
        fi
    done
}

# Check and claim happen under a short mutex, so no two sessions pass the check together.
# The slot lock itself (fd 9) is held until this wrapper exits; the mutex (fd 8) is not.
function acquire_slot() {
    local waited=0 announced=-1 index file
    trap 'RECEIVED_SIGNAL=INT' INT
    trap 'RECEIVED_SIGNAL=TERM' TERM
    while true; do
        exec 8>>"$LOCK_DIR/mutex.lock" || {
            printf "Error: cannot open mutex file in '%s'\n" "$LOCK_DIR" >&2
            exit 125
        }
        if flock -w 2 8; then
            scan_slots
            if (( HELD < LIMIT )); then
                for ((index = 0; index < 1024; index++)); do
                    file="$LOCK_DIR/slot-$index.lock"
                    [[ -L "$file" ]] && continue
                    exec 9>>"$file" || continue
                    if flock -n 9; then
                        printf '%s\n' "$SLOTS" >"$LOCK_DIR/slot-$index.n"
                        exec 8>&-
                        trap - INT TERM
                        exit_if_signalled
                        printf "run-limited: acquired test slot %s of %s\n" "$((index + 1))" "$LIMIT" >&2
                        return 0
                    fi
                    exec 9>&-
                done
            fi
        fi
        exec 8>&-
        exit_if_signalled
        if (( waited >= WAIT_SECONDS )); then
            printf "Error: no free test slot within %s s (%s of %s busy, lock dir %s)\n" \
                "$WAIT_SECONDS" "$HELD" "$LIMIT" "$LOCK_DIR" >&2
            exit 124
        fi
        if (( waited / 30 != announced )); then
            announced=$((waited / 30))
            printf "run-limited: all %s test slots are busy, waiting (%s s of max %s s)...\n" \
                "$LIMIT" "$waited" "$WAIT_SECONDS" >&2
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

function build_prefix() {
    PREFIX=()
    if command -v nice &>/dev/null; then
        PREFIX+=(nice -n 10)
    else
        printf "run-limited: nice not available, running at normal priority\n" >&2
    fi
    if command -v ionice &>/dev/null && ionice -c 2 -n 7 true &>/dev/null; then
        PREFIX+=(ionice -c 2 -n 7)
    fi
    if [[ "$CGROUP_OK" == true ]]; then
        CGROUP_UNIT="jfm-test-$$-$RANDOM.scope"
        CGROUP_PREFIX=("${CGROUP_SCOPE[@]}" "--unit=$CGROUP_UNIT" -p "CPUQuota=$((CPUS * 100))%")
    fi
}

# Only claims a CPU limit after reading the quota back from a probe scope's cgroup. Runs before
# the slot is taken, because the verdict decides how many slots are safe.
function detect_cgroup_scope() {
    local expected observed quota
    CGROUP_OK=false
    if [[ "$CGROUP_MODE" == "off" ]]; then
        printf "run-limited: cgroup CPU limit disabled; only slots and worker caps are active\n" >&2
    elif ! command -v systemd-run &>/dev/null || [[ ! -d /run/systemd/system ]]; then
        printf "run-limited: systemd-run --scope unavailable; no CPU limit\n" >&2
    else
        CGROUP_SCOPE=(systemd-run --scope --quiet --collect)
        CGROUP_SYSTEMCTL=(systemctl)
        if [[ "$(id -u)" != "0" ]]; then
            CGROUP_SCOPE=(systemd-run --user --scope --quiet --collect)
            CGROUP_SYSTEMCTL=(systemctl --user)
        fi
        quota=$((CPUS * 100))
        expected="$((CPUS * 100000)) 100000"
        # shellcheck disable=SC2016 # expansion is meant to happen in the inner shell
        observed="$("${CGROUP_SCOPE[@]}" -p "CPUQuota=${quota}%" sh -c 'cat "/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)/cpu.max"' 2>/dev/null)"
        if [[ "$observed" == "$expected" ]]; then
            CGROUP_OK=true
            return 0
        fi
        printf "run-limited: CPUQuota could not be verified (read '%s'); no CPU limit\n" "${observed:-none}" >&2
    fi
    if [[ -z "${JFM_TEST_SLOTS:-}" ]]; then
        printf "run-limited: no verified CPU limit, allowing one heavy run at a time (set JFM_TEST_SLOTS to change)\n" >&2
        SLOTS=1
    fi
}

function stop_group() {
    kill "-$1" -- "-$CHILD_PID" 2>/dev/null
}

function group_alive() {
    kill -0 -- "-$CHILD_PID" 2>/dev/null
}

# SIGTERM is forwarded for both signals: background jobs of a non-interactive shell start with
# SIGINT ignored, so a forwarded SIGINT would not reach every command.
function on_signal() {
    RECEIVED_SIGNAL="$1"
    stop_group TERM
    if [[ -z "$WATCHDOG_PID" ]]; then
        (
            # Killing the watchdog must take its sleep along, which would keep the caller's pipes open.
            trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM
            sleep "$STOP_GRACE_SECONDS" &
            wait "$!"
            kill -KILL -- "-$CHILD_PID" 2>/dev/null
        ) 8>&- 9>&- &
        WATCHDOG_PID=$!
    fi
}

# The slot (fd 9) is released only when this wrapper exits, i.e. after this cleanup finished.
# A process that left the group with its own setsid is reached only through the verified scope.
function reap_tree() {
    local tick
    if group_alive; then
        stop_group TERM
        for ((tick = 0; tick < 30; tick++)); do
            group_alive || break
            sleep 0.1
        done
    fi
    if group_alive; then
        stop_group KILL
        for ((tick = 0; tick < 30; tick++)); do
            group_alive || break
            sleep 0.1
        done
    fi
    if [[ -n "$CGROUP_UNIT" ]]; then
        "${CGROUP_SYSTEMCTL[@]}" kill --signal=SIGKILL "$CGROUP_UNIT" &>/dev/null
    fi
}

function run_command() {
    local status
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT
    # Own session = own process group, so cleanup reaches all descendants but nothing else.
    # fds 8/9 are closed for the child: a leaked daemon must not keep the slot after the wrapper ends.
    setsid "${CGROUP_PREFIX[@]}" "${PREFIX[@]}" "$@" <&0 8>&- 9>&- &
    CHILD_PID=$!
    wait "$CHILD_PID"
    status=$?
    while kill -0 "$CHILD_PID" 2>/dev/null; do
        wait "$CHILD_PID"
        status=$?
    done
    reap_tree
    trap - INT TERM
    if [[ -n "$WATCHDOG_PID" ]]; then
        kill "$WATCHDOG_PID" 2>/dev/null
    fi
    if [[ -n "$RECEIVED_SIGNAL" ]]; then
        status="$([[ "$RECEIVED_SIGNAL" == INT ]] && echo 130 || echo 143)"
    fi
    exit "$status"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
    # shellcheck disable=SC2317 # main always exits; kept for the house guard-clause pattern
    exit 0
fi
