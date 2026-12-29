#!/bin/bash
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/Applications/Orca.app/Contents/Resources/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export LC_ALL=C
umask 077

REPO=conlabx1/chain-home-command
WORKFLOW=
PLUGIN_DIR="${HOME}/.gemini/config/plugins/chain-home"
BACKUP_DIR="${HOME}/.config/chain-home/backups"
HOST_HOME="${HOME}"
LOG_FILE="${HOME}/.config/chain-home/logs/updater.log"
UI_URL=http://127.0.0.1:47821
GH_BIN=gh
DRY_RUN=0
SKIP_UI_RESTART=0
SKIP_AGY_VALIDATE=0
PLUGIN_ASSET=chain-home-plugin-assets.tar.gz
PLUGIN_FILES=(plugin.json skills/orchestrate/SKILL.md skills/launch-checklist/SKILL.md agents/diff-auditor.md)
HOST_ROOTS=(.claude/skills .codex/skills .agents/skills .hermes/skills/software-development)
LOCK_HELD=0
TEMP_DIR=
PENDING=
ROLLBACK_NEEDED=0
UI_RESTARTED=0
APPLIED=0
PLANNED=0
DIR_COUNT=0
STAGE=startup

fail() {
    printf 'chain-home updater: %s\n' "$1" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: chain-home-updater.sh [options]
  --repo OWNER/REPO           GitHub release repository
  --workflow WORKFLOW         Trusted OWNER/REPO/.github/workflows/release.yml
  --plugin-dir DIR            Installed plugin directory
  --backup-dir DIR            Parent for versioned backups
  --host-home DIR             Home containing host skill directories
  --log-file FILE             Update log and lock location
  --ui-url URL                UI base URL for macOS health checks
  --gh-bin FILE               GitHub CLI executable
  --dry-run                   Verify the release without installing
  --skip-ui-restart           Skip macOS UI restart, checks and notifications
  --skip-agy-validate         Skip validation by the agy CLI
USAGE
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --dry-run) DRY_RUN=1 ;;
            --skip-ui-restart) SKIP_UI_RESTART=1 ;;
            --skip-agy-validate) SKIP_AGY_VALIDATE=1 ;;
            --help|-h) usage; exit 0 ;;
            --repo|--workflow|--plugin-dir|--backup-dir|--host-home|--log-file|--ui-url|--gh-bin)
                [[ $# -ge 2 && -n ${2:-} && $2 != --* ]] || fail "Missing value for $1"
                case "$1" in
                    --repo) REPO=$2 ;;
                    --workflow) WORKFLOW=$2 ;;
                    --plugin-dir) PLUGIN_DIR=$2 ;;
                    --backup-dir) BACKUP_DIR=$2 ;;
                    --host-home) HOST_HOME=$2 ;;
                    --log-file) LOG_FILE=$2 ;;
                    --ui-url) UI_URL=${2%/} ;;
                    --gh-bin) GH_BIN=$2 ;;
                esac
                shift
                ;;
            *) fail "Unknown option, see --help" ;;
        esac
        shift
    done
    WORKFLOW=${WORKFLOW:-"${REPO}/.github/workflows/release.yml"}
    local slug='[[:alnum:]_][[:alnum:]_.-]*/[[:alnum:]_][[:alnum:]_.-]*'
    [[ $REPO =~ ^${slug}$ ]] || fail "Expected OWNER/REPO"
    [[ $WORKFLOW =~ ^${slug}/\.github/workflows/[[:alnum:]_.-]+\.ya?ml$ ]] || fail "Invalid workflow"
    [[ $UI_URL == http://* || $UI_URL == https://* ]] || fail "Invalid UI URL"
    GUARD="${PLUGIN_DIR}/bin/chain-home-guard"
    LOG_DIR=$(dirname -- "$LOG_FILE")
    LOCK_DIR="${LOG_DIR}/.updater.lock"
}

log() {
    local line
    line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') $1"
    printf '%s\n' "$line" >> "$LOG_FILE"
    printf '%s\n' "$line"
}

acquire_lock() {
    local pid err
    mkdir -p -- "$LOG_DIR"
    [[ ! -L $LOG_FILE && ( ! -e $LOG_FILE || -f $LOG_FILE ) ]] || fail "Unsafe log file"
    if ! mkdir -- "$LOCK_DIR" 2>/dev/null; then
        [[ -d $LOCK_DIR && ! -L $LOCK_DIR ]] || fail "Updater lock unavailable"
        if [[ ! -f $LOCK_DIR/pid || -L $LOCK_DIR/pid || -d $LOCK_DIR/reclaim ]]; then
            if python3 -I -c 'import os, sys, time; sys.exit(0 if time.time() - os.lstat(sys.argv[1]).st_mtime > 600 else 1)' "$LOCK_DIR"; then
                rm -rf -- "$LOCK_DIR/pid" "$LOCK_DIR/reclaim"
                rmdir -- "$LOCK_DIR" 2>/dev/null || fail "Updater lock unavailable"
                mkdir -- "$LOCK_DIR" || fail "Updater already running"
            else
                fail "Updater lock unavailable"
            fi
        else
            pid=$(cat "$LOCK_DIR/pid" 2>/dev/null) || fail "Updater lock unavailable"
            [[ $pid =~ ^[1-9][0-9]*$ ]] || fail "Invalid updater PID"
            if kill -0 "$pid" 2>/dev/null; then
                fail "Updater already running"
            fi
            err=$(kill -0 "$pid" 2>&1 || true)
            case "$err" in
                *"not permitted"*|*"EPERM"*) fail "Updater already running" ;;
            esac
            # Only one contender may reclaim a dead owner's lock.
            mkdir -- "$LOCK_DIR/reclaim" || fail "Updater lock busy"
            if ! [[ $(cat "$LOCK_DIR/pid" 2>/dev/null || true) == "$pid" ]]; then
                rmdir -- "$LOCK_DIR/reclaim" 2>/dev/null || true
                fail "Updater lock changed"
            fi
            rm -f -- "$LOCK_DIR/pid"
            rmdir -- "$LOCK_DIR/reclaim" "$LOCK_DIR"
            mkdir -- "$LOCK_DIR" || fail "Updater already running"
        fi
    fi
    LOCK_HELD=1
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    if [[ -f $LOG_FILE ]] && (( $(wc -c < "$LOG_FILE") > 262144 )); then
        PENDING=$(mktemp "${LOG_DIR}/.log.XXXXXXXX")
        tail -n 200 "$LOG_FILE" > "$PENDING"
        mv -f -- "$PENDING" "$LOG_FILE"
        PENDING=
    fi
}

detect_platform() {
    local arch target
    OS=$(uname -s)
    case "$(uname -m)" in
        arm64|aarch64) arch=aarch64 ;;
        x86_64) arch=x86_64 ;;
        *) fail "Unsupported architecture" ;;
    esac
    case "$OS" in
        Darwin) target="${arch}-apple-darwin" ;;
        Linux) target="${arch}-unknown-linux-gnu" ;;
        *) fail "Unsupported platform" ;;
    esac
    BIN_ASSET="chain-home-${target}.tar.gz"
}

current_version() {
    local version pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
    [[ -f $GUARD && -x $GUARD && ! -L $GUARD && ! -L $PLUGIN_DIR/bin ]] ||
        fail "Expected an installed plugin executable"
    version=$("$GUARD" --version)
    CURRENT_VER=${version#chain-home }
    [[ $version == "chain-home ${CURRENT_VER}" && $CURRENT_VER =~ $pattern ]] ||
        fail "Invalid installed version"
}

latest_tag() {
    "$GH_BIN" api "repos/${REPO}/releases/latest" |
        python3 -I -c '
import json, re, sys

def version_key(version):
    return tuple((len(n), n) for n in version.split("."))

def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise SystemExit("Ambiguous release metadata")
    return fields

current, *required = sys.argv[1:]
release = json.load(sys.stdin, object_pairs_hook=unique_fields)
if release.get("draft") is not False or release.get("prerelease") is not False:
    raise SystemExit("Expected a stable published release")
tag = release.get("tag_name")
if not isinstance(tag, str) or not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag):
    raise SystemExit("Invalid release tag")
assets = release.get("assets")
if not isinstance(assets, list):
    raise SystemExit("Missing release assets")
names = [asset["name"] for asset in assets]
if any(names.count(name) != 1 for name in required):
    raise SystemExit("Missing or duplicate release asset")
if version_key(tag[1:]) > version_key(current):
    print(tag)
' "$CURRENT_VER" SHA256SUMS.txt "$BIN_ASSET" "$PLUGIN_ASSET"
}

download_release() {
    local name
    TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/chain-home-update.XXXXXXXX")
    chmod 700 "$TEMP_DIR"
    for name in SHA256SUMS.txt "$BIN_ASSET" "$PLUGIN_ASSET"; do
        "$GH_BIN" release download "$TAG" --repo "$REPO" --pattern "$name" --dir "$TEMP_DIR"
        [[ -f $TEMP_DIR/$name && ! -L $TEMP_DIR/$name && -s $TEMP_DIR/$name ]] ||
            fail "Expected a regular release asset"
    done
}

verify_provenance() {
    "$GH_BIN" attestation verify "$1" --repo "$REPO" --signer-workflow "$WORKFLOW" \
        --source-ref "refs/tags/${TAG}" --deny-self-hosted-runners
}

verify_digests() {
    python3 -I - "$TEMP_DIR" "$BIN_ASSET" "$PLUGIN_ASSET" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
entries = {}
content = (root / "SHA256SUMS.txt").read_text(encoding="ascii")
if not content:
    raise SystemExit("Empty checksum manifest")
for line in content.removesuffix("\n").split("\n"):
    parts = re.fullmatch(r"([a-fA-F0-9]{64})[ \t]+\*?([A-Za-z0-9_.-]+)", line)
    if not parts or parts[2] in entries:
        raise SystemExit("Malformed or duplicate checksum entry")
    entries[parts[2]] = parts[1].lower()
for name in sys.argv[2:]:
    if name not in entries:
        raise SystemExit("Missing checksum entry")
    digest = hashlib.sha256()
    with (root / name).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != entries[name]:
        raise SystemExit("SHA-256 mismatch")
PY
}

extract_release() {
    python3 -I - "$TEMP_DIR" "$BIN_ASSET" "$PLUGIN_ASSET" "${PLUGIN_FILES[@]}" <<'PY'
import shutil
import sys
import tarfile
from pathlib import Path, PurePosixPath

def extract(root, name, expected):
    remaining = set(expected)
    with tarfile.open(root / name, mode="r:gz") as archive:
        for entry in archive:
            path = PurePosixPath(entry.name)
            if (path.is_absolute() or ".." in path.parts or entry.name not in remaining
                    or entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or entry.linkname or entry.issparse() or entry.size < 0):
                raise SystemExit("Unexpected, duplicate or unsafe archive entry")
            remaining.remove(entry.name)
            dest = root / entry.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(entry) as source, dest.open("xb") as out:
                shutil.copyfileobj(source, out)
            if dest.stat().st_size != entry.size:
                raise SystemExit("Incomplete archive entry")
    if remaining:
        raise SystemExit("Missing archive entry")

root = Path(sys.argv[1])
extract(root, sys.argv[2], ["chain-home"])
extract(root, sys.argv[3], sys.argv[4:])
PY
}

verify_release() {
    local name
    for name in SHA256SUMS.txt "$BIN_ASSET" "$PLUGIN_ASSET"; do
        verify_provenance "$TEMP_DIR/$name"
    done
    STAGE=checksums
    verify_digests
    STAGE=extraction
    extract_release
    STAGE="binary attestation"
    verify_provenance "$TEMP_DIR/chain-home"
    STAGE="pre-install validation"
    check_json_version "Plugin manifest" < "$TEMP_DIR/plugin.json"
    chmod 755 "$TEMP_DIR/chain-home"
    check_binary "$TEMP_DIR/chain-home"
}

check_json_version() {
    python3 -I -c '
import json, sys

def unique_version(pairs):
    if sum(key == "version" for key, _ in pairs) > 1:
        raise SystemExit("Duplicate version field")
    return dict(pairs)

data = json.load(sys.stdin, object_pairs_hook=unique_version)
if not isinstance(data, dict) or data.get("version") != sys.argv[1]:
    raise SystemExit(sys.argv[2] + " version mismatch")
' "$REMOTE_VER" "$1"
}

check_binary() {
    local version
    version=$("$1" --version)
    [[ $version == "chain-home ${REMOTE_VER}" ]] || fail "Binary version mismatch"
    "$1" --self-test
}

remember_directory() {
    local i
    for ((i=0; i<DIR_COUNT; i++)); do
        if [[ ${NEW_DIRS[i]} == "$1" ]]; then return 0; fi
    done
    NEW_DIRS[DIR_COUNT]=$1
    DIR_COUNT=$((DIR_COUNT + 1))
}

plan_file() {
    local root=$1 rel=$2 source=$3 mode=$4 original=$5
    local dst="$root/$rel" parent=$root tail=$rel
    while [[ $tail == */* ]]; do
        parent="$parent/${tail%%/*}"
        tail=${tail#*/}
        [[ ! -L $parent && ( ! -e $parent || -d $parent ) ]] || fail "Unsafe destination parent"
        if [[ ! -d $parent ]]; then
            remember_directory "$parent"
        fi
    done
    [[ ! -L $dst && ( ! -e $dst || -f $dst ) ]] || fail "Unsafe installation target"
    if [[ ! -f $dst ]]; then
        original=
    fi
    DESTINATIONS[PLANNED]=$dst
    ORIGINALS[PLANNED]=$original
    SOURCES[PLANNED]=$source
    MODES[PLANNED]=$mode
    PLANNED=$((PLANNED + 1))
}

backup_host_skills() {
    local base skill rel saved state
    for base in "${HOST_ROOTS[@]}"; do
        [[ -d $HOST_HOME/$base ]] || continue
        for skill in orchestrate launch-checklist; do
            rel="$base/$skill/SKILL.md"
            saved="$BACKUP/host/$rel"
            plan_file "$HOST_HOME" "$rel" "$TEMP_DIR/skills/$skill/SKILL.md" 644 "$saved"
            if [[ -f $HOST_HOME/$rel ]]; then
                mkdir -p -- "${saved%/*}"
                cp -p -- "$HOST_HOME/$rel" "$saved"
                state=present
            else
                state=absent
            fi
            printf '%s\t%s\n' "$state" "$rel" >> "$BACKUP/host-skills.tsv"
        done
    done
}

backup() {
    local entry TS
    [[ ! -L $BACKUP_DIR ]] || fail "Unsafe backup directory"
    TS=$(python3 -I -c 'from datetime import datetime, timezone; print(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))')
    BACKUP="${BACKUP_DIR}/plugin-pre-${REMOTE_VER}-${TS}"
    mkdir -p -- "$BACKUP_DIR"
    mkdir -- "$BACKUP"
    plan_file "$PLUGIN_DIR" bin/chain-home-guard "$TEMP_DIR/chain-home" 755 "$BACKUP/bin/chain-home-guard"
    for entry in "${PLUGIN_FILES[@]}"; do
        plan_file "$PLUGIN_DIR" "$entry" "$TEMP_DIR/$entry" 644 "$BACKUP/$entry"
    done
    for entry in bin hooks.json plugin.json projects.json rules scripts skills agents templates; do
        if [[ -e $PLUGIN_DIR/$entry || -L $PLUGIN_DIR/$entry ]]; then
            cp -RPp -- "$PLUGIN_DIR/$entry" "$BACKUP/$entry"
        fi
    done
    : > "$BACKUP/host-skills.tsv"
    backup_host_skills
}

atomic_install() {
    local src=$1 dst=$2 mode=$3 parent
    parent=$(dirname -- "$dst") || return 1
    mkdir -p -- "$parent" || return 1
    [[ -f $src && ! -L $src && ! -L $parent && ! -L $dst && ! -d $dst ]] || return 1
    PENDING=$(mktemp "$parent/.chain-home.XXXXXXXX") || return 1
    cp -p -- "$src" "$PENDING" || return 1
    if [[ $mode != preserve ]]; then
        chmod "$mode" "$PENDING" || return 1
    fi
    mv -f -- "$PENDING" "$dst" || return 1
    PENDING=
}

install_files() {
    local i
    ROLLBACK_NEEDED=1
    for ((i=0; i<PLANNED; i++)); do
        APPLIED=$((i + 1))
        atomic_install "${SOURCES[i]}" "${DESTINATIONS[i]}" "${MODES[i]}"
    done
}

kickstart_ui() {
    /bin/launchctl kickstart -k "gui/${UID_NUM}/com.chainhome.ui"
}

check_ui() {
    local deadline code
    UID_NUM=$(id -u)
    kickstart_ui
    UI_RESTARTED=1
    deadline=$((SECONDS + 10))
    while (( SECONDS < deadline )); do
        if code=$(curl -q -fs --noproxy '*' --max-time 1 -o /dev/null -w '%{http_code}' "${UI_URL}/health") &&
            [[ $code == 2?? ]] &&
            code=$(curl -q -fsS --noproxy '*' --max-time 3 -o "$TEMP_DIR/snapshot.json" \
                -w '%{http_code}' "${UI_URL}/api/snapshot") &&
            [[ $code == 2?? ]] &&
            check_json_version "UI" < "$TEMP_DIR/snapshot.json"; then
            return 0
        fi
        if (( SECONDS < deadline )); then sleep 1; fi
    done
    fail "UI health check timed out"
}

post_install() {
    local agy_bin=
    check_binary "$GUARD"
    if (( ! SKIP_AGY_VALIDATE )); then
        if command -v agy >/dev/null 2>&1; then
            agy_bin=$(command -v agy)
        elif [[ -f ${HOME}/.local/bin/agy && -x ${HOME}/.local/bin/agy && ! -L ${HOME}/.local/bin/agy ]]; then
            agy_bin="${HOME}/.local/bin/agy"
        fi
        if [[ -n $agy_bin ]]; then
            STAGE="plugin validation"
            "$agy_bin" plugin validate "$PLUGIN_DIR"
        fi
    fi
    if [[ $OS == Darwin && $SKIP_UI_RESTART == 0 ]]; then
        STAGE="UI restart"
        check_ui
    fi
}

remove_pending() {
    if [[ -n $PENDING ]]; then
        rm -f -- "$PENDING"
        PENDING=
    fi
}

rollback() {
    local i dst saved failed=0
    for ((i=APPLIED-1; i>=0; i--)); do
        dst=${DESTINATIONS[i]}
        saved=${ORIGINALS[i]}
        if [[ -n $saved ]]; then
            atomic_install "$saved" "$dst" preserve || failed=1
            remove_pending
        else
            rm -f -- "$dst" || failed=1
        fi
    done
    for ((i=DIR_COUNT-1; i>=0; i--)); do
        if [[ -d ${NEW_DIRS[i]} ]]; then
            rmdir -- "${NEW_DIRS[i]}" 2>/dev/null || failed=1
        fi
    done
    if (( UI_RESTARTED )); then
        kickstart_ui || failed=1
    fi
    if (( failed )); then
        log "ROLLBACK INCOMPLETE for ${TAG}, check the backup"
    else
        log "ROLLED BACK ${TAG}"
    fi
    if [[ $OS == Darwin && $SKIP_UI_RESTART == 0 ]]; then
        osascript -e 'display notification "Update failed. Check the updater log." with title "Chain Home"' \
            >/dev/null 2>&1 || true
    fi
}

finish() {
    local result=$?
    trap - EXIT
    trap '' HUP INT TERM
    set +e
    remove_pending
    if (( result != 0 )); then
        if (( LOCK_HELD )); then log "Update failed during $STAGE" >&2; fi
        if (( ROLLBACK_NEEDED )); then rollback; fi
        result=1
    fi
    if [[ -n $TEMP_DIR ]]; then rm -rf -- "$TEMP_DIR"; fi
    if (( LOCK_HELD )); then
        rm -f -- "$LOCK_DIR/pid"
        rmdir -- "$LOCK_DIR"
    fi
    exit "$result"
}

main() {
    parse_args "$@"
    trap finish EXIT
    trap 'exit 1' HUP INT TERM
    acquire_lock
    STAGE="platform detection"
    detect_platform
    STAGE="installed version check"
    current_version
    STAGE="release lookup"
    TAG=$(latest_tag)
    if [[ -z $TAG ]]; then
        log "Up to date (chain-home ${CURRENT_VER})"
        return 0
    fi
    REMOTE_VER=${TAG#v}
    log "Verifying ${TAG} for ${BIN_ASSET}"
    STAGE=download
    download_release
    STAGE="release attestations"
    verify_release
    if (( DRY_RUN )); then
        log "Dry-run verified ${TAG}"
        return 0
    fi
    STAGE=backup
    backup
    STAGE=installation
    install_files
    STAGE="post-install validation"
    post_install
    log "Updated chain-home to ${REMOTE_VER}"
    ROLLBACK_NEEDED=0
}

main "$@"
