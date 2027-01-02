# Chain Home Command 4.2.1

Chain Home Command is a single-binary Rust control and verification layer for multi-model orchestration. It brings together trusted-only declarative policy (`[policy]`), OS kernel sandboxing (macOS Seatbelt and Linux `bwrap`), APFS CoW workspace transactions, HMAC-SHA256 signed receipts, a Unix domain socket (`ch.sock`) control channel, 3-layer deletion and dataset integrity surveillance, quota- and pace-aware worker routing, a typed multi-vendor pipeline, zero-token static audits, and report-only audit engines. Once connected, run `chain-home ui --open --watch` so most checks run in the background, and check actual effective permissions with `chain-home policy show` before relying on isolation.

[한국어 문서](README.md)

![Chain Home Control dashboard](assets/dashboard-preview.png)

## At a glance: background automation vs Web UI and IPC controls

### Runs automatically in the background

- Protected-path and shell guard: the `PreToolUse` hook normalizes tool names case-insensitively and strips `mcp__...__` prefixes (recognizing `powershell`/`pwsh`/`ctx_execute` and failing closed on non-string command arguments for shell-like tools), parses `apply_patch`/`ApplyPatch` patch bodies, inspects MCP and unknown tool command/path arguments (failing closed above JSON depth 8), unconditionally protects Chain Home's own `config_dir`, `state_dir`, and `receipt.key`, and checks both original and dangling-symlink targets to block protected-path writes, direct worker CLI calls, self-approval commands (`pipeline approve`, `record-worker`, `checklist --attest`, `checklist --record-pass`), and destructive shell commands (`rm`, `truncate`, `rsync`, `curl -o/-O`, `wget`, `install`, `ln` link sources and `-t`, `chmod`/`chown`/`chgrp` `-R`, `tar -x`, `unzip`, `find -delete`/`-exec`, inline `node`/`deno`/`bun`/`ruby`/`php`/`lua`/`awk` writes with fail-closed `analysis_incomplete` on dynamic targets, dynamic command names, `${VAR:-default}`/`${VAR:=default}`, brace/range and glob ancestor deletes, `env -S` and bundled short flags `env -iu`/`-iS`/`-iC`/`-P`/`-a`, `timeout -vk`, `sudo`/`doas`/`su -- ... -c`/`su --session-command`, `time -o`, `arch`/`script`/`builtin` wrappers, external `sh`/`bash`/`source`/`.` scripts, `xargs` including `xargs git diff|log|show` with output/exec flags, shells nested beyond depth 8, and fail-closed incomplete analysis). Hook audit/state IO failures across `PreToolUse`, `Stop`, `bug_fix_gate`, and `deletion_watch` log warnings instead of swallowing `deny`/`ask`/`block` decisions, and read-only state directories honor `stop_hook_active` to prevent infinite retry loops. Unicode NFC plus case-folding is unified on macOS and Windows, and Bash/Zsh ANSI-C quotes (`$'...'`, `$"..."`) are decoded before inspection.
- 3-layer deletion and dataset surveillance (`[deletion_watch]`, `[deletion_watch.dataset]`): covers `PreToolUse` (shell, script, Git, DB, HTTP, MCP, and destructive overwrite guards), `PostToolUse` (working-tree and commit-range silent deletions, symlink and file-type replacements, and row, sheet, column, and field shrinkage across JSON, JSONL, CSV, TSV, SQLite `-wal`/`-shm`/`-journal`, and XLSX with Unix `inode`+`ctime` O(1) skip keys against `mtime` restore bypasses), and `Stop` (blocks exit on unreported deletions or dataset loss).
- 3-layer bug-fix completion gate (`[bug_fix_gate]`): trusted-only `[bug_fix_gate]` (isolated from untrusted `.chain-home.toml`) enforces completion across `Stop` hooks (unresolved diff bugs and partial-fix/deferred response claims, capped by `max_retries` 1..=3; skipped when payload `permission_mode`/`permissionMode` is `plan` so read-only audit workers never have their final audit report overwritten), write workers (`chain-home run --bug-gate none|p0|p1|p2` with automatic retry/escalation), and `check-automerge` (escalates unresolved diff bugs to manual review).
- Chain Home reads `[policy]` only from trusted user configuration. The default `sandbox_mode = "auto"` attempts isolation with macOS Seatbelt or Linux `bwrap`, enforcing a `$HOME` read allowlist (workdir, toolchains, and active provider credentials only) plus IPC socket (`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`) denies (`allow_loopback = false`). The sandbox also blocks reads of `leaf-tokens`, `run`, and `ui.token` in `state_dir` and the active provider's session history. macOS Seatbelt enforces kernel `localhost:*` loopback deny even when `network = true` and denies `com.apple.authd` and `com.apple.security.agent` lookups so sandboxed children do not trigger Keychain GUI popups. Linux `bwrap` enforces full network isolation (`--unshare-net`) when `network = false` (default for `untrusted` and gates) and relies on UI session cookie auth plus IPC socket overlays when `network = true`. Under default auto mode `readonly` and `security` allow external network access, while `untrusted` stays `network = false` and fails closed when OS sandboxing is unavailable. Verification gates also run inside the sandbox with a private `0o700` `TMPDIR` (`workflow.gate_network = false` and `workflow.gate_allow_loopback = false` by default), and standalone `chain-home preflight` probes also honor `sandbox_mode` and emit `[ORCH-NO-CHANGE-HINT]` when historical write no-change rates are high. On Windows it warns and continues without isolation. Use `--sandbox enforce` to stop when isolation is unavailable. Workspace transactions default to `tx_mode = "off"`.
- Strict TOML config parsing and default TTLs: core config structs enforce `deny_unknown_fields` so typos or unknown keys fail closed. `leaf-token` defaults to a 4-hour TTL and manual `quota set` entries default to a 24-hour TTL when `--until` is omitted.
- HMAC-SHA256 signed receipts and trusted attestations: pure-Rust RFC 2104 HMAC-SHA256 using `sha2` and `subtle` signs receipts (`receipt.key` `0o600`, unconditionally protected in `combined_protected_paths`, `CHAIN_HOME_RECEIPT_KEY` scrubbed from child environments) with zero extra crates. Only trusted `verify_cmd` runs produce `OFFICIAL` attestations while ad-hoc `--gate` commands stay `ADVISORY`, binding nested `.gitignore`/`.gitattributes` rules, initialized clean `160000` submodules, and optional `--clean-verify` isolated checkouts.
- Path ownership and untrusted handoff isolation: `allocate --reserve --path <dir>` rejects overlapping ancestor/descendant reservations, and `run --allowed-path <dir>` blocks out-of-scope edits before running gates while saving the patch under `scope-patches/` with `SCOPE_VIOLATION`. `run --untrusted` fails closed on write/gate runs unless `--isolated` or `CHAIN_HOME_ISOLATED=1` is set and replaces raw text and paths with opaque hashed labels in handoffs.
- Quota- and pace-aware routing and workflow harness: selects engines across four core pools (`openai`, `agy-gemini`, `agy-3p`, `anthropic`) plus `anthropic-mythos` (displayed as Fable/Mythos) using remaining quota, burn rate, live workers, and reservations. Combines `preflight`, Turn-0 snapshots, `--gate`/`--gate-retries`/`--escalate`, evidence-first `handoff`, Claude main-session and Codex rollout downgrade checks, and stall monitoring (`watch` with Claude `subagents/workflows/` tracking).
- Multi-vendor pipeline and zero-token audits: `pipeline plan|check|approve` enforces HMAC-signed `ledger.jsonl` completion events (rejecting unsigned `record-worker` events) with `tree_hash`/`mode`/`model-family` binding for cross-vendor audit verification (`--impl-run-id`, `--audit-run-id`), HMAC-signed human gate approvals (`pipeline approve`), automatic merge-base discovery with fail-closed clean-tree checks, `max_empty_rounds = 2` halting, required fresh signed attestations by default (`--allow-unattested` to opt out), and signed `MergeReceipt` emission. `static-audit` fails closed on skipped or binary files by default (`--allow-skipped` to opt out) and preserves `GIT_INDEX_FILE` under `--cached` for partial-commit hooks, and `checklist` stores HMAC-signed state outside the repository. Installing `--pre-commit` runs `static-audit --cached .` on every commit with zero model tokens. `cargo test` includes seed-reproducible property-based and mutation fuzz tests (`CHAIN_HOME_PROP_SEED`, `CHAIN_HOME_PROP_CASES`).
- `POST /api/controls` saves allowlisted model presets and quota probe settings after native macOS approval. Security policy and protected paths remain read-only. Controls reject symlinks, back up changed files and roll back on sync failure. Other platforms return `501` for requests requiring approval.
- `prompt_guard` performs dual scanning of raw text and NFKC-normalized text with ASCII control chars (`\0`, `\x1b`), invisible chars, and extended Unicode `Cf` format chars stripped across JSON keys and values, unioning findings and failing closed above 1 MiB (`1,048,576` bytes). `policy.repo_model_rules` enforces `deny_unknown_fields`, matches remote `owner/repo` pairs expanded via `git remote get-url --all` (`insteadOf`/`pushInsteadOf`), and fails closed on invalid rules or genuine remote query errors. Cursor initialization takes a lock in both lite and full modes.

### Web UI controls and Unix socket IPC

- Session mode toggles: turn `Claude UltraCode` and `GPT Persistent` ON or OFF in one click. Settings persist in `~/.config/chain-home/modes.json`, sync to `~/.claude/settings.json` and `~/.codex/config.toml`, and restore prior values when turned off.
- Runtime boosts and one-click extend: pick 2, 4, or 8 hours and click a pool boost button or engine name to temporarily raise score and target slots. Extend active boosts directly with `+2시간`, `+4시간`, `+8시간`, or `전체 +N시간` without clearing and re-adding them.
- Force wake and manual refresh: clicking `강제기상` on stalled session badges immediately sends an interrupt (`interrupt = true`) and reports delivery status, and manual refreshes can be queued during the 3-second polling cycle. When alerts appear (cooldown, stale, <=20% remaining, stalled, escalated), healthy pools dim and alert cards stand out, with 3-second confirmation notices after mode, boost, and force-wake actions.
- Operational controls (`POST /api/controls`): behind a native macOS confirmation dialog, allows only `claude-opus` preset switching (`claude-opus-5-6`/`claude-opus-5-5`, optional `claude-opus-api` and `settings.json` sync) and `[quota]` probe toggles. Enforces a 10-second post-approval and 30-second post-cancel cooldown (`429`), pre-dialog vs post-lock SHA-256 checks (`409 Conflict`), symlink refusal and structural immutability checks, and `501` on non-macOS hosts.
- Engine and tier view: excludes unconfigured unavailable legacy built-ins, labels empty-tier configured fallback rows as `폴백`, and uses a responsive 2-column `.tier-row` grid to prevent horizontal overflow.
- Web UI session cookie auth and unlock: TCP mutations require both an `HttpOnly; SameSite=Strict` session cookie (`chain_home_session`) and a fresh `X-Chain-Home-Token`. `chain-home ui --open` places a single-use nonce in the URL fragment `/#bootstrap=<nonce>`. It expires after 60 seconds. `GET /` leaves `<meta name="chain-home-token">` empty. The dashboard exchanges the nonce via `POST /api/unlock`, which sets the session cookie, and stores the returned token in origin-scoped `sessionStorage`. Direct browser visits can unlock controls via the `제어 잠금 해제` button (`POST /api/unlock`, backed by macOS native approval or the bootstrap token file); one-click `macos_approval` unlock requires a 6-12 character confirmation challenge and uses an isolated exponential rejection cooldown (30s to 300s) independent of `/api/controls`. Unix hosts expose `ch.sock` with mode `0600` in a `0700` directory. Use `chain-home ui --no-tcp` for socket-only access on shared hosts.

## 3-step quick start

### 1. Install

Install Git, then install the single `chain-home` binary using one of the options below.

| Environment | Installation |
| --- | --- |
| macOS or GNU/Linux | Run `bash install.sh` and add `$HOME/.local/bin` to `PATH`. Automatically runs `gh attestation verify` when `gh` is available (`--require-attestation` to enforce). Pin a version with `bash install.sh --version 4.2.1 --prefix "$HOME/bin"`. |
| Windows x64 | Run `.\install.ps1` in PowerShell. Automatically runs `gh attestation verify` when `gh` is available (`-RequireAttestation` to enforce). Pin a version with `.\install.ps1 -Version 4.2.1`. |
| Rust 1.89+ | `cargo install --locked --git https://github.com/conlabx1/chain-home-command` |
| Manual | Download the archive for your OS and CPU from [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases), verify its SHA-256 against `SHA256SUMS.txt`, and place the binary on `PATH`. |

### 2. Connect your repository and hosts (once)

```sh
chain-home init --mode full --host all
chain-home init --pre-commit
```

For zero-token audits, skills, and verification templates only, run `chain-home init` (`lite` mode). Auto detection starts at 30 tracked Git files; in smaller repositories, create `.chain-home` at the root.

### 3. Start the Web UI and verify effective policy

```sh
chain-home ui --open --watch
chain-home policy show --tier fast --mode write
chain-home sandbox check
chain-home static-audit .
```

If port 7420 is occupied, pass `--port 0`. On multi-user Unix hosts, pass `chain-home ui --no-tcp` to listen only on `ch.sock`. Windows does not support OS kernel sandboxing, and `fs_write` and `network` restrictions apply only when sandbox, transaction, or pipeline modes are enabled. Always check `chain-home policy show` first to verify actual effective permissions and current `sandboxMode`/`txMode` values.

### Paths passed through shell functions and loops

`PreToolUse` stores function bodies at definition time and binds `$1`, `$2`, `"$@"` and other arguments at each call. It tracks `local`, `declare`, `typeset`, `readonly`, `export` and simple `dirname` and `mktemp` substitutions. Inspection covers up to four levels and 32 total function calls, and up to four levels and 32 items per explicit `for … in …` loop. Dynamically generated commands and operations beyond those bounds can escape detection.

The guard records a write when an app selected by `open -a`, a positional path passed to `open`, or a path passed to a mutating `launchctl` command such as `bootout` matches `protected_paths`. Opening an unprotected `README.md` and running `launchctl print` or `launchctl list` leave the write list empty.

## SLSA Attestation auto-updater for an existing plugin

The [updater](scripts/chain-home-updater.sh) checks the latest stable release once per invocation on macOS and GNU/Linux, on arm64 and x86_64. It requires an existing `~/.gemini/config/plugins/chain-home/bin/chain-home-guard`, Git, Python 3, and [GitHub CLI with attestation verification](https://cli.github.com/manual/gh_attestation_verify). It installs no schedule.

1. Run `scripts/chain-home-updater.sh --dry-run` from the repository root. A higher `vX.Y.Z` goes through all pre-install checks. An equal or older version returns `Up to date`.
2. Run `scripts/chain-home-updater.sh` to back up the plugin and host skills, replace each selected file atomically, and check the installed version and `--self-test` again.
3. On failure, check `~/.config/chain-home/logs/updater.log` for the failed stage and either `ROLLED BACK` or `ROLLBACK INCOMPLETE`. Backups remain under `~/.config/chain-home/backups/plugin-pre-<version>-<timestamp>`. If recovery was incomplete, use `host-skills.tsv` to identify which host files existed before the update.

The updater runs `gh attestation verify` on `SHA256SUMS.txt`, the platform archive, `chain-home-plugin-assets.tar.gz`, and the extracted `chain-home`. It requires the expected repository, signer workflow and tag, and rejects self-hosted runners. Both archive digests, the exact file lists, both version checks and the candidate self-test must pass before installation.

Only `bin/chain-home-guard` and the four files in the plugin bundle change. Those files are `plugin.json`, `skills/orchestrate/SKILL.md`, `skills/launch-checklist/SKILL.md`, and `agents/diff-auditor.md`. Existing hooks, rules, project settings, scripts and the security auditor are preserved. The two skills also sync into existing `.claude/skills`, `.codex/skills`, `.agents/skills` and `.hermes/skills/software-development` directories.

After installation, the updater validates the plugin with `agy` when available. On macOS it restarts `com.chainhome.ui`, polls `/health` and checks the `/api/snapshot` version at `http://127.0.0.1:47821` by default. Set `--ui-url` for a different port or use `--skip-ui-restart` on installations without a managed UI. `--skip-agy-validate` skips the optional plugin validation. Use `--help` for repository and path overrides.

## CLI command map

`chain-home --help` lists 24 public top-level commands, excluding help, aliases and hidden hooks. In v4.2.0, the 7 optional report-only, deletion, and dataset audit commands were consolidated under `chain-home audit <all|history|slop|tests|skills|deletions|dataset>` with zero feature loss while keeping legacy standalone names (`garden`, `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, `deletion-audit`, `dataset-diff`) as hidden backward-compatible aliases. In v4.0.0, 9 unused leaf modules (8 public commands plus `http_api`/`ureq` and `run --apply-patch`) were removed, leaving 13 direct Rust dependencies and 0 findings from `audit skills .` on bundled rules and skills. Workers run through CLI engines.

### Execution, allocation, and observability

| Command | Purpose |
| --- | --- |
| `chain-home run` | Launch a worker with `--tier` or `--engine`, `--mode`, `--workdir`, and `--prompt`/`--prompt-file`. Supports `--sandbox`, `--tx`, `--allowed-path`, `--gate`, `--allow-zero-work`, `--bug-gate`, `--clean-verify`, `--untrusted`, and `--isolated`. |
| `chain-home preflight` | Probe the working directory and engine binaries under `sandbox_mode`, print a Turn-0 snapshot, and emit `[ORCH-NO-CHANGE-HINT]` when applicable. |
| `chain-home handoff [RUN_ID]` | Inspect a stored evidence-first handoff bundle (latest run if omitted). |
| `chain-home allocate` | Plan parallel assignments from quota, pace, active workers, and reservations; hold slots with `--reserve --path <dir>`. |
| `chain-home ui` (alias `dashboard`) | Run the loopback dashboard and Unix socket (`ch.sock`) control channel, or export via `--json`/`--snapshot <FILE>`. |
| `chain-home watch` | Detect stalled CLI workers and Orca sessions and escalate wakeups with `--wake`. |
| `chain-home engines` | List configured CLI engines, models, tiers, pools, remaining quota, cooldowns, aliases, and fallbacks. |
| `chain-home quota` | Inspect pool limits, reset times, and burn rate, and run `set`, `clear`, and `boost` (`--extend`). |
| `chain-home modes` | View, toggle, and globally sync (`--sync`) `Claude UltraCode` and `GPT Persistent`. |
| `chain-home status` | Read ledger counts, no-change rates, downgrades, deletion guards, stalls, and recent events. |
| `chain-home report` | Print an anonymous 30-day report of downgrades, deletion guards, readonly changes, and cached quota (`markdown`/`text`/`json`). |

### Policy, isolation, receipts, and pipeline

| Command | Purpose |
| --- | --- |
| `chain-home policy show` | Show effective capabilities from trusted `[policy]` along with `sandboxMode`, `txMode`, `policy.repo_model_rules`, and `prompt_guard`. |
| `chain-home sandbox check` | Check macOS Seatbelt / Linux `bwrap` availability and render profiles (`--print-profile`). |
| `chain-home receipt key-id` | Print the signing key ID (`keyId`) only without exposing the secret key. |
| `chain-home receipt verify <FILE>` | Verify HMAC-SHA256 signed receipts and `VerificationAttestation` integrity. |
| `chain-home pipeline plan` | Compute cross-vendor implement/audit pairs (or `--blinded` up to 2 builder + 2 blinded reviewer slots), excluded pools, human gates, and `max_empty_rounds`. |
| `chain-home pipeline check` | Evaluate ledger-backed cross-vendor runs (`--impl-run-id`, `--audit-run-id`), automatic merge-base / clean-tree fail-closed checks, signed attestations, formal verification, live reproduction (`--require-live-repro`), and signed human gates, emitting a signed `MergeReceipt` when ready. |
| `chain-home pipeline approve` | Issue an HMAC-signed human gate approval receipt (`delete`, `billing`, `auth`, `migrations`, `close`) outside a worker. |

### Static, dataset, and report-only audits

| Command | Purpose |
| --- | --- |
| `chain-home static-audit [PATH]` | Run zero-token regex and string checks for the 6 default rules plus custom rules; fails closed on skipped/binary files unless `--allow-skipped` is passed. |
| `chain-home check-automerge [PATH]` (alias `automerge`) | Combine static audit, auto merge-base / clean-tree fail-closed checks, diff size, risky/protected paths, and mass deletions to flag manual review. |
| `chain-home checklist` | Evaluate 50 launch checklist items with 28 local checks and HMAC-signed out-of-repo state. |
| `chain-home verify [PATH]` | Discover and run installed TLA+, Kani, and Lean 4 checks in a trusted repository. |
| `chain-home bug-check [PATH]` | Run 42 empirical bug patterns across 10 categories plus optional native tools (`--tools`; runs local build/lint tooling so use only on trusted repositories) with non-developer-friendly Korean guidance (report-only). |
| `chain-home audit <all\|history\|slop\|tests\|skills\|deletions\|dataset>` | Run all 7 optional report-only, deletion, and dataset audits with zero feature loss (`all` alias `garden`, `history`, `slop`, `tests`, `skills`, `deletions`, `dataset`). `all`/`history`/`slop`/`tests`/`skills` are report-only and `dataset` preserves exit codes 0/1/2. Legacy standalone names remain as hidden backward-compatible aliases. |

### Setup and diagnostics

| Command | Purpose |
| --- | --- |
| `chain-home init` | Install skills, hooks, verification templates, `--pre-commit`, and `--provider-neutral` templates for Claude, Antigravity, Codex, and Cursor (`--host cursor` explicitly installs Cursor hooks and skills; `Mode::Lite` / `--mode lite` skips hooks). Major subcommands include runnable examples in `--help`. |
| `chain-home scaffold [DIR]` | Generate the five verification standard templates in `docs/verification/` or three core judgment skills with `--judgment-skills`. |
| `chain-home check [PATH]` | Check whether guardrails apply to a path and why. |
| `chain-home --self-test` | Exercise the core subsystems in an isolated temporary repository. |

## Known limits

- Chain Home intentionally operates within a single OS user. Stronger host isolation for reads outside `$HOME`, unauthenticated local `GET /api/snapshot`, Linux `bwrap` loopback with `network = true`, and unsandboxed same-user processes requires separate OS users or containers.
- Windows sandbox unsupported and non-Job-Object process-tree limit: OS kernel sandboxing supports macOS Seatbelt and Linux `bwrap` only. Windows reports `unavailable`; `--sandbox enforce` fails closed, and `--sandbox auto` warns and continues unsandboxed. Because this crate forbids `unsafe` Win32 FFI, Windows worker cleanup uses best-effort `taskkill /T` without Win32 Job Object assignment, and any detached descendant process is bounded by the pipe-drain wait deadline.
- `[policy]` enforcement scope: defaults ship with `sandbox_mode = "auto"` and `tx_mode = "off"`. `fs_write`, `network`, `max_deletions`, and `require_human_gate` are enforced only when sandbox, transaction, or `pipeline check` are active. `shell` and `dataset_mutate` are declarative metadata, while dataset mutations are guarded by `[deletion_watch.dataset]`. Run `chain-home policy show` first to check effective permissions.
- `WorkspaceTx` linked-worktree rejection: transaction mode allows standalone `.git` directories only. Linked `git worktree` checkouts use a `.git` pointer file, so cloning them could let in-clone `git` commands mutate the shared repository `.git` directory; `--tx enforce` fails closed and `--tx auto` logs `[ORCH-TX] fallback=in_place` and runs in place. Check this before enabling transactions in parallel worktree setups.
- HMAC-SHA256 receipt and single-OS-user approval boundary: receipts use a symmetric HMAC key; while `pipeline approve`, `checklist --attest`, and `checklist --record-pass` block active/leaf workers and shell self-approval, any process running outside worker env/sandbox under the same OS user still shares `receipt.key` access. Treat signed receipts as local tamper detection and worker self-approval prevention paired with sandboxed key protection rather than third-party non-repudiation proof.
- `bug_fix_gate` `plan`-mode read-only audit exemption: when `Stop` receives `permission_mode` or `permissionMode` equal to `"plan"` (case-insensitive), `bug_fix_gate` is skipped so read-only audit workers (such as `claude --permission-mode plan` and `claude-mythos --mode readonly`) never have their final audit report overwritten.
- Static shell guard boundary: the `PreToolUse` shell guard inspects inline `node`/`ruby`/`php`/`lua`/`awk` scripts, dynamic command names, brace and glob ancestor paths, and shells nested beyond depth 8 fail-closed, yet it does not replace an OS sandbox. Pair it with `--sandbox enforce` (hardened Seatbelt/`bwrap`, scrubbed env and PATH) and OS permissions on macOS/Linux when hard isolation is required.
- `bug-check --tools` execution warning: `--tools` invokes local compilers and linters such as `cargo clippy`, `swift build`, `tsc`, and `eslint` that may execute repository build scripts or plugins. Run `--tools` only on trusted repositories; use default zero-token pattern scanning on untrusted code.
- Zero-token and report-only audit scope: `static-audit` performs regex and string first-pass checks rather than full AST parsing, skipping binaries, files over 512 KiB, submodules, unmerged entries, and unreadable files (reported via `scanned_files`, `skipped_files`, `skip_reasons`, and `coverage_complete`) and failing closed whenever files are skipped unless `--allow-skipped` is explicitly supplied. `audit history`, `audit slop`, and `audit tests` never edit or delete target files; `audit history` reads only `ledger.jsonl` and `deletion-audit.jsonl`, excluding Claude session history and project memory (legacy `audit-history`, `slop-audit`, and `test-audit` remain as hidden backward-compatible aliases).
- Formal verification scope: TLA+ specs (`RunnerGuard`, `TxPipelineGuard`) model protocol state machines and Kani checks pure contract functions in `src/contracts.rs`. Neither automatically proves arbitrary OS runtime or subprocess behavior.
- Heuristic estimates and non-proof disclaimers: `checklist` token-saving numbers are heuristic estimates against a fixed `22,500`-token baseline rather than measured runtime savings. `check-automerge` returning `ELIGIBLE` confirms only static size and risk rules, not test success or safety proof.
- Intentionally skipped patterns: `continual-learning` is omitted because it conflicts with Chain Home's Claude memory-off and stateless-worker rule (`autoMemoryEnabled: false`, `--no-session-persistence`), and unbounded `ralph-loop` iteration is omitted in favor of bounded retries (`--gate-retries`, `max_retries`, `max_empty_rounds = 2`).

## Detailed reference

<details>
<summary>1. Install options, host setup (Claude, Antigravity, Codex, Cursor), and GitHub Actions</summary>

Both installer scripts fetch the latest release by default and verify its SHA-256. Override the destination on macOS/GNU Linux with `CHAIN_HOME_INSTALL_DIR`. On Windows, `install.ps1` adds `$env:LOCALAPPDATA\ChainHome\bin` to the current session and user `PATH`.

For releases built with provenance attestations, optionally verify GitHub Actions build provenance for an archive or installed binary:

```sh
gh attestation verify chain-home-<target>.tar.gz --repo conlabx1/chain-home-command
gh attestation verify "$(command -v chain-home)" --repo conlabx1/chain-home-command
```

After upgrading, rerun `chain-home init --mode full` to update selected hosts' hook binaries automatically (identical files stay untouched).

Per-host setup examples:

```sh
# A. Zero-token checks, skills, and templates only (lite)
chain-home init
chain-home static-audit .

# B. Claude Code (preserves existing settings, merges PreToolUse and SessionStart)
chain-home init --mode full --host claude --dry-run
chain-home init --mode full --host claude
chain-home check .

# C. Antigravity plugin (installs PreToolUse, allows agy usage queries)
chain-home init --mode full --host antigravity
chain-home check .

# D. Codex (merges AGENTS.md rules, .chain-home.toml, and pre-commit static audit)
chain-home init --mode full --host codex
chain-home init --pre-commit --dry-run
chain-home init --pre-commit

# E. Cursor (explicitly installs Cursor hooks and skills; --mode lite skips hooks)
chain-home init --mode full --host cursor
chain-home preflight --tier fast --workdir . --json
```

Major subcommands include runnable usage examples via `chain-home <command> --help`.

`init --mode full` registers `PreToolUse` and `SessionStart` for Claude and `PreToolUse` and `Stop` for Antigravity. To enable 3-layer deletion surveillance or Claude stop verification, wire `PostToolUse` (and `Stop` on Claude) to `chain-home hook PostToolUse` and `chain-home hook Stop`. `--pre-commit` preserves custom hooks; to integrate manually, add `chain-home static-audit --cached . || exit $?`.

Example GitHub Actions workflow checking pull requests against `main`:

```yaml
on:
  pull_request:
    branches: [main]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - run: cargo install --locked --git https://github.com/conlabx1/chain-home-command
      - run: chain-home static-audit --base origin/main
```

</details>

<details>
<summary>2. Declarative policy ([policy]), OS sandbox, CoW transactions, and signed receipts</summary>

`[policy]` is read strictly from trusted user `config.toml` or `local.toml`. Untrusted repository `.chain-home.toml` files cannot relax or expand it. `readonly` and `untrusted` ceilings always combine by fail-closed intersection, and per-repository model rules (`policy.repo_model_rules`) plus `prompt_guard` (secret regexes, IIN/BIN-gated Luhn cards, and `extra_patterns`; not general prompt-injection defense) follow the same trusted-only boundary.

```toml
[policy]
sandbox_mode = "auto" # off | auto | enforce
tx_mode = "off"       # off | auto | enforce
require_signed_receipts = false
max_empty_rounds = 2

[policy.capabilities.fast]
fs_write = true
network = true
shell = true
dataset_mutate = false
max_deletions = 3
require_human_gate = ["delete", "billing", "auth", "migrations", "close"]
```

Enforcement mapping by capability field:

| Field | Enforced by | When inactive |
| --- | --- | --- |
| `fs_write` | `--sandbox` / `sandbox_mode` (macOS Seatbelt, Linux `bwrap`) | No OS write restriction |
| `network` | `--sandbox` / `sandbox_mode` (Seatbelt outbound deny, `bwrap --unshare-net`) | No OS network restriction |
| `max_deletions` | `--tx` / `tx_mode` (`WorkspaceTx` pre-commit check) | Existing `[deletion_guard]` rules only |
| `require_human_gate` | `chain-home pipeline check` | Human gates not evaluated |
| `shell`, `dataset_mutate` | Declarative policy metadata | Dataset mutations guarded by `[deletion_watch.dataset]` |

OS sandbox support matrix:

| OS | Backend | Behavior |
| --- | --- | --- |
| macOS | `/usr/bin/sandbox-exec` (Seatbelt) | Private `0o700` `TMPDIR`, `$HOME` read allowlist, kernel `localhost:*` loopback deny even when `network = true`, IPC socket (`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`) denies, `/dev/tty` write removed plus `(deny lsopen)`, LaunchServices (`launchservicesd`, `lsd.mapdb`), and Keychain popup (`authd`, `security.agent`) denies, ancestor `deny_write_paths` emitted before workdir allow, last-match denies for `.git`, `protected_paths`, `~/.gemini`, `receipt.key` and its parent dir, and `leaf-tokens` |
| GNU/Linux | `bwrap` (bubblewrap) | `--unshare-pid/ipc/uts`, read-only root and `~/.gemini`, workdir bind, `--tmpfs /run` to mask system sockets with a read-only rebind of `/run/systemd/resolve` for DNS when present, `--tmpfs` and `/dev/null` overlays over `deny_read_paths` and IPC sockets, full network isolation (`--unshare-net`) when `network = false` (default for `untrusted` and gates), relying on UI session cookie auth plus IPC socket overlays when `network = true` |
| Windows | Unavailable | `--sandbox enforce` fails closed; `--sandbox auto` warns and continues unsandboxed |

macOS Seatbelt denies `job-creation`, `appleevent-send`, `user-preference-write`, `signal (target others)`, and pasteboard service lookups. Only trusted Claude workers may read `login.keychain-db` and `com.apple.security.plist` for OAuth. Untrusted runs, gates, and other providers receive no such access.

Each sandboxed Codex worker gets an isolated `CODEX_HOME`. Untrusted runs with `network = false` start with an empty `CODEX_HOME`. Staging copies neither `auth.json` nor `config.toml`.

Check effective permissions and sandbox support before launching a worker.

```sh
chain-home policy show --tier fast --mode write
chain-home policy show --tier fast --mode write --untrusted --json
chain-home sandbox check --tier fast --mode write --print-profile
chain-home run --tier fast --mode write --workdir . --prompt "Small bugfix" --sandbox enforce --tx enforce
```

`WorkspaceTx` (`--tx auto|enforce`) clones the repository via APFS `cp -c -R` on macOS (or safe recursive copy elsewhere) and allows standalone `.git` directories only. Linked `git worktree` checkouts fail immediately under `--tx enforce` and fall back in place with `[ORCH-TX] fallback=in_place` under `--tx auto`. Before commit it verifies `static-audit`, protected paths on both clone and live repo, `.git` internals (`config`, `config.worktree`, `info/exclude`, `info/attributes`, recursive `hooks/`), escaping and re-entering relative symlinks, deletion guards (3x line ratio), `deletion_watch`, optimistic-concurrency live drift (`TxConflict`), and signing-key validity. Any failure rolls back in reverse via an atomic journal and returns `TX_ROLLED_BACK`. Live attestations are deferred until after commit so failures leave prior attestations untouched. Transaction receipts persist under `<state_dir>/receipts/tx-<run_id>.json`.

Signed receipts and trusted attestations:

```sh
chain-home receipt key-id --json
chain-home receipt verify path/to/receipt.json --json
```

`receipt.key` lives with `0o600` permissions inside a `0o700` directory, rejecting symlinks and group/other bits. It is generated lazily on first signing, unconditionally protected via `combined_protected_paths`, and `CHAIN_HOME_RECEIPT_KEY` is scrubbed from child environments. Because HMAC-SHA256 is symmetric, any holder of `receipt.key` can mint receipts; treat them as local tamper detection paired with `--sandbox enforce` rather than third-party proof. Only trusted `verify_cmd` runs produce `OFFICIAL` attestations while ad-hoc `--gate` commands stay `ADVISORY`. Attestations bind a temporary-index tree hash, root and nested `.gitignore`/`.gitattributes`/`.gitmodules` exclude hash, clean initialized submodules (`--ignore-submodules=none`), and `test_files_changed`, with optional `--clean-verify` isolated checkouts. Invalid signatures return `AttestationFreshness::InvalidSignature`.

</details>

<details>
<summary>3. Multi-vendor pipeline and five report-only audit engines</summary>

`pipeline plan` respects `--exclude-pool` and global/project/repository `excluded_pools` to pair distinct provider families (including alias and prefix normalization). `pipeline check` enforces `static-audit`, provider diversity verified against HMAC-signed `ledger.jsonl` completion events (rejecting unsigned `record-worker` entries) bound by `tree_hash`, `mode`, and `model-family`, consecutive empty-round halting (`max_empty_rounds = 2`), fresh signed attestations (`--require-attestation`), strict formal verification (`--require-verify`, keeping JSON stdout unpolluted), and human gates derived from porcelain `-z` renames and `--base` commit diffs, emitting a signed `MergeReceipt` when ready.

`pipeline check` splits path identifiers at separators, punctuation, camelCase and PascalCase boundaries. It also checks stems with trailing digits removed. `login.rs`, `userAuth.ts` and `oauth2.rs` trigger `auth`. `author.rs` and `tokenize.rs` do not. `accountClose.ts` triggers `close` while `disclose.rs` does not. Custom rules containing a slash require consecutive complete path segments. Path-name human gates alone cannot defend against adversarial file renaming.

```sh
chain-home pipeline plan --tier deep --workdir . --json
chain-home pipeline approve --workdir . --gate auth --reason "Auth change reviewed"
chain-home pipeline check --workdir . --tier deep --base origin/main \
  --impl-pool openai --audit-pool agy-gemini \
  --impl-run-id ORCH-... --audit-run-id ORCH-... \
  --empty-rounds 0 --require-attestation --require-verify \
  --emit-receipt /tmp/merge-receipt.json --json
```

`--emit-receipt` must point outside the certified repository. Passing a gate with a signed approval from `pipeline approve` records `humanApprovalMode: "signed_approval"`; runs with no triggered gates record `"none"`. The legacy `--approve-gate` flag alone cannot approve a gate without a signed approval receipt.

All five audit engines are strictly report-only and never edit or delete target files (legacy standalone names `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, and `garden` remain as hidden backward-compatible aliases):

```sh
chain-home audit history --days 30 --limit 15 --json
chain-home audit slop . --max-files 500 --min-dup-lines 8 --json
chain-home audit tests . --days 30 --cmd "cargo test --lib" --runs 3 --timeout-sec 120 --json
chain-home bug-check . --full --tools --fail-on p0
chain-home audit skills .
chain-home audit all . --days 7 --json
```

- `audit history`: reads strictly `ledger.jsonl` and `deletion-audit.jsonl` (non-symlink, 16 MiB cap, malformed-line count reported) to rank engine and workdir bottlenecks, `write_runs` no-change rate, and p95 latency. Claude session history and project memory are excluded.
- `audit slop`: runs zero-token detectors for tautological tests (including nested parens and 3-arg `assert_eq!`), no-op wrappers, non-overlapping 3x duplicate blocks (exposing `truncated`), comment-restating-code, suppressions/markers, and 4+ boolean-field `implicit_state_machine` types, paired with a built-in Defender word-boundary reference check.
- `audit tests`: protects tests touched by regression-fix commits over the last N days as `Keep`, measures empirical runtime medians and flakiness via `--cmd`/`--runs` (1 to 10 runs in isolated process groups with timeout kill), and requires human approval for every recommendation.
- `bug-check`: scans Rust, Swift, Kotlin, JS/TS, HTML, Python, Go, and Shell for 42 empirical bug patterns across 10 categories (`error_handling`, `crash_unwrap`, `encoding_locale`, `concurrency`, `bounds_timeout`, `security_web`, `filesystem_integrity`, `memory_ffi_leak`, `logic_numeric`, `debug_hygiene`) in default `diff` mode or `--full` mode with non-developer-friendly Korean `이유:` and `조치:` explanations. Pass `--tools` to also run auto-detected installed read-only compilers and linters under a process-group timeout (`--timeout-sec`). Defaults to `--fail-on none` (exit 0 report-only); pass `--fail-on p0|p1|p2` to fail on matching severities or tool failures.
- `audit skills` checks skill and rule length, mechanical checks embedded in prose, and duplicate instructions. Running `chain-home audit skills .` on the bundled 4.2.1 rules and skills reports 0 findings (`findings=0`).
- `audit all` (subcommand alias `audit garden`) summarizes all five audits with external tools disabled for `bug-check`.

</details>

<details>
<summary>4. 3-layer deletion and dataset watch, static audit, and automerge gate</summary>

Configure strict hooks and deletion/dataset watch in user `config.toml` or `local.toml`. Repository `.chain-home.toml` files cannot weaken `[deletion_watch]`, `[deletion_watch.dataset]`, or `[quota]`.

```toml
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 1

[deletion_watch]
enabled = true
mode = "deny" # deny | ask | audit | off
hosts = ["claude"]
stop_on_unreported = true

[deletion_watch.dataset]
enabled = true
min_row_drop = 1
min_row_drop_percent = 0
field_shrink_min_chars = 64
field_shrink_min_percent = 20
non_empty_drop_min = 1
```

- Layer 1 (`PreToolUse`): blocks (`deny`), prompts (`ask`), or records (`audit`) shell, PowerShell, inline Python/Node/Bun/Deno/Perl/Ruby/osascript, Redis/Mongo, `git -c alias.*`, `xargs`, pipe, `Write` gutting, and MCP delete tools.
- Layer 2 (`PostToolUse`): detects working-tree and commit-range silent deletions/truncations, symlink and non-regular type replacements (`dataset_type_changed`, `file_type_changed`, `deleted_file`), and dataset losses across JSON, JSONL, CSV, TSV, read-only SQLite (with `-wal`/`-shm`/`-journal` sidecar checks), and multi-sheet XLSX. On Unix, the O(1) skip signature includes `inode` and `ctime` to block same-size `mtime` restore bypasses; non-Unix and legacy baselines fail closed by re-fingerprinting.
- Layer 3 (`Stop`): blocks exit on unreported deletions or dataset shrinkage (checking disclosure keywords including `omitted`) and writes `deletion-audit` JSONL (`0o600`, SHA-256 hashed session IDs, secret redaction).

```sh
chain-home audit deletions --limit 50 --blocked-only --json
chain-home audit dataset before.xlsx after.xlsx --json
chain-home audit dataset --git data/items.csv --base HEAD --json
```

`audit dataset` exits 0 on pass, 1 on loss/shrinkage, and 2 on error or skipped inputs (legacy `deletion-audit` and `dataset-diff` remain as hidden backward-compatible aliases).

`static-audit` compares HEAD to the working tree (including untracked files) by default; `--cached` preserves `GIT_INDEX_FILE` (for partial-commit hooks) and checks staged contents against the indexed `.chain-home.toml`. `--base origin/main` or `--base A...B` compares against the merge base.

| Default rule | What it checks | Allow for one run |
| --- | --- | --- |
| `new_md` | New Markdown files outside allowed prefixes (`docs/verification/`) | `--allow-new-md` |
| `forbidden_style` | Added bold markup and long dashes in prose and source comments | `--allow-style` |
| `workaround_comment` | Workaround comments and zero-delay timer calls | `--allow-workaround` |
| `test_weakening` | Skipped tests and always-true assertions | `--allow-test-weakening` |
| `proof_weakening` | Proof gaps, contradictory assumptions, and commented TLC invariants | User config only |
| `branding_injection` | AI attribution and stock disclaimers | `--allow-branding` |

```toml
[static_audit]
forbidden_style = true
allowed_new_md_prefixes = ["docs/verification/"]

[[static_audit.custom_rules]]
id = "debug-output"
path_pattern = '\.rs$'
pattern = '\bdbg!\s*\('
message = "Remove debug output before review"
```

`chain-home check-automerge . --base main` defaults to passing static audit, at most 5 changed files, and at most 200 added plus deleted lines. Risky paths, protected paths, mass deletions, binaries, files over 512 KiB, and 4 or more new verification templates escalate one-way to `MANUAL_REVIEW_REQUIRED`. When trusted `[bug_fix_gate]` (`enabled = true`, `block_automerge = true`) is enabled, unresolved `bug-check` findings at or above `fail_on` also escalate to manual review. Exit codes: 0 pass, 1 findings/manual review, 2 error.

```toml
[bug_fix_gate]
enabled = true
hosts = ["claude", "antigravity"]
fail_on = "p1" # none | p0 | p1 | p2
block_deferred_response = true
max_retries = 2 # 1..=3
enforce_on_write_workers = true
block_automerge = true
exclude_rules = []
```

`[bug_fix_gate]` is loaded strictly from trusted user `config.toml`/`local.toml` and cannot be disabled or weakened by untrusted `.chain-home.toml` (`local.toml` replaces `exclude_rules`). The `Stop` hook blocks dirty diff bugs and Korean/English partial-fix or deferred-bug claims (skipping negations, code fences, inline code, blockquotes, and exempt paths) with a `max_retries` loop cap. Write workers run the same gate via `chain-home run --bug-gate p1` or trusted config and retry with `HandoffReason::BugGateFailed` bundles.

</details>

<details>
<summary>5. Tiers, quota pools, parallel allocation, boosts, and global modes</summary>

```sh
chain-home quota
chain-home quota status --json --refresh
chain-home engines --json
chain-home run --tier fast --mode readonly --workdir . --prompt "Review the current diff."
```

Four core pools (`openai`, `agy-gemini`, `agy-3p`, `anthropic`) track usage alongside the dedicated `security` pool (`anthropic-mythos`, labeled Fable/Mythos in text/UI). `openai` queries the official `codex app-server` JSON-RPC (`codex-app-server`, zero tokens, 8s timeout, 5m cache) and Codex session logs; `agy-gemini`/`agy-3p` use `agy usage --json` (12s timeout, 5m cache); `anthropic` uses Claude rejections, live stream frames, and optional `orca account list --json` (8s timeout, 5m cache, no PII stored).

Trusted `[quota]` flags in user `config.toml`:

- `disable_claude_probe` (`CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE=1`): disables both Claude session and Orca quota probes
- `disable_orca_quota_probe = true` (`CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE=1`): disables Orca quota probes only
- `disable_codex_probe = true` (`CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1`): disables the Codex `app-server` quota probe
- `CHAIN_HOME_DISABLE_AGY_PROBE=1`, `CHAIN_HOME_DISABLE_ORCA_PROBE=1`: disables agy or Orca calls across commands

Automatic probes turn `stale` after 30 minutes (or 5 minutes in retry backoff) and route as unknown. Unsuccessful Orca/agy probes back off for 45 seconds.

Parallel allocation and path ownership:

```sh
chain-home allocate --tier deep --tasks 4 --reserve --json
chain-home allocate --tier deep --tasks 2 --reserve --path src/api --json
chain-home allocate --release <RESERVATION_ID>
chain-home allocate --clear-reservations
```

`--reserve` holds slots for 120 seconds by default (max 128). `--path` blocks overlapping ancestor/descendant reservations using Unicode NFC, case-folding, and symlink normalization. `run --allowed-path <dir>` requires a Git repository and saves out-of-scope patches under `scope-patches/` (max 50 kept, secret-redacted, 4 MiB cap) before exiting with `SCOPE_VIOLATION`. Configure defaults under `[allocation]` (`max_concurrent_per_pool`, `max_total_concurrent`, `min_remaining_percent`, `reservation_ttl_sec`, `active_load_penalty`, `pool_max_concurrent`).

Burn rate divides used fraction by elapsed fraction and adjusts scores by up to 15 points within a tier. Weekly remaining at or below 20% or a fast weekly pace blocks bonuses; `security` and `anthropic-mythos` always get zero adjustment.

Manual overrides and runtime boosts:

```sh
chain-home quota set openai 35 --until 2030-01-01T00:00:00Z --note "reserved"
chain-home quota clear openai
chain-home quota boost
chain-home quota boost openai --scope pool --until 2h
chain-home quota boost claude --scope engine --score 50 --max-slots 6 --until 1d
chain-home quota boost openai --scope pool --extend --until 2h
chain-home quota boost --extend
chain-home quota boost --clear-all
```

Boosts live in `boosts.json` and leave real `quota.json` values intact. Cooldowns and the 5% floor block boosts; between 5% and 15%, slot requests cap at 2. Duration bounds are 60s to 30 days, bonus caps at 200, and slot target caps at 16. Loopback `POST /api/boost` (`X-Chain-Home-Action: boost`) supports `set`, `extend`, `extendAll`, `clear`, and `clearAll`.

Global session modes (`modes`):

```sh
chain-home modes
chain-home modes --claude-ultracode on
chain-home modes --gpt-persistent on
chain-home modes --sync
chain-home modes --clear-all
```

Modes persist in `~/.config/chain-home/modes.json` with backups under `backups/` and fail closed on corrupt JSON or unknown fields. `Claude UltraCode` ON applies `"ultracode":true` and `--effort xhigh` to non-haiku `write` Claude workers while `SessionStart` injects dynamic context. `GPT Persistent` (alias `--gpt-astra-persistent`) auto-detects `"persistent"` support from `~/.codex/models_cache.json` (falling back to `gpt-6.3-astra`) and injects `model_reasoning_effort="persistent"` for supported `write` workers. Loopback `POST /api/modes` requires `X-Chain-Home-Action: modes`.

</details>

<details>
<summary>6. Workflow harness, stall monitoring, downgrade detection, Web UI, and UDS IPC</summary>

Workflow harness:

```sh
chain-home preflight --tier fast --workdir . --json
chain-home run --tier fast --mode write --workdir . --prompt "Fix with check" \
  --gate "./check" --gate-retries 2 --escalate
chain-home run --tier fast --mode readonly --workdir . --untrusted --prompt "Analyze external repo"
chain-home run --tier fast --mode write --workdir . --untrusted --isolated --gate "./check" --prompt "Isolated fix"
chain-home handoff --json
```

`--untrusted` blocks write/gate runs unless `--isolated` or `CHAIN_HOME_ISOLATED=1` is present, disables Turn-0 and raw output, and writes opaque hashed labels (`file-<12hex>`, `untrusted`) plus verified `sha256` hashes to handoffs.

Stall monitoring (`watch`) and downgrade detection:

```toml
[watchdog]
enabled = true
stall_timeout_sec = 600
check_interval_sec = 60
wake_cooldown_sec = 300
max_wakes_per_session = 2
worker_max_stall_retries = 1
auto_wake_in_ui = false
```

Preview actions with `chain-home watch --wake --dry-run` and loop with `--daemon`. Defaults send `nudge` after 10 minutes idle, `interrupt` after another 5 minutes, and `escalate` 5 minutes later; manual force wakes use `chain-home watch --target dispatch:example --force-wake` (defaults to immediate interrupt; pass `--nudge` for a non-interrupting check). `run` monitors combined stdout/stderr silence per engine `idle_timeout_sec` (0 disables) or global settings, rerouting readonly or unchanged writes to another pool and halting changed writes or exhausted retries with `[ORCH-STALL-HALT]` (exit 124).

Claude `stream-json` checks main-session `assistant` frames only for model downgrades while keeping subagent rate-limit rejections for cooldowns. Codex and `openai`/`openai-*` CLI wrappers inspect local rollout `token_usage_record.payload.model` (falling back to `turn_context.payload.model`, treating `-YYYY-MM-DD` suffixes as equivalent). Downgrades emit `[ORCH-MODEL-DOWNGRADE]` and reroute readonly or unchanged `--tier` writes across provider families (`[ORCH-DOWNGRADE-REROUTE]`).

Local Web UI and Unix socket IPC:

- Default URL `http://127.0.0.1:7420` (or `--port 0`), 3-second polling, offline export via `--snapshot out.html`, `--json`, and `--no-orca`.
- On Unix, binds a `0o600` socket (`ch.sock`, max 100-byte path) inside a `0o700` directory. Supports `--socket <FILE>`, `--no-socket`, and `--no-tcp` (Unix only, disables TCP loopback).
- `chain-home ui --open` places a single-use nonce in the URL fragment `/#bootstrap=<nonce>`. It expires after 60 seconds. `GET /` leaves `<meta name="chain-home-token">` empty. The dashboard exchanges the nonce via `POST /api/unlock`, which sets the session cookie, and stores the returned token in origin-scoped `sessionStorage`. Direct visits can use the `제어 잠금 해제` button. TCP controls require the `HttpOnly; SameSite=Strict` session cookie (`chain_home_session`) and a 256-bit per-process token. The dashboard sends the session cookie, `X-Chain-Home-Action`, and `X-Chain-Home-Token` on POSTs to `/api/controls`, `/api/modes`, `/api/boost` and `/api/wake`. A missing, incorrect or duplicate cookie or token returns JSON with `403 Forbidden`. Reload or unlock again after a restart. The token is empty in `--snapshot` exports.
- `ch.sock` relies on socket permissions and requires the action header without a token. Both transports check browser origin headers. TCP also checks the port.
- `/api/controls` returns `429 Too Many Requests` for 10 seconds after approval or 30 seconds after cancellation or timeout. If `local.toml` or a selected `settings.json` changes during approval, the server returns `409 Conflict` without writing either file. Refresh and review the changes before retrying.
- Place optional `.chain-home-milestones.json` in the repo root or workdir to show milestone progress on the dashboard.

</details>

<details>
<summary>7. Launch checklist, formal verification, provider switching, reports, TOML config, and internal hooks</summary>

Launch checklist and formal verification:

```sh
chain-home checklist --mode dev --diff HEAD~1
chain-home checklist --mode release --strict-p0 --format json
chain-home checklist --record-pass 20,27 --evidence "tests reviewed"
chain-home checklist --attest 39 --by owner --ttl-days 90
chain-home verify . --json
```

`checklist` filters 50 items and runs 28 static checks (including #20 empty `catch`/`except: pass`/crash risks and #27 files over 1,000 lines and warning suppressions). Shared quality rules live in [diff-auditor](agents/diff-auditor.md) and [lint-boundary checklist](templates/verification-standard/lint-boundary.checklist.md).

`verify` discovers TLA+ (`TLA2TOOLS_JAR` and Java), Rust Kani, and Lean 4 checks. Both normal models and deliberate bug mutants must pass (invariant violations observed on bug configs): [RunnerGuard statechart](docs/verification/statecharts/RunnerGuard.md), [TxPipelineGuard statechart](docs/verification/statecharts/TxPipelineGuard.md). `scaffold` installs the five verification templates ([template guide](templates/verification-standard/README.md)).

Provider switching and anonymous reports:

```sh
chain-home init --provider-neutral --dry-run
chain-home init --provider-neutral
chain-home report --format markdown --coarse-time
```

`report` prints the last 30 days (or `--since-days 0`) of downgrades, deletion guards, readonly changes, and cached quota without paths, code, prompts, or IDs. `--coarse-time` reduces incident and reset timestamps to UTC dates.

CLI workers and configuration precedence

```sh
chain-home run --tier fast --mode readonly --workdir . --prompt "Review the current diff."
chain-home run --tier deep --mode readonly --workdir . --prompt-file task.txt
```

Settings load in order from built-in defaults, optional plugin `projects.json`, `~/.config/chain-home/config.toml`, `local.toml`, and repo `.chain-home.toml` (strengthen-only). Override the user config directory with `CHAIN_HOME_CONFIG_DIR` or `XDG_CONFIG_HOME`.

```toml
[auto_detect]
min_git_tracked_files = 30

[engines.review-cli]
kind = "cli"
command = "claude"
args = ["-p"]
args_readonly = ["--permission-mode", "plan", "--tools", "Read,Grep,Glob"]
args_write = ["--permission-mode", "acceptEdits"]
leaf_token = true
limit_pattern = "(?i)rate limit|quota"
```

Internal host integration commands:

| Invocation | Purpose |
| --- | --- |
| `chain-home hook EVENT [--host HOST]` | Process host event JSON on stdin (`auto`, `claude`, `antigravity`, `cursor`; events `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`). |
| `chain-home record-worker --event worker_start --run-id ID` | Log external worker start and completion (`worker_run --change-verdict`). |
| `chain-home leaf-token issue --run-id ID --mode write --workdir .` | Issue a scoped write token; revoke with `leaf-token revoke --run-id ID`. |
| `chain-home resolve-path PATH` | Resolve home directories, relative paths, and existing symlinks. |
| `chain-home --self-test` | Run isolated end-to-end checks across default, strict, and subsystems through v4.2.0. |

</details>

## Versions and license

Versions follow SemVer `x.x.x`. [Changelog](CHANGELOG.md), [release procedure](RELEASING.md)

Licensed under `MIT OR Apache-2.0`. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
