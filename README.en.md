# Chain Home Command 3.0.0

Once installed, connected, and started with the local Web UI (`chain-home ui --open --watch`), protection, routing, stall monitoring, and pre-commit checks run mostly in the background. Day-to-day use comes down to a few buttons in the Web UI, so you do not need to memorize CLI flags.

[한국어 문서](README.md)

![Chain Home Control dashboard](assets/dashboard-preview.png)

## At a glance: background automation vs Web UI controls

### Runs automatically in the background

- Protected-path and destructive-command guard: the `PreToolUse` hook blocks writes and worker launches in protected paths, direct worker CLI calls inside managed repositories, and common destructive shell commands (`rm`, `truncate`, `rsync`, `curl -o/-O`, `find -delete`, and recursive deletion of ancestor directories containing protected paths).
- 3-layer deletion surveillance (`[deletion_watch]`): watches `PreToolUse` (shell, script, Git, DB, HTTP, MCP, and destructive overwrite/gutting in `deny`, `ask`, `audit`, or `off` mode), `PostToolUse` (baseline snapshot silent deletion and `[deletion_watch.dataset]` row/column/field shrinkage detection), and `Stop` (blocks exit when deletions or dataset losses are unreported). Inspect entries with `chain-home deletion-audit` and compare datasets directly with `chain-home dataset-diff`.
- Quota- and pace-aware worker routing: `run --tier` and `allocate` choose engines across the four pools (`openai`, `agy-gemini`, `agy-3p`, `anthropic`) using remaining quota, burn rate, active workers, and reservations, falling back within the same tier when a pool hits its limit.
- Downgrade and excessive-deletion detection: checks Claude main-session `stream-json` frames and Codex local rollout logs for silent downgrades and excessive deletions, rerouting safely when the working tree is unchanged.
- Stall monitoring and live workflow tracking: detects stalled CLI workers and Orca sessions, nudges, interrupts, and escalates in order, and reads active Claude `subagents/workflows/` state (phase progress, subagent status, latest tool, changed files) in Web UI and `watch --json` to prevent false stall alerts while background subagents run.
- Zero-token pre-commit audit: when `--pre-commit` is installed, every `git commit` runs `chain-home static-audit --cached .` without calling a model.
- Trusted verification attestation (`v2.11.0`): only trusted `verify_cmd` runs produce `OFFICIAL` attestations, while ad-hoc `--gate` commands stay `ADVISORY`. Attestations bind a temporary-index Git tree hash, exclude-rules hash, and `test_files_changed`, with optional `--clean-verify` isolated checkout execution.
- Path ownership guard (`v2.11.0`): `allocate --reserve --path <dir>` blocks overlapping directory reservations with Unicode/case/symlink normalization, and `run --allowed-path <dir>` blocks out-of-scope edits before running gates, preserving the patch under `scope-patches/` with `SCOPE_VIOLATION` and zero auto-revert.
- Conservative escalation and untrusted handoff isolation (`v2.11.0`): `check-automerge` escalates protected paths and mass deletions one-way to manual review (non-escalation is explicitly not a safety proof), and `run --untrusted` fails closed on write/gate runs unless `--isolated` or `CHAIN_HOME_ISOLATED=1` is set while stripping raw text and anonymizing paths to opaque hashed labels in handoffs.

### Buttons you click in the Web UI

- Session mode toggles: turn `Claude UltraCode` and `GPT Persistent` ON or OFF in one click. Settings persist in `~/.config/chain-home/modes.json` and sync to global CLI configs (`ultracode` and `effortLevel: "xhigh"` in `~/.claude/settings.json`, plus `~/.codex/config.toml`), restoring previous values when OFF. When UltraCode is ON, `run` passes `--effort xhigh`, `allocate --json` exposes `ultracode` and `recommendedEffort` hints, and the Claude `SessionStart` hook injects dynamic context.
- Runtime boost: pick 2, 4, or 8 hours and click a pool's boost button or an engine name to temporarily raise routing score and target slots, or clear it. Real quota values in `quota.json` stay untouched.
- Force wake: click `강제기상` on a stalled session badge to send an immediate wake request (adding an interrupt signal after the first wake).
- Refresh: trigger one extra manual poll after the current cycle on the dashboard that auto-refreshes every three seconds.

## 3-step quick start

### 1. Install

Install Git, then install the single `chain-home` executable with one of the options below.

| Environment | Installation |
| --- | --- |
| macOS or GNU/Linux | Run `bash install.sh` and add `$HOME/.local/bin` to `PATH`. Pin a version with `bash install.sh --version 2.11.0 --prefix "$HOME/bin"`. |
| Windows x64 | Run `.\install.ps1` in PowerShell. Pin a version with `.\install.ps1 -Version 2.11.0`. |
| Rust 1.89+ | `cargo install --locked --git https://github.com/conlabx1/chain-home-command` |
| Manual | Download the archive for your OS and CPU from [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases), verify its SHA-256 against `SHA256SUMS.txt`, and put the binary on `PATH`. |

### 2. Connect your repository and hosts (once)

```sh
chain-home init --mode full --host all
chain-home init --pre-commit
```

For zero-token audits only, run `chain-home init` to install `lite` mode. Auto detection starts at 30 tracked Git files; in smaller repositories, run `touch .chain-home` at the root.

### 3. Start the local Web UI

```sh
chain-home ui --open --watch
```

This starts the loopback dashboard with background stall monitoring and auto-wake enabled. If port 7420 is busy, add `--port 0`. On multi-user Unix hosts, pass `chain-home ui --no-tcp` to disable TCP loopback and listen only on the Unix socket (`ch.sock`).

## CLI commands to run when needed

| Command | When to use it |
| --- | --- |
| `chain-home static-audit .` | Run fast regex and string first-pass checks on a diff with no model or API key. |
| `chain-home checklist --mode release` | Check applicable launch checklist items (out of 50) and static warnings. |
| `chain-home verify .` | Run discovered TLA+, Kani, and Lean 4 checks using locally installed tools. |
| `chain-home report` | View an anonymous report of the last 30 days of downgrades, deletion guards, readonly changes, and cached quota. |
| `chain-home status` | Inspect ledger statistics, no-change rates, blocked actions, and recent events. |
| `chain-home deletion-audit` | Inspect 3-layer deletion watch audit entries (`--limit`, `--blocked-only`, `--json`). |
| `chain-home dataset-diff` | Compare JSON, JSONL, CSV, TSV, SQLite, or XLSX datasets for row loss, dropped sheets/columns, and field emptying/shrinkage (`<BEFORE> <AFTER>` or `--git <PATH> [--base <REF>]`). |
| `chain-home policy show` | Inspect effective capabilities from trusted `[policy]` (`fs_write`, `network`, `max_deletions`, and `require_human_gate` are enforced when sandbox/tx/pipeline are active; `shell` and `dataset_mutate` are declarative metadata, while dataset mutations are guarded by `[deletion_watch.dataset]`). |
| `chain-home receipt verify` | Verify HMAC-SHA256 signed receipts and `VerificationAttestation` integrity (`key-id` also supported). |
| `chain-home sandbox check` | Inspect macOS Seatbelt / Linux `bwrap` availability and rendered profile (`run --sandbox off|auto|enforce`). |
| `chain-home pipeline plan|check` | Plan cross-vendor audit pairs, enforce human gates and empty-round limits, and emit signed `MergeReceipt` files. |
| `chain-home audit-history` | Measure bottlenecks solely from `ledger.jsonl` and `deletion-audit.jsonl` (explicitly excludes Claude history/memory). |
| `chain-home slop-audit` | Run zero-token report-only slop detection paired with built-in Defender reference checks. |
| `chain-home test-audit` | Run report-only test auditing with 30-day regression-catcher protection and N-run flake detection. |

Commands such as `run`, `allocate`, `watch`, `modes`, `quota`, `engines`, `check`, `check-automerge`, `scaffold`, and `hook` are normally called behind the scenes by hooks, agents, and the Web UI, or manually for advanced control.

## Known limits

- The protected-path shell guard is a mistake-prevention guardrail, not an OS sandbox or full shell interpreter. Dynamic scripts such as `node -e`, indirect `eval`, or arbitrary subprograms can still bypass static inspection, so pair it with OS sandboxing or filesystem permissions when hard isolation is required.
- `static-audit` performs fast regex and string first-pass analysis rather than full AST parsing. Binaries, files larger than 512 KiB, submodules, unmerged entries, and unreadable files are skipped from content scanning and exposed via `scanned_files`, `skipped_files`, `skip_reasons`, and `coverage_complete`.
- `verify` uses TLA+ to model protocol state machines and Kani to check small pure contract functions in `src/contracts.rs`. Neither automatically proves arbitrary OS or subprocess runtime behavior such as `/bin/kill` flag parsing.
- `checklist` token-saving figures are heuristic estimates against a fixed `22,500`-token baseline, not measured runtime savings.

## Detailed reference

<details>
<summary>Install options, host setup (Claude, Antigravity, Codex), and GitHub Actions</summary>

Both installer scripts download the latest release by default and verify its SHA-256. On macOS and GNU/Linux, set `CHAIN_HOME_INSTALL_DIR` to change the default destination. The Windows installer adds `$env:LOCALAPPDATA\ChainHome\bin` to the current session and user `PATH`.

`SHA256SUMS.txt` checks download integrity. For releases built with the provenance-enabled workflow, you can optionally verify GitHub Actions build provenance with `gh attestation verify` against either a downloaded archive (`.tar.gz` or `.zip`) or the installed binary:

```sh
gh attestation verify chain-home-<target>.tar.gz --repo conlabx1/chain-home-command
gh attestation verify "$(command -v chain-home)" --repo conlabx1/chain-home-command
```

After an upgrade, rerun `chain-home init --mode full` to update the selected hosts’ hook binaries automatically. It leaves identical binaries untouched and requires no `--force` flag.

You can also connect each host separately from the root of the Git repository:

A. Zero-token checks only (`lite` mode installs configuration, host skills, and verification templates):

```sh
chain-home init
chain-home static-audit .
```

B. Connect Claude Code hooks (merges `PreToolUse` and `SessionStart` while preserving existing Claude settings):

```sh
chain-home init --mode full --host claude --dry-run
chain-home init --mode full --host claude
chain-home check .
```

C. Connect the Antigravity plugin (registers `PreToolUse`, allows read-only queries such as `agy usage --json`):

```sh
chain-home init --mode full --host antigravity
chain-home check .
```

Older hook registrations can remain after an upgrade.

D. Add Codex rules and check staged changes (merges rules into `AGENTS.md` and installs `.chain-home.toml`):

```sh
chain-home init --mode full --host codex
chain-home init --pre-commit --dry-run
chain-home init --pre-commit
```

The optional `--pre-commit` flag also works in `lite` mode. It uses the Git hooks directory and runs `chain-home static-audit --cached .` on staged changes. It preserves a custom hook unless you pass `--force`. To keep your existing hook, add `chain-home static-audit --cached . || exit $?` to it.

Direct edits are enabled and the stop gate is off by default. Fresh full installations register only `PreToolUse`. Alongside redirections, Git and Python writes, and PowerShell cmdlets, the protected-path shell guard inspects `rm`, `truncate`, `rsync`, `curl -o/-O`, `find -delete`, and recursive deletion of ancestor directories containing protected paths (`rm -rf .`, `find . -delete`, `rsync --delete`).

This GitHub Actions example checks PRs against `main`. It checks out the PR head with full history so Git can find the common ancestor.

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

Everyday and helper command summary:

| Command | Purpose |
| --- | --- |
| `init` | Set up a repository. Choose its path with `--target-dir` and the host with `--host` (default `all`). Preview changes with `--dry-run`. `--no-scaffold` skips the `docs/verification/` templates, and `--opt-in` creates a new `config.toml` with auto detection disabled. |
| `static-audit [PATH]` | Run fast regex and string first-pass checks on a diff before committing. `--json` reports findings along with `scanned_files`, `skipped_files`, `skip_reasons`, and `coverage_complete`. |
| `check-automerge [PATH]` | Check merge eligibility and see why a change needs manual review. Alias: `automerge`. |
| `run` | Start a worker with `--tier` or `--engine`, `--mode`, `--workdir` and either `--prompt` or `--prompt-file`. |
| `watch` | Check CLI worker and Orca session stalls and request wakeups. |
| `ui` | View quotas, workers, milestones and recent runs on the local dashboard. |
| `status [--limit N] [--json]` | See worker statistics across the ledger, the share of runs with no changes, blocked actions, and recent events. |
| `check [PATH] [--json]` | See whether the guard applies to a path and why. |
| `engines [--json]` | List engines, models, tiers, pools, remaining quota, cooldowns, aliases, and fallbacks. |
| `quota status [--json] [--refresh] [--no-orca]` | Inspect quota, reset times, and run counts over five hours and seven days. |
| `modes [--claude-ultracode on\|off] [--gpt-astra-persistent\|--gpt-persistent on\|off] [--clear-all] [--sync] [--json]` | Inspect or toggle modes that sync global CLI settings and set worker arguments. |
| `scaffold [DIR]` | Create five verification templates and a guide in `docs/verification/`. Use `--force` to replace existing templates or `--dry-run` to preview changes. [Template guide](templates/verification-standard/README.md) |

</details>

<details>
<summary>Tiers, quota pools, parallel allocation, burn rate, and manual overrides</summary>

```sh
chain-home quota
chain-home quota status --json --refresh
chain-home engines
chain-home run --tier fast --mode readonly --workdir . --prompt "Review the current diff."
```

Four core pools track usage without spending model tokens. `openai` reads five-hour and weekly limits from the Codex `app-server` RPC probe (`codex-app-server`, 8-second timeout, 5-minute cache) and Codex sessions. `agy-gemini` and `agy-3p` use `agy usage --json`. `anthropic` uses Claude session rejections and live stream events. The dashboard and text output of `quota` and `engines` label the separate pool Fable/Mythos. Use `anthropic-mythos` in JSON, TOML, `quota set`, `quota clear` and routing. Missing readings appear as `unknown`.

When the Orca CLI is available, `orca account list --json` supplies session and weekly limits for both Claude pools. The cache stores quota readings without account details. The query times out after eight seconds and reuses valid results for five minutes. Even with `--refresh`, active manual settings, fallback cooldowns and stream readings at least as recent as the reported Orca update take precedence.

Use `chain-home quota --no-orca` to skip the Orca call and retain cached readings. Set `CHAIN_HOME_DISABLE_ORCA_PROBE=1` to disable Orca calls across commands or `ORCA_CLI_COMMAND` to select the executable. In user `config.toml`, `[quota]` also supports `disable_claude_probe = true` (or `CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE=1`, disabling both Claude session and Orca quota probes while keeping Codex quota), `disable_orca_quota_probe = true` (or `CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE=1`, disabling Orca quota probes only), and `disable_codex_probe = true` (or `CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1`, disabling the Codex `app-server` quota probe); repository `.chain-home.toml` cannot weaken these settings.

The Antigravity probe times out after 12 seconds and reuses valid readings for both pools for five minutes. Use `--refresh` to bypass the cache or `CHAIN_HOME_DISABLE_AGY_PROBE=1` to disable the probe. Set `CHAIN_HOME_CODEX_HOME` or `CHAIN_HOME_CLAUDE_HOME` to override `~/.codex` or `~/.claude`.

The dashboard uses `updatedAt` to show the age of each reading. Automatic probes become `stale` after 30 minutes, or after 5 minutes during retry backoff. Routing treats stale readings as unknown and still respects cooldowns.

Unsuccessful Orca and agy usage probes pause automatic retries for 45 seconds. The dashboard reuses Orca worktree results for 15 seconds on success and 45 seconds on failure. Manual refresh and `--refresh` retry immediately. A fallback tier mismatch prints `[ORCH-FALLBACK-SKIP]` with both tiers to stderr.

The following example configures engines in `~/.config/chain-home/config.toml`.

```toml
[engines.codex]
tier = "fast"
quota_threshold = 80
priority = 0

[engines.claude]
tier = "fast"
args = ["-p", "--verbose", "--output-format", "stream-json"]

[engines.agy]
tier = "deep"
provider_pool = "agy-gemini"
```

1. The router stays within the requested tier. If no engine is assigned to the requested `lite`, `fast`, or `deep` tier, `auto` considers only unassigned engines. The `security` tier requires a dedicated engine. Reserve `claude-mythos` for security audits and difficult vulnerability fixes.
2. The router ranks ready engines by remaining quota, runs in the last five hours, pace and priority. Usage at or above `quota_threshold` (80 by default) moves an engine behind healthy candidates. Lower `priority` values improve its score. Empty pools and pools in cooldown are excluded.
3. `[ORCH-ROUTE]` on stderr shows the selection and any known pace adjustment. When a worker hits a limit, its pool enters cooldown until reset or for 30 minutes if the reset is unknown. The runner tries an eligible `fallback_engine` in the same tier first, then other candidates in that tier. `[ORCH-FALLBACK]` shows each switch.

Planning and reserving parallel work (`allocate`):

`allocate` plans assignments for ready engines without launching workers. It defaults to the `deep` tier and `write` mode. Use `--mode readonly` for reviews or `--apply-patch` to include HTTP engines for writes.

```sh
chain-home allocate --tier deep --tasks 4
chain-home allocate --tier deep --tasks 4 --reserve --json
chain-home allocate --release <RESERVATION_ID>
```

1. Each assignment updates the load used to compare quota, pace, recent runs and priority. Omit `--tasks` to fill available primary slots within the global limit. Emergency engines with priority 100 or higher cover an explicit task shortfall. Use `--include-emergency` to consider them from the first slot.
2. The planner combines repeated `--exclude-pool` options with global, registered project and repository exclusions for `--workdir`. Use `--refresh` to refresh quota probes or `--no-orca` to skip Orca queries.
3. Use `--reserve` to hold the slots. Check `assignments` for each engine and `orcaAgent`, and `unallocatedCount` for the shortfall. Release the returned `reservationId` when workers become visible or the plan is cancelled. Reservations expire after 120 seconds by default. Up to 128 reservations can coexist. `--clear-reservations` releases all of them.
4. `run --tier` favors pools with capacity after accounting for active CLI workers, working Orca sessions outside bot homes, and reservations. The dashboard shows active, available and reserved slots per pool. Allocation also applies the global limit.

Set these defaults in your user `config.toml` or `local.toml`. The last entry is an example override of three slots for OpenAI. Repository `.chain-home.toml` files cannot change this policy.

```toml
[allocation]
max_concurrent_per_pool = 4
max_total_concurrent = 8
min_remaining_percent = 15
reservation_ttl_sec = 120
active_load_penalty = 12

[allocation.pool_max_concurrent]
openai = 3
```

Cooldown blocks allocation. Without a slot boost, fresh quota at or below the reserve threshold (15% by default) gives zero slots. Stale or unknown readings and weekly protection limit the base capacity to one slot.

Reading the burn rate:

Burn rate divides the fraction of quota used by the fraction of time elapsed. With 60% of a five-hour quota and 15% of its time left, the rate is 0.47x and slack is +45 percentage points. Slack of at least +12 points counts as surplus. A deficit of 8 points or more counts as fast. The range between them is balanced.

Pace adjusts scores by up to 15 points within a tier. Weekly quota at or below 20% or a fast weekly pace blocks bonuses. The `security` tier and `anthropic-mythos` pool always receive zero adjustment. Windows with missing resets or too little elapsed time are skipped.

The dashboard bar shows remaining pool quota. Its vertical marker shows the time left in the displayed window. Hover over the timer to see both reset times when they differ. If all active standard pools with known pace are fast, the dashboard suggests `lite` or `fast` for lightweight tasks. You choose whether to change tiers.

`quota status --json` and `ui --json` include `fiveHourResetsAt`, `weeklyResetsAt` and `pace` for each pool. When pace is unavailable, `pace.status` is `unknown` and the adjustment is zero.

Manual quota overrides:

```sh
chain-home quota set openai 35 --until 2030-01-01T00:00:00Z --note "reserved"
chain-home quota clear openai
chain-home quota clear --all
```

Use a remaining percentage from 0 to 100 and an optional expiry in Unix seconds or RFC3339 format. Clearing stored entries allows local readings to appear again.

</details>

<details>
<summary>Runtime boosts, global session modes, and loopback APIs</summary>

Runtime boosts:

Run `chain-home quota boost` to list active boosts. Specify a pool or engine to add 80 routing points and request a pool capacity of 8 slots for 4 hours by default. Boost changes update only `boosts.json` in the state directory. The real quota percentage and burn rate in `quota.json` stay unchanged.

```sh
chain-home quota boost
chain-home quota boost openai --scope pool --until 2h
chain-home quota boost claude --scope engine --score 50 --max-slots 6 --until 1d
chain-home quota boost --json
chain-home quota boost --clear claude --scope engine
chain-home quota boost --clear-all
```

1. Supply just `--score` or `--max-slots` to adjust one setting. Use minutes, hours, days, Unix seconds or an RFC3339 timestamp with `--until`. All formats allow durations from 60s to 30 days. Setting the same scope and target replaces the previous boost.
2. Pool and engine bonuses add up to 200 points. The larger slot request wins, up to 16. Only capacity gained in eligible pools raises the global limit, up to 16 or the existing limit if higher.
3. Cooldown and the 5% hard floor on fresh readings block boosts. Above 5% through 15%, the slot request is capped at 2. Routing respects `excluded_pools` and tier boundaries. An engine boost expands capacity only when that engine is eligible for the requested tier. When you omit the task count, only a positive score bonus automatically includes an emergency engine. Slot increases alone preserve its priority.
4. On the live dashboard, select 2, 4 or 8 hours and click a pool's 집중 투입 button or an available engine name once. Check expiry below the gauge and clear individual boosts or all boosts. Offline snapshots are read only.
5. `chain-home quota boost <target> --extend --until 2h` adds 2 hours to a pool or engine's current expiry (starting a default boost if the target is absent or just expired). `chain-home quota boost --extend` adds 4 hours to every active boost. On the dashboard, click `+2시간`, `+4시간`, or `+8시간` to extend one boost or `전체 +N시간` to extend all.
6. Loopback `POST /api/boost` requires a single `X-Chain-Home-Action: boost` header and a JSON body such as `{"action":"set","scope":"pool","target":"openai","durationSec":7200}`. Use `extend` or `extendAll` to extend boosts and `clear` or `clearAll` to remove them. Orca is optional.

Global CLI settings and worker modes:

Run `chain-home modes` to view or toggle modes that control global CLI settings and worker arguments. Modes persist in `~/.config/chain-home/modes.json`. Toggling a mode or running `chain-home modes --sync` migrates legacy `state/modes.json` and syncs `~/.claude/settings.json` and `~/.codex/config.toml`. Existing files are backed up in the configuration directory under `backups`. Disabling a mode restores its recorded previous value. Corrupt JSON, unknown fields, or negative timestamps fail closed without overwriting the file.

```sh
chain-home modes
chain-home modes --claude-ultracode on
chain-home modes --gpt-persistent on
chain-home modes --gpt-astra-persistent on
chain-home modes --json
chain-home modes --sync
chain-home modes --clear-all
```

1. When Claude UltraCode is on, Chain Home sets `"ultracode":false` for `readonly` Claude workers and models whose names contain `haiku`. It sets `"ultracode":true` for other `write` workers. Chain Home checks the last `--settings` before `--`. It merges the value into an inline JSON object or adds `--settings` if omitted.
2. If a custom engine's last `--settings` value is a file path or another value that is not a JSON object, Chain Home leaves it intact and logs `[ORCH-MODE-SKIP]`. With UltraCode on, `readonly` and `haiku` workers then log `mode=ultracode-off` without adding an explicit `"ultracode":false` override.
3. GPT Persistent (`--gpt-astra-persistent`, alias `--gpt-persistent`) applies to the `codex` CLI by auto-detecting models whose `supported_reasoning_levels` include `"persistent"` in `~/.codex/models_cache.json` (`CHAIN_HOME_CODEX_HOME`), including dated snapshot variants. When the cache is missing, invalid, or lacks an entry for the model, it falls back to `gpt-6.3-astra`. For `write` workers on supported models, Chain Home replaces existing `model_reasoning_effort` overrides before `--` (`-c`, `--config`, `-c=...`, `--config=...`, and `-cmodel_reasoning_effort=...`) with a single `-c model_reasoning_effort="persistent"`, preserving unrelated flags.
4. When GPT Persistent is on, `readonly` workers and models without Persistent support keep any `-c model_reasoning_effort=...` set by the Chain Home engine. Codex runs without an explicit override inherit the global `model_reasoning_effort = "persistent"` synced to `~/.codex/config.toml`.
5. Applied modes are logged to stderr as `[ORCH-MODE]` and shown as badges on active worker cards. `chain-home modes` text output also lists the detected persistent-capable models.
6. On the live dashboard, click Claude UltraCode or GPT Persistent in the session mode bar to toggle ON or OFF. The GPT Persistent tooltip reflects `persistentModels` from the snapshot. Offline snapshots disable both buttons. Loopback `POST /api/modes` requires a single `X-Chain-Home-Action: modes` header and a JSON body such as `{"claudeUltracode":true}`, `{"gptAstraPersistent":false}`, or `{"clearAll":true}`. Orca is optional.

</details>

<details>
<summary>Stall monitoring, downgrade detection (Claude, Codex), and dashboard options</summary>

Stall monitoring and wakeups:

`chain-home watch` checks active CLI workers and Orca sessions. Use `--json` for structured results, `--no-orca` for CLI workers only, and `--workdir` to select a directory. The default is the current directory.

1. Preview actions with `chain-home watch --wake --dry-run`. This queries the Orca worktree list without sending messages or changing `watchdog.json`.
2. Run `chain-home watch --wake` once or add `--daemon` to repeat until Ctrl+C. The minimum interval for `--interval-sec` is 10 seconds. The minimum stall threshold for `--timeout-sec` is one second.
3. By default, after 10 minutes of inactivity a working session gets a question (`nudge`). After another five minutes without progress it gets an interrupting handoff (`interrupt`). Five minutes later, `escalate` stops automatic wakeups and notifies the owning bot once, except in its own home. Progress or leaving the working state resets the count. Automatic wakeups skip the caller and sessions with unknown activity times.
4. Replace the sample address in `chain-home watch --target dispatch:example --force-wake` to send an immediate request. Add `--interrupt` to interrupt the session.

These defaults belong in the user's `config.toml`. Repository `.chain-home.toml` files cannot override watchdog settings.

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

`chain-home run` measures silence on both CLI output streams. An engine's `idle_timeout_sec` overrides the global threshold in seconds. Zero disables it for that engine. An omitted value uses a positive `stall_timeout_sec` when `enabled` is true. Read-only runs and writes with an unchanged Git tree prefer another pool in the same tier. Explicit engines and runs without an alternate retry the same engine. A changed write or an exhausted retry budget produces `[ORCH-STALL-HALT]` and exit code 124. Inspect `workerStalls` and `sessionWakes` with `status --json`.

Enable background wakeups with `chain-home ui --watch` or `auto_wake_in_ui = true`. Dashboard badges show idle minutes, wake count and escalation. The live `강제기상` button adds an interrupt after the first wake. `POST /api/wake` requires a loopback Host and `X-Chain-Home-Action: wake`. Any Origin must use HTTP loopback. Send up to 4096 bytes of JSON such as `{"address":"dispatch:example","interrupt":false}`.

Claude model downgrade detection:

For Claude `stream-json`, only main-session `assistant` frames count toward model downgrade checks. Subagent and sidechain frames still contribute rate-limit rejections to cooldowns. When these frames appear, the runner skips the `result.modelUsage` fallback.

Codex model downgrade detection:

For Codex and CLI wrappers in `openai` or `openai-*` pools, the runner locates the local rollout using the banner session ID or the JSON `thread.started` event. It checks every distinct `token_usage_record.payload.model` and falls back to `turn_context.payload.model` only when no usable usage model exists. An OpenAI snapshot with just a `-YYYY-MM-DD` suffix matches the requested model.

A mismatch triggers `[ORCH-MODEL-DOWNGRADE]`. An explicit `--engine` run only warns. A `--tier` run can retry on another provider in the same tier when read-only or when the Git tree is unchanged after a write attempt. Retries skip excluded pools and the entire OpenAI family. Look for `[ORCH-DOWNGRADE-REROUTE]` to confirm a retry. The original incident remains in `status --json` and `report`.

Missing session data does not trigger a warning. If the server silently routes to another model and echoes only the requested name in metadata, the client cannot detect the switch.

Local dashboard options:

Run `chain-home ui --open` to start the loopback server and open the dashboard. It refreshes every three seconds. Clicking refresh during a poll queues one manual refresh after the poll finishes. If port 7420 is busy, add `--port 0` to choose a free port. Press Ctrl+C to stop.

Use `chain-home ui --snapshot out.html` to create a new offline file or `chain-home ui --json` to print the data. Use `ui --no-orca` to skip Orca tasks, messages and Claude usage queries. Exports include local paths and run history.

Optionally place `.chain-home-milestones.json` in the repository root, working directory or a registered project. Omit `progress` to calculate it from completed steps.

```json
{"project":"Demo","milestones":[{"title":"Release","steps":[{"label":"Build","done":true},{"label":"Review","done":false}]}]}
```

</details>

<details>
<summary>Launch checklist, formal verification, provider switching, and anonymous reports</summary>

Launch checklist:

`chain-home checklist` filters 50 items by project capabilities and uses 28 local checks and saved verifications to narrow review. The default command is read-only and calls no model. Token-saving figures are heuristic estimates against a fixed `22,500`-token baseline, not measured runtime savings.

At zero token cost, #20 flags empty `catch` blocks, `except: pass` and potential crashes. #27 flags files over 1,000 lines and warning suppressions. Both checks exclude test files and stop at the first line starting with `#[cfg(test)]` in Rust. Warnings include totals and up to four example paths.

The [diff auditor](agents/diff-auditor.md) and [verification template](templates/verification-standard/lint-boundary.checklist.md) share nine quality rules covering boundary tests, typed states, resource management and other review decisions. The template includes optional `static-audit` rules to block new unchecked unwraps, forced casts and empty catch blocks.

```sh
chain-home checklist --mode dev --diff HEAD~1
chain-home checklist --mode release --format ai-brief
chain-home checklist --mode release --strict-p0 --format json
```

1. Select a repository with `--workdir` or `--repo`. Compare the last commit with `HEAD~1`. Use `WORKTREE` to include staged, unstaged and untracked paths in review selection. Static checks in Git repositories read tracked files.
2. `--format ai-brief` lists only items needing review. Use text or JSON for blockers. Release mode exits with code 2 on P0 static failures. `--strict-p0` also blocks unverified P0 items and missing or expired P0 attestations.
3. After verification, save the current HEAD with `chain-home checklist --record-pass 20,27 --evidence "tests reviewed"`. Record an owner check with `chain-home checklist --attest 39 --by owner --ttl-days 90`. Related changes invalidate these records.
4. Override the state location with `--state`. The dashboard displays counts from `docs/verification/launch-checklist-state.json` only. The `launch-checklist` skill bundled with `init` includes more examples.

Formal verification:

Run `chain-home verify .` in a trusted repository to discover TLA+ configurations, Rust Kani harnesses and Lean 4 projects. Kani and Lake can execute project code. Select `--tool tla`, `--tool kani` or `--tool lean` to narrow the scope. Use `--json` for structured results. Missing tools count as SKIP and cause failure with `--strict`. A repository without specifications reports zero checks.

TLC uses Java and the jar specified by `TLA2TOOLS_JAR`. The [RunnerGuard statechart](docs/verification/statecharts/RunnerGuard.md) describes the regular model and a deliberate fault. The faulty configuration passes only when TLC detects an invariant violation.

`chain-home scaffold` installs `feature-map.template.md` to map features to evidence, `verify-cli.contract.md` for verification command inputs and outputs, `lint-boundary.checklist.md` for lint coverage, `statechart-and-tla.template.md` for state transitions and TLA+ models, and `rust-kani-contracts.template.md` for Rust policy functions.

Switching providers and exporting anonymous reports:

```sh
chain-home init --provider-neutral --dry-run
chain-home init --provider-neutral
chain-home report --format markdown
chain-home report --since-days 7 --pool anthropic --engine claude --format json --output report.json
```

In `lite` mode, every host gets the shared rules in `AGENTS.md` without Claude hooks. Review `config.multi-provider.toml` in the user configuration directory and `.chain-home.example.toml` in the repository. Check model names and environment variables, then merge selected entries into `config.toml` and `.chain-home.toml` respectively. The same `--tier` can route between OpenAI, Gemini and Anthropic CLIs and a local OpenAI-compatible HTTP engine using `LOCAL_LLM_API_KEY`.

`chain-home report` reads the last 30 days of downgrades, deletion guards and unexpected readonly changes plus cached quota status offline. Choose `markdown` (default), `text` or `json`. Use `--since-days 0` for all history, `--pool` for pools and their engines, and `--engine` for events only. Incident lists show the latest 50 per type. Reports omit paths, code, prompts, branches, notes and run IDs, and mask custom labels. `--output` rejects protected paths.

Review event timestamps and engine counts before external sharing. `chain-home report --coarse-time` uses UTC dates for incidents and quota resets. The report generation timestamp retains its full precision.

</details>

<details>
<summary>Audit rules, merge eligibility, strict mode, worker TOML config, and hook commands</summary>

Audit rules, staged changes, and branch comparisons:

`static-audit` performs fast regex and string first-pass analysis rather than full AST parsing. Binaries, files larger than 512 KiB, submodules, unmerged entries, and unreadable files are excluded from content scanning and reported via `scanned_files`, `skipped_files`, `skip_reasons`, and `coverage_complete`. When files are skipped, text output also appends a coverage summary with per-reason counts and up to 10 skipped paths.

By default, the audit compares the working tree with HEAD and includes untracked files. `--cached` reads the staged contents from the index. A new file is included after `git add`. Later edits to that file are included the next time you stage it.

With `--cached`, both commands load `.chain-home.toml` from the Git index. Otherwise, `static-audit` uses the working tree and `check-automerge` uses the comparison baseline. If the selected snapshot has no policy file, only global settings apply.

`--base origin/main` finds the common ancestor (merge base) of HEAD and the target branch. `--base A...B` uses the common ancestor of A and B as the baseline for the current working tree, or for the index with `--cached`. An omitted endpoint defaults to HEAD. If you supply a tree ID or a single branch with no common ancestor, the audit uses the specified tree.

| Default rule | What it checks | Allow for one run |
| --- | --- | --- |
| `new_md` | New Markdown files outside allowed path prefixes | `--allow-new-md` |
| `forbidden_style` | Added bold markup and long dashes in prose and source comments | `--allow-style` |
| `workaround_comment` | Comments describing workarounds and zero-delay timer calls | `--allow-workaround` |
| `test_weakening` | Skipped tests and assertions that always pass | `--allow-test-weakening` |
| `proof_weakening` | Proof gaps, contradictory assumptions and commented TLC invariants | User configuration only |
| `branding_injection` | AI attribution and stock disclaimers | `--allow-branding` |

All six rules are enabled by default. To disable one across runs, set its key to `false` in the `[static_audit]` section of your user configuration. New Markdown is allowed under `docs/verification/` by default. Custom regex rules match added lines. Use `path_pattern` to limit a rule to particular files.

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

Merge eligibility and exit codes:

By default, `chain-home check-automerge . --base main` requires a passing static audit, at most 5 changed files, and at most 200 added plus deleted lines. A high-risk path or a newly added high-risk symbol requires manual review. Risky paths include guard settings and markers, authentication, payments, package manifests, and GitHub workflows. For renames the check covers both the old and new paths.

The static audit skips the contents of binaries and files larger than 512 KiB. The merge check returns `MANUAL_REVIEW_REQUIRED` for these files and for changes that add at least 4 verification templates at once.

`ELIGIBLE` means the diff passed these checks. The command neither runs project tests nor merges changes. Before merging, also confirm that `./check` or CI passed for the same changes.

Use `[automerge]` to adjust `max_files`, `max_lines`, and the risk patterns. Both checks exit with 0 for a pass, 1 for findings or manual review, and 2 for an execution error.

Opt into strict mode:

Place these keys before the first table in your user `config.toml` or `local.toml`. Repository `.chain-home.toml` files cannot change hook policy or worker engines.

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

The direct edit guard applies to managed projects. To enable end-of-turn checks, separately connect the host's `PostToolUse` and `Stop` events to `chain-home hook PostToolUse` and `chain-home hook Stop`. When `[deletion_watch]` is enabled, 3-layer `PreToolUse`, `PostToolUse`, and `Stop` surveillance runs even when `stop_gate_mode = "off"`, and `[deletion_watch.dataset]` automatically tracks JSON, JSONL, CSV, TSV, SQLite (including WAL sidecars), and XLSX files for row drops, dropped tables/columns, and field emptying/shrinkage (skipping config JSONs such as `package.json`). For deterministic gates or manual checks, run `chain-home dataset-diff <BEFORE> <AFTER>` or `chain-home dataset-diff --git <PATH> [--base HEAD] [--json]` (exit 0 pass, 1 loss detected, 2 error/skipped). Repository `.chain-home.toml` files cannot weaken `[deletion_watch]` or `[quota]`. The gate requests at most one retry for an unverified run ID, pending write, or incomplete audit. Verified leaf workers bypass it. Cite an actual `ORCH-...` run ID inline when a worker ran. No heading is required.

CLI and HTTP workers, credentials, and configuration order:

```sh
chain-home run --engine auto --mode readonly --workdir . --prompt "Review the current diff."
chain-home run --engine openai-api --mode readonly --workdir . --prompt-file CHANGELOG.md
chain-home status --limit 5
```

`auto` tries installed CLIs (`codex`, `claude`, `agy`, and `gemini`) first. In `readonly` mode it also considers HTTP engines. An HTTP worker sends the supplied prompt to the provider. For a file review, include the relevant code or diff in the prompt file. Use `--model` to select a model and `--conversation-id` to link the run to a conversation in the ledger. The positional form is `chain-home run ENGINE MODE WORKDIR PROMPT_FILE`.

| HTTP engine | Key environment variable |
| --- | --- |
| `openai-api` | `OPENAI_API_KEY` |
| `anthropic-api` | `ANTHROPIC_API_KEY` |
| `gemini-api` | `GEMINI_API_KEY` |

For HTTP writes, use `--mode write --apply-patch`. The runner validates the unified diff returned by the worker with `git apply --check` before applying it.

Guard settings load in order from built-in defaults, the optional plugin `projects.json`, `~/.config/chain-home/config.toml`, `local.toml` in the same directory, and `.chain-home.toml` at the repository root. The user’s `local.toml` can extend project lists and rules. The repository’s `.chain-home.toml` can only strengthen rules, for example by adding checks or lowering size limits. It cannot disable or relax global or user rules.

Set `CHAIN_HOME_CONFIG_DIR` to choose the user configuration directory, or `XDG_CONFIG_HOME` to select its parent. The worker registry reads engine definitions and credential commands only from the user's `config.toml` and `local.toml`.

In this user configuration, `secret_cmd` reads one line from `pass` and supplies it to the CLI child process in `secret_env`.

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
secret_env = "ANTHROPIC_API_KEY"
secret_cmd = ["pass", "show", "services/anthropic"]
fallback_engine = "gemini-api"
limit_pattern = "(?i)rate limit|quota"
```

The runner tries `fallback_engine` when standard output or error matches the configured regex. Use `limit_pattern` after a nonzero exit and `fallback_on_exit0_pattern` after a successful exit. For a custom HTTP engine, set `kind = "http"`, `provider`, `endpoint`, `model`, and either `api_key_env` or `api_key_cmd`.

Host integration commands and self-test:

| Invocation | Purpose |
| --- | --- |
| `chain-home hook EVENT [--host HOST]` | Read host event JSON on standard input. Choose `auto`, `claude`, or `antigravity`. |
| `chain-home record-worker --event worker_start --run-id ID` | Record an external worker's start. Use `--event worker_run --change-verdict VERDICT` for its result. |
| `chain-home leaf-token issue --run-id ID --mode write --workdir .` | Issue a write token scoped to the current directory and its descendants. Revoke it with `leaf-token revoke --run-id ID`. |
| `chain-home resolve-path PATH` | Resolve home directories, relative paths, and existing symlinks. |
| `chain-home --self-test` | Exercise default and strict modes, audits, tier selection, hook installation, and the ledger in an isolated repository. |

</details>

## Versions and license

Versions follow SemVer `x.x.x`. [Changelog](CHANGELOG.md), [release procedure](RELEASING.md)

The license is `MIT OR Apache-2.0`. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
