# Chain Home Command

`chain-home` is a single Rust binary for coordinating model workers and enforcing project checks. Use `run` to dispatch a task to a CLI or an HTTP API. Use `static-audit` to inspect a Git diff locally with zero model tokens, and `check-automerge` to decide whether the change qualifies for automatic merging. `scaffold` installs four templates for recording how a project is verified.

[한국어 문서](README.md)

## Quick start

Install Git and choose one installation method.

1. On macOS or GNU/Linux, download this repository and run `bash install.sh`. It verifies the latest release archive against the SHA-256 manifest and installs the binary in `$HOME/.local/bin`. Add that directory to your shell's `PATH`. To select a version and destination, run `bash install.sh --version 1.0.0 --prefix "$HOME/bin"`. The `CHAIN_HOME_INSTALL_DIR` environment variable also sets the default destination.
2. On x64 Windows, run `.\install.ps1` in PowerShell from the repository root. Use `.\install.ps1 -Version 1.0.0` to pin the version. The installer checks the ZIP's SHA-256, installs the executable in `$env:LOCALAPPDATA\ChainHome\bin`, and adds that directory to the current session and user `PATH`.
3. With Rust installed, build from source with `cargo install --git https://github.com/conlabx1/chain-home-command`.
4. For manual installation, download both the archive for your OS and CPU and `SHA256SUMS.txt`. Compare the archive's SHA-256 with its entry before extracting the executable into a directory on `PATH`. The release workflow packages tar.gz archives for x86_64 and arm64 macOS and GNU/Linux, and a ZIP for x64 Windows. [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases)

Choose a mode from the Git repository you want to work in.

1. Use `lite` for the standalone CLI. It installs the default configuration, orchestration skills for the selected hosts, and verification templates. It leaves hooks uninstalled.

   ```sh
   chain-home --self-test
   chain-home init --mode lite
   chain-home static-audit .
   ```

2. For host integration, choose a host in `chain-home init --mode full --host <claude|antigravity|codex|all>`. The default host selection is `all`. For example, preview and install the Claude integration with these commands.

   ```sh
   chain-home init --mode full --host claude --dry-run
   chain-home init --mode full --host claude
   chain-home check .
   ```

The Claude integration merges hooks into user settings. Antigravity installs a plugin with hook adapters. These two hosts enforce worker, write, and stop checks in managed projects. Codex installs repository instructions in `AGENTS.md` and a project marker configuration in `.chain-home.toml`. Run `check .` to see the classification reason. Automatic detection defaults to 30 tracked files. A `.chain-home` marker can opt a smaller repository in.

## Command reference

| Command | Purpose |
| --- | --- |
| `init --mode lite` or `init --mode full` | Install configuration, skills, templates, and selected host integrations. Set the destination repository with `--target-dir`. |
| `scaffold [DIR]` | Create four templates and their guide in `DIR/docs/verification/`. Use `--dry-run` to preview or `--force` to replace existing templates. |
| `run --engine ENGINE --mode MODE --workdir DIR` | Start a worker with `--prompt TEXT` or `--prompt-file FILE`. Print the run ID and change verdict. |
| `hook EVENT [--host HOST]` | Read host event JSON on standard input. Host choices are `auto`, `claude`, and `antigravity`. |
| `static-audit [PATH]` | Inspect a Git diff for active rule violations. Use `--json` for paths, line numbers, and rule IDs. |
| `check-automerge [PATH]` | Report merge eligibility and reasons for manual review for the same diff. |
| `status [--limit N] [--json]` | Show worker and hook statistics across the ledger and a list of recent events. |
| `check [PATH] [--json]` | Show whether enforcement applies at a path, the project classification, and its reason. |
| `engines [--json]` | List engine types, availability, aliases, and fallbacks. |
| `record-worker --run-id ID --event worker_start` | Record the start of an external worker. Record its result with `--event worker_run --change-verdict VERDICT`. |
| `leaf-token issue --run-id ID --mode write` | Issue a leaf worker token. Revoke it with `leaf-token revoke --run-id ID` when the run finishes. |
| `resolve-path PATH` | Resolve home directories, relative paths, and existing symlinks. |
| `--self-test` | Check classification, hooks, audit, merge gate, initialization, and ledger in a temporary repository. |

The four templates are `feature-map.template.md` for mapping features to evidence, `verify-cli.contract.md` for verification command inputs and outputs, `lint-boundary.checklist.md` for lint coverage, and `statechart-and-tla.template.md` for state transitions and TLA+ models. [Template guide](templates/verification-standard/README.md)

## Workers and direct HTTP calls

The CLI engines invoke installed copies of `codex`, `claude`, `gemini`, or `agy`. The `auto` engine tries available CLIs first and also considers HTTP engines in `readonly` mode. For an HTTP write, select the engine explicitly and add `--apply-patch`.

```sh
chain-home engines
chain-home run --engine auto --mode readonly --workdir . --prompt "Review the current diff."
chain-home run --engine openai-api --mode readonly --workdir . --prompt-file CHANGELOG.md
chain-home status --limit 5
```

HTTP engines send the supplied prompt directly to the provider. Include the relevant code or diff in the prompt file for a code review. The built-in `openai-api`, `anthropic-api`, and `gemini-api` engines read `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, and `GEMINI_API_KEY`, respectively. Use `--model` to select a model. In HTTP write mode the runner validates the returned unified diff with `git apply --check` before applying it.

## Configuration

Guard settings load in order from the built-in defaults, the optional plugin `projects.json`, `~/.config/chain-home/config.toml`, `local.toml` in the same directory, and the repository root's `.chain-home.toml`. Later layers override earlier values. The local layer can extend project lists and rules. The worker registry reads engine definitions and credential commands only from the user's `config.toml` and `local.toml`. Set `CHAIN_HOME_CONFIG_DIR` to choose the configuration directory, or use `XDG_CONFIG_HOME` to choose its parent.

This user `config.toml` example assumes a custom CLI whose key is stored as a single line in the indicated `pass` entry.

```toml
[auto_detect]
min_git_tracked_files = 30

[automerge]
max_files = 5
max_lines = 200

[static_audit]
forbidden_style = true
allowed_new_md_prefixes = ["docs/verification/"]

[[static_audit.custom_rules]]
id = "debug-output"
path_pattern = '\.rs$'
pattern = '\bdbg!\s*\('
message = "Remove debug output before review"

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

The runner passes the standard output of `secret_cmd` to the CLI child in `secret_env`. For a custom HTTP engine, set `kind = "http"`, `provider`, `endpoint`, `model`, and either `api_key_env` or `api_key_cmd`. A `fallback_engine` runs when standard output or error matches the configured regex. Use `limit_pattern` after a nonzero exit and `fallback_on_exit0_pattern` after a successful exit.

## Static audit and merge eligibility

By default, `static-audit` compares the working tree against HEAD and includes untracked files. Choose another baseline with `--base REF`. Use `--cached` for the staged content of tracked files. This option still includes untracked files. All five rules are enabled by default.

| `[static_audit]` key | What it checks | Allow for one invocation |
| --- | --- | --- |
| `new_md` | New Markdown outside allowed path prefixes | `--allow-new-md` |
| `forbidden_style` | Added bold markup and long dashes in prose | `--allow-style` |
| `workaround_comment` | Temporary fix comments and zero-delay timer calls | `--allow-workaround` |
| `test_weakening` | Skipped tests and unconditional assertions | `--allow-test-weakening` |
| `branding_injection` | Unrequested AI attribution and stock disclaimers | `--allow-branding` |

Set a key to `false` to disable that rule across runs. Add a `[[static_audit.custom_rules]]` entry to match a regex against added lines. The optional `path_pattern` limits the rule's scope.

`chain-home check-automerge . --base main` requires a passing audit, at most 5 changed files, at most 200 added plus deleted lines, no high-risk path, and no added line matching a high-risk symbol. Path checks cover both sides of a rename. Default high-risk paths include authentication, payments, package manifests, and GitHub workflows. Configure limits and risk patterns under `[automerge]`. The command reports a decision without merging. Both checks exit with 0 for a pass, 1 for findings or manual review, and 2 for execution errors.

## Versions and license

Releases follow SemVer `x.x.x`. See the [changelog](CHANGELOG.md) and [release procedure](RELEASING.md).

The license expression is `MIT OR Apache-2.0`. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
