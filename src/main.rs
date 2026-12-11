use chain_home_command::{
    automerge::evaluate_automerge,
    config::load_config,
    hooks::{run_hook, HookEvent, Host},
    init::{self, Layout, Mode, TargetHost},
    ledger::WorkerRunSummary,
    paths::{find_git_root, resolve_path},
    runner::{self, RunArgs},
    selftest,
    static_audit::{evaluate_static_audit, DiffOptions},
    status,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{io, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "chain-home", version, about = "Project orchestration guard")]
struct Cli {
    #[arg(long, exclusive = true)]
    self_test: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Run(RunArgs),
    Engines {
        #[arg(long)]
        json: bool,
    },
    Scaffold {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
    },
    Init {
        #[arg(long, value_enum)]
        mode: Mode,
        #[arg(long, value_enum, default_value = "all")]
        host: TargetHost,
        #[arg(long, default_value = ".")]
        target_dir: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
    },
    Hook {
        #[arg(value_enum)]
        event: HookEvent,
        #[arg(long, value_enum, default_value = "auto")]
        host: Host,
    },
    StaticAudit(AuditArgs),
    #[command(visible_alias = "automerge")]
    CheckAutomerge(AuditArgs),
    Status {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Check {
        #[arg(long)]
        json: bool,
        #[arg(default_value = ".")]
        path: String,
    },
    ResolvePath {
        path: String,
    },
    RecordWorker {
        #[arg(long,default_value="worker_run", value_parser=["worker_start","worker_run"])]
        event: String,
        #[arg(long)]
        run_id: String,
        #[arg(long, default_value = "")]
        conversation_id: String,
        #[arg(long, default_value = "")]
        mode: String,
        #[arg(long, default_value = "")]
        engine: String,
        #[arg(long, default_value = ".")]
        workdir: String,
        #[arg(long, default_value = "", visible_alias = "verdict")]
        change_verdict: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        exit_code: String,
        #[arg(long, default_value = "")]
        duration: String,
        #[arg(long, default_value = "")]
        changed_files: String,
        #[arg(long, default_value = "")]
        branch: String,
    },
    LeafToken {
        #[arg(value_enum)]
        action: TokenAction,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(conflicts_with = "run_id")]
        positional_id: Option<String>,
        #[arg(conflicts_with = "mode")]
        positional_mode: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum TokenAction {
    #[value(alias = "create")]
    Issue,
    #[value(alias = "remove")]
    Revoke,
}

#[derive(Args)]
struct AuditArgs {
    #[arg(default_value = ".")]
    path: String,
    #[arg(long, visible_alias = "base-ref")]
    base: Option<String>,
    #[arg(long)]
    cached: bool,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    allow_new_md: bool,
    #[arg(long, visible_alias = "allow-forbidden-style")]
    allow_style: bool,
    #[arg(long, visible_alias = "allow-workaround-comment")]
    allow_workaround: bool,
    #[arg(long)]
    allow_test_weakening: bool,
    #[arg(long, visible_alias = "allow-branding-injection")]
    allow_branding: bool,
}
impl AuditArgs {
    fn run(&self, automatic: bool) -> io::Result<bool> {
        let dir = resolve_path(&self.path, None);
        let repo = find_git_root(&dir);
        let mut cfg = load_config(repo.as_deref())?;
        cfg.static_audit.new_md &= !self.allow_new_md;
        cfg.static_audit.forbidden_style &= !self.allow_style;
        cfg.static_audit.workaround_comment &= !self.allow_workaround;
        cfg.static_audit.test_weakening &= !self.allow_test_weakening;
        cfg.static_audit.branding_injection &= !self.allow_branding;
        let options = DiffOptions {
            base_ref: self.base.clone(),
            cached: self.cached,
        };
        let root: PathBuf = repo.unwrap_or(dir);
        if automatic {
            let r = evaluate_automerge(&root, &options, &cfg)?;
            if self.json {
                status::print_json(&r)?;
            } else {
                println!(
                    "[AUTOMERGE-CHECK] {} ({} files, {} lines)",
                    if r.eligible {
                        "ELIGIBLE"
                    } else {
                        "MANUAL_REVIEW_REQUIRED"
                    },
                    r.files,
                    r.lines
                );
                for reason in r.reasons {
                    println!("{reason}");
                }
            }
            Ok(r.eligible)
        } else {
            let r = evaluate_static_audit(&root, &options, &cfg.static_audit)?;
            if self.json {
                status::print_json(&r)?;
            } else if r.passed {
                println!("[STATIC-DIFF-AUDIT] PASS");
            } else {
                println!("[STATIC-DIFF-AUDIT] FAIL ({}건)", r.findings.len());
                for f in r.findings {
                    let line = f.line.map(|n| format!(":{n}")).unwrap_or_default();
                    println!("{}{} [{}] {}", f.path, line, f.rule, f.message);
                }
            }
            Ok(r.passed)
        }
    }
}

fn optional<T: std::str::FromStr>(s: &str, name: &str) -> io::Result<Option<T>> {
    if s.is_empty() {
        Ok(None)
    } else {
        s.parse()
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {name}")))
    }
}

fn run() -> io::Result<i32> {
    let cli = Cli::parse();
    if cli.self_test {
        selftest::run()?;
        return Ok(0);
    }
    match cli
        .command
        .ok_or_else(|| io::Error::other("choose a subcommand or --self-test"))?
    {
        Commands::Run(args) => return runner::run(args),
        Commands::Engines { json } => runner::engines(json)?,
        Commands::Init {
            mode,
            host,
            target_dir,
            force,
            dry_run,
        } => Layout::current()?.init(mode, host, &target_dir, force, dry_run)?,
        Commands::Scaffold {
            dir,
            force,
            dry_run,
        } => init::scaffold(&dir, force, dry_run)?,
        Commands::Hook { event, host } => {
            let payload = serde_json::from_reader(io::stdin().lock())?;
            let result = run_hook(event, host, &payload)?;
            if !result.is_null() {
                status::print_json(&result)?;
            }
        }
        Commands::StaticAudit(args) => return Ok(i32::from(!args.run(false)?)),
        Commands::CheckAutomerge(args) => return Ok(i32::from(!args.run(true)?)),
        Commands::Status { limit, json } => status::run_status(limit, json)?,
        Commands::Check { path, json } => status::run_check(&path, json)?,
        Commands::ResolvePath { path } => status::run_resolve_path(&path),
        Commands::RecordWorker {
            event,
            run_id,
            conversation_id,
            mode,
            engine,
            workdir,
            change_verdict,
            exit_code,
            duration,
            changed_files,
            branch,
        } => {
            let duration_sec = optional(&duration, "duration")?.unwrap_or(0.0_f64);
            if !duration_sec.is_finite() || duration_sec < 0.0 {
                return Err(io::Error::other("invalid duration"));
            }
            status::run_record_worker(
                &event,
                WorkerRunSummary {
                    run_id,
                    conversation_id,
                    mode,
                    engine,
                    workdir,
                    change_verdict,
                    branch,
                    duration_sec,
                    exit_code: optional(&exit_code, "exit code")?,
                    changed_files: changed_files
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    ..Default::default()
                },
            )?;
        }
        Commands::LeafToken {
            action,
            run_id,
            mode,
            positional_id,
            positional_mode,
        } => {
            let id = run_id
                .or(positional_id)
                .ok_or_else(|| io::Error::other("run ID required"))?;
            status::run_leaf_token(
                matches!(action, TokenAction::Issue),
                &id,
                mode.or(positional_mode).as_deref().unwrap_or("write"),
            )?;
        }
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("chain-home: {e}");
            ExitCode::from(2)
        }
    }
}
