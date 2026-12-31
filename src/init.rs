mod cursor;

use crate::{
    classifier::classify_path,
    config::{config_dir_path, load_from},
    ledger::with_lock,
    paths::{find_git_root, home_dir},
};
use clap::ValueEnum;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const TEMPLATES: [(&str, &str); 6] = [
    (
        "README.md",
        include_str!("../templates/verification-standard/README.md"),
    ),
    (
        "feature-map.template.md",
        include_str!("../templates/verification-standard/feature-map.template.md"),
    ),
    (
        "verify-cli.contract.md",
        include_str!("../templates/verification-standard/verify-cli.contract.md"),
    ),
    (
        "lint-boundary.checklist.md",
        include_str!("../templates/verification-standard/lint-boundary.checklist.md"),
    ),
    (
        "rust-kani-contracts.template.md",
        include_str!("../templates/verification-standard/rust-kani-contracts.template.md"),
    ),
    (
        "statechart-and-tla.template.md",
        include_str!("../templates/verification-standard/statechart-and-tla.template.md"),
    ),
];
const JUDGMENT_SKILLS: [(&str, &str); 3] = [
    (
        "design-principles",
        include_str!("../templates/judgment-skills/design-principles.md"),
    ),
    (
        "project-goals",
        include_str!("../templates/judgment-skills/project-goals.md"),
    ),
    (
        "empirical-research",
        include_str!("../templates/judgment-skills/empirical-research.md"),
    ),
];
const MULTI_CONFIG: &str = include_str!("../templates/multi-provider/config.multi-provider.toml");
const MULTI_REPO: &str = include_str!("../templates/multi-provider/repo.chain-home.example.toml");
const SKILL: &str = include_str!("../skills/orchestrate/SKILL.md");
const RULE: &str = include_str!("../rules/orchestration.md");
const CHECKLIST: &str = include_str!("../skills/launch-checklist/SKILL.md");
const PLUGIN: [(&str, &str); 8] = [
    ("skills/launch-checklist/SKILL.md", CHECKLIST),
    ("skills/orchestrate/SKILL.md", SKILL),
    ("rules/orchestration.md", RULE),
    (
        "agents/diff-auditor.md",
        include_str!("../agents/diff-auditor.md"),
    ),
    (
        "agents/security-auditor.md",
        include_str!("../agents/security-auditor.md"),
    ),
    ("plugin.json", include_str!("../plugin.json")),
    ("hooks.json", include_str!("../hooks.json")),
    (
        ".claude-plugin/plugin.json",
        include_str!("../.claude-plugin/plugin.json"),
    ),
];

#[cfg(windows)]
fn antigravity_hooks(raw: &str) -> String {
    raw.replace(
        r#""./bin/chain-home hook "#,
        r#"".\\bin\\chain-home.exe hook "#,
    )
}
#[cfg(not(windows))]
fn antigravity_hooks(raw: &str) -> String {
    raw.to_owned()
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Mode {
    Full,
    Lite,
}
#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum TargetHost {
    Claude,
    Antigravity,
    Codex,
    Cursor,
    All,
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn check_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing symlink path: {}", path.display()),
        )),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(super) fn reject_symlink_ancestors(root: &Path, path: &Path) -> io::Result<()> {
    check_not_symlink(root)?;
    let rel = path
        .strip_prefix(root)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path escapes target root"))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => {
                cur.push(part);
                check_not_symlink(&cur)?;
            }
            std::path::Component::CurDir => {}
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe path")),
        }
    }
    Ok(())
}

fn install(
    path: &Path,
    content: &[u8],
    replace: bool,
    dry: bool,
    executable: bool,
) -> io::Result<bool> {
    check_not_symlink(path)?;
    if let Some(existing) = read(path)? {
        #[cfg(unix)]
        let needs_exec = {
            use std::os::unix::fs::PermissionsExt;
            executable && fs::metadata(path)?.permissions().mode() & 0o100 == 0
        };
        #[cfg(not(unix))]
        let needs_exec = false;
        if !replace || (existing == content && !needs_exec) {
            return Ok(false);
        }
    }
    println!("{} {}", if dry { "예정" } else { "설치" }, path.display());
    if dry {
        return Ok(true);
    }
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".chain-home-{:032x}.tmp", rand::random::<u128>()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if executable { 0o755 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut out = options.open(&temp)?;
    let result = (|| {
        out.write_all(content)?;
        if let Ok(meta) = fs::metadata(path) {
            let permissions = meta.permissions();
            #[cfg(unix)]
            let permissions = if executable {
                use std::os::unix::fs::PermissionsExt;
                fs::Permissions::from_mode(permissions.mode() | 0o100)
            } else {
                permissions
            };
            out.set_permissions(permissions)?;
        }
        out.sync_all()?;
        drop(out);
        if replace {
            fs::rename(&temp, path)
        } else {
            match fs::hard_link(&temp, path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                r => r,
            }
        }
    })();
    if temp.exists() {
        fs::remove_file(temp)?;
    }
    result.map(|()| true)
}

pub(super) fn install_under(
    root: &Path,
    path: &Path,
    content: &[u8],
    replace: bool,
    dry: bool,
    executable: bool,
) -> io::Result<bool> {
    reject_symlink_ancestors(root, path)?;
    install(path, content, replace, dry, executable)
}

pub(super) fn install_binary(root: &Path, dest: &Path, exe: &Path, dry: bool) -> io::Result<bool> {
    install_under(root, dest, &fs::read(exe)?, true, dry, true)
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(base.to_path_buf(), |path, part| path.join(part))
}

pub fn scaffold(dir: &Path, force: bool, dry: bool) -> io::Result<()> {
    let v = join_rel(dir, "docs/verification");
    for (name, body) in TEMPLATES {
        install_under(dir, &v.join(name), body.as_bytes(), force, dry, false)?;
    }
    Ok(())
}

pub fn scaffold_judgment_skills(dir: &Path, force: bool, dry: bool) -> io::Result<()> {
    let root = join_rel(dir, ".agents/skills");
    for (name, body) in JUDGMENT_SKILLS {
        let path = root.join(name).join("SKILL.md");
        install_under(dir, &path, body.as_bytes(), force, dry, false)?;
    }
    Ok(())
}

fn sh_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', r"'\''"))
}

fn command_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    #[cfg(windows)]
    {
        format!("& '{}'", path.replace('\'', "''"))
    }
    #[cfg(not(windows))]
    {
        sh_quote(&path)
    }
}

fn claude_hooks(executable: &Path) -> [(&'static str, String); 3] {
    let bin = command_path(executable);
    [
        ("PreToolUse", format!("{bin} hook PreToolUse --host claude")),
        (
            "SessionStart",
            format!("{bin} hook SessionStart --host claude"),
        ),
        (
            "UserPromptSubmit",
            format!("{bin} hook PreInvocation --host claude"),
        ),
    ]
}

fn install_pre_commit(target: &Path, executable: &Path, force: bool, dry: bool) -> io::Result<()> {
    const MARKER: &str = "# CHAIN-HOME-PRE-COMMIT";
    let root = find_git_root(target)
        .ok_or_else(|| io::Error::other("Git 저장소에서만 pre-commit 훅을 설치할 수 있습니다."))?;
    let result = std::process::Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()?;
    let dir = std::str::from_utf8(&result.stdout)
        .map_err(io::Error::other)?
        .trim_end_matches(['\r', '\n']);
    if !result.status.success() || dir.is_empty() {
        return Err(io::Error::other("Git 훅 디렉터리를 찾을 수 없습니다."));
    }
    let path = root.join(dir).join("pre-commit");
    let existing = read(&path)?;
    if !force
        && existing
            .as_ref()
            .is_some_and(|bytes| !String::from_utf8_lossy(bytes).contains(MARKER))
    {
        println!("기존 pre-commit 훅을 유지합니다. 커밋 전 검사를 연결하려면 'chain-home static-audit --cached .' 를 추가하세요.");
        return Ok(());
    }
    let bin = executable.to_string_lossy();
    #[cfg(windows)]
    let bin = bin.replace('\\', "/");
    let fallback = sh_quote(&bin);
    let audit = "static-audit --cached .";
    let script = format!(
        "#!/bin/sh
{MARKER}
if command -v chain-home >/dev/null 2>&1; then
  exec chain-home {audit}
fi
exec {fallback} {audit}
"
    );
    install(&path, script.as_bytes(), existing.is_some(), dry, true)?;
    Ok(())
}

fn claude_settings(existing: Option<Vec<u8>>, executable: &Path) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Claude hook settings");
    let mut settings: Value = match existing {
        Some(s) => serde_json::from_slice(&s)?,
        None => json!({}),
    };
    let hooks = settings
        .as_object_mut()
        .ok_or_else(invalid)?
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(invalid)?;
    for (name, cmd) in claude_hooks(executable) {
        let groups = hooks
            .entry(name)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(invalid)?;
        if !groups.iter().any(|group| {
            group["hooks"].as_array().is_some_and(|hs| {
                hs.iter()
                    .any(|h| h["command"] == cmd && h["type"] == "command")
            }) && group["matcher"]
                .as_str()
                .is_none_or(|s| matches!(s, "" | "*" | ".*"))
        }) {
            let hook = json!({"type":"command","command":cmd,"timeout":10});
            #[cfg(windows)]
            let hook = {
                let mut h = hook;
                h["shell"] = json!("powershell");
                h
            };
            groups.push(json!({"hooks":[hook]}));
        }
    }
    let mut data = serde_json::to_vec_pretty(&settings)?;
    data.push(b'\n');
    Ok(data)
}

fn rule_body(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    normalized
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n").map(|(_, body)| body))
        .unwrap_or(normalized.as_str())
        .trim()
        .to_owned()
}

fn agents_section(existing: Option<Vec<u8>>, dry: bool) -> io::Result<String> {
    const BEGIN: &str = "<!-- CHAIN-HOME-START -->";
    const END: &str = "<!-- CHAIN-HOME-END -->";
    let mut text = String::from_utf8(existing.unwrap_or_default()).map_err(io::Error::other)?;
    let section = format!("{BEGIN}\n{}\n{END}", rule_body(RULE));
    let action = match (text.find(BEGIN), text.find(END)) {
        (None, None) => {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&section);
            text.push('\n');
            "추가"
        }
        (Some(i), Some(j))
            if j > i && text.matches(BEGIN).count() == 1 && text.matches(END).count() == 1 =>
        {
            let range = i..j + END.len();
            if text[range.clone()] == section {
                return Ok(text);
            }
            text.replace_range(range, &section);
            "갱신"
        }
        _ => return Err(io::Error::other("invalid Chain Home section in AGENTS.md")),
    };
    if dry {
        println!("AGENTS.md 규칙 블록 {action} 예정");
        for line in section.lines().take(3) {
            println!("{line}");
        }
    }
    Ok(text)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct InitOptions {
    pub force: bool,
    pub dry: bool,
    pub no_scaffold: bool,
    pub opt_in: bool,
    pub pre_commit: bool,
    pub provider_neutral: bool,
}

pub struct Layout {
    pub home: PathBuf,
    pub config: PathBuf,
    pub executable: PathBuf,
}
impl Layout {
    pub fn current() -> io::Result<Self> {
        Ok(Self {
            home: home_dir(),
            config: config_dir_path(),
            executable: std::env::current_exe()?,
        })
    }

    pub fn init(
        &self,
        mode: Mode,
        host: TargetHost,
        target: &Path,
        force: bool,
        dry: bool,
    ) -> io::Result<()> {
        self.init_with_options(
            mode,
            host,
            target,
            InitOptions {
                force,
                dry,
                ..Default::default()
            },
        )
    }

    pub fn init_with_options(
        &self,
        mode: Mode,
        host: TargetHost,
        target: &Path,
        options: InitOptions,
    ) -> io::Result<()> {
        let apply = || self.install_hosts(mode, host, target, options);
        let lock_cursor = mode == Mode::Full && host == TargetHost::Cursor;
        let lock_claude =
            mode == Mode::Full && matches!(host, TargetHost::All | TargetHost::Claude);
        let lock_agents =
            options.provider_neutral || matches!(host, TargetHost::All | TargetHost::Codex);
        if options.dry || (!lock_cursor && !lock_claude && !lock_agents) {
            return apply();
        }
        fs::create_dir_all(&self.config)?;
        let claude = self.config.join("init-claude.lock");
        let agents = self.config.join("init-agents.lock");
        let cursor = self.config.join("init-cursor.lock");
        match (lock_cursor, lock_claude, lock_agents) {
            (true, _, true) => with_lock(&cursor, || with_lock(&agents, apply)),
            (true, _, false) => with_lock(&cursor, apply),
            (false, true, true) => with_lock(&claude, || with_lock(&agents, apply)),
            (false, true, false) => with_lock(&claude, apply),
            (false, false, true) => with_lock(&agents, apply),
            (false, false, false) => apply(),
        }
    }

    fn install_templates(&self, target: &Path, options: InitOptions) -> io::Result<()> {
        let InitOptions { force, dry, .. } = options;
        let default_cfg = if options.opt_in {
            b"[auto_detect]\nenabled = false\n".as_slice()
        } else {
            b"[auto_detect]\nenabled = true\n"
        };
        let cfg_path = self.config.join("config.toml");
        install_under(&self.config, &cfg_path, default_cfg, false, dry, false)?;
        if !options.no_scaffold {
            scaffold(target, force, dry)?;
        }
        if options.provider_neutral {
            let mc = self.config.join("config.multi-provider.toml");
            install_under(
                &self.config,
                &mc,
                MULTI_CONFIG.as_bytes(),
                force,
                dry,
                false,
            )?;
            let mr = target.join(".chain-home.example.toml");
            install_under(target, &mr, MULTI_REPO.as_bytes(), force, dry, false)?;
        }
        Ok(())
    }

    fn install_skills(&self, host: TargetHost, force: bool, dry: bool) -> io::Result<()> {
        for (h, dir) in [
            (TargetHost::Claude, ".claude/skills"),
            (TargetHost::Codex, ".agents/skills"),
            (TargetHost::Codex, ".codex/skills"),
            (TargetHost::Antigravity, ".gemini/config/skills"),
        ] {
            if host == TargetHost::All || host == h {
                let skills = join_rel(&self.home, dir);
                for (name, body) in [("orchestrate", SKILL), ("launch-checklist", CHECKLIST)] {
                    let p = skills.join(name).join("SKILL.md");
                    install_under(&self.home, &p, body.as_bytes(), force, dry, false)?;
                }
            }
        }
        Ok(())
    }

    fn install_hosts(
        &self,
        mode: Mode,
        host: TargetHost,
        target: &Path,
        options: InitOptions,
    ) -> io::Result<()> {
        let InitOptions { force, dry, .. } = options;
        let selected = |h| host == TargetHost::All || host == h;
        let full = mode == Mode::Full;
        let settings_rel = ".claude/settings.json";
        let settings = join_rel(&self.home, settings_rel);
        let agents = target.join("AGENTS.md");
        let bin_name = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
        let claude_bin = self.config.join("bin").join(&bin_name);
        let settings_data = (full && selected(TargetHost::Claude))
            .then(|| {
                reject_symlink_ancestors(&self.home, &settings)?;
                claude_settings(read(&settings)?, &claude_bin)
            })
            .transpose()?;
        let codex_full = full && selected(TargetHost::Codex);
        let agents_data = (options.provider_neutral || codex_full)
            .then(|| {
                reject_symlink_ancestors(target, &agents)?;
                agents_section(read(&agents)?, dry)
            })
            .transpose()?;
        if options.pre_commit {
            install_pre_commit(target, &self.executable, force, dry)?;
        }
        self.install_templates(target, options)?;
        self.install_skills(host, force, dry)?;
        if host == TargetHost::Cursor {
            cursor::install_cursor(
                &self.home,
                &self.config,
                target,
                &self.executable,
                full,
                force,
                dry,
            )?;
        }
        if let Some(data) = settings_data {
            install_binary(&self.config, &claude_bin, &self.executable, dry)?;
            if install_under(&self.home, &settings, &data, true, dry, false)? && dry {
                println!("Claude 설정 병합 미리 보기");
                for (name, cmd) in claude_hooks(&claude_bin) {
                    println!("  {name}: {cmd}");
                }
                println!(
                    "기존 {} 사용자 설정은 보존됩니다.",
                    join_rel(Path::new("~"), settings_rel).display()
                );
            }
        }
        if codex_full {
            let repo_cfg = target.join(".chain-home.toml");
            let marker = b"[auto_detect]\nmarker_files = ['.chain-home', '.chain-home.toml']\n";
            install_under(target, &repo_cfg, marker, force, dry, false)?;
        }
        if let Some(data) = agents_data {
            install_under(target, &agents, data.as_bytes(), true, dry, false)?;
        }
        let plugin = join_rel(&self.home, ".gemini/config/plugins/chain-home");
        if full && selected(TargetHost::Antigravity) {
            for (name, data) in PLUGIN {
                let text = if name == "hooks.json" {
                    antigravity_hooks(data)
                } else {
                    data.to_owned()
                };
                let dest = join_rel(&plugin, name);
                install_under(&self.home, &dest, text.as_bytes(), force, dry, false)?;
            }
            install_binary(
                &self.home,
                &plugin.join("bin").join(&bin_name),
                &self.executable,
                dry,
            )?;
        }
        if full && !codex_full {
            if let Some(root) = find_git_root(target) {
                let cfg = load_from(&plugin, &self.config, Some(&root))?;
                let classification = classify_path(&target.to_string_lossy(), None, &cfg, false);
                if !classification.enforced && !classification.exempt {
                    let reason = if cfg.auto_detect.enabled {
                        format!(
                            "Git 추적 파일이 {}개 미만입니다.",
                            cfg.auto_detect.min_git_tracked_files
                        )
                    } else {
                        "자동 감지가 꺼져 있습니다.".to_owned()
                    };
                    println!("{reason} 훅을 켜려면 저장소 루트에 .chain-home 빈 파일을 만드세요 (예: touch .chain-home).");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn multi_provider_templates_match_config_and_repository_schemas() {
        let tmp = TempDir::new();
        fs::write(tmp.0.join("config.toml"), MULTI_CONFIG).unwrap();
        let cfg = crate::config::load_from(&tmp.0, &tmp.0, None).unwrap();
        assert_eq!(cfg.engines.len(), 10);
        for (pool, names) in [
            ("openai", ["codex-lite", "codex-fast", "codex"]),
            ("agy-gemini", ["agy-lite", "agy-fast", "agy-deep"]),
            ("anthropic", ["claude-lite", "claude", "claude-opus"]),
        ] {
            for (name, tier) in names.into_iter().zip(["lite", "fast", "deep"]) {
                let engine = &cfg.engines[name];
                assert_eq!(engine.effective_pool(name), pool);
                assert_eq!(engine.tier, tier);
                assert!(engine.model.is_some());
                assert!(engine.args_for("readonly").any(|s| s == "{model}"));
                if pool == "anthropic" {
                    for arg in ["--output-format", "stream-json", "--verbose"] {
                        assert!(engine.args_for("write").any(|s| s == arg));
                    }
                }
            }
        }
        let local = &cfg.engines["local-llm"];
        assert_eq!(local.kind, "http");
        assert_eq!(local.provider, "openai-compatible");
        assert_eq!(local.api_key_env, "LOCAL_LLM_API_KEY");
        assert_eq!(
            cfg.deletion_guard,
            crate::config::DeletionGuardConfig::default()
        );
        let repo =
            crate::config::load_config_with_repo_toml(Some(&tmp.0), Some(MULTI_REPO)).unwrap();
        assert!(repo.excluded_pools.iter().any(|s| s == "agy-3p"));
        assert!(repo.deletion_guard.max_deleted_files <= 1);
        assert!(repo.deletion_guard.max_deleted_lines <= 150);
        assert!(repo
            .static_audit
            .custom_rules
            .iter()
            .any(|r| r.id == "no-debug-output"));
    }

    #[test]
    fn join_rel_uses_native_separators() {
        let base = Path::new("home");
        let expected = base.join(".claude").join("skills").join("orchestrate");
        assert_eq!(
            join_rel(base, ".claude/skills/orchestrate").as_os_str(),
            expected.as_os_str()
        );
    }

    #[test]
    fn agents_section_strips_frontmatter_and_uses_lf() {
        assert_eq!(
            rule_body("---\r\ntrigger: always_on\r\n---\r\n\r\n# Chain Home\r\nline\r\n"),
            "# Chain Home\nline"
        );
        assert_eq!(rule_body("plain\r\n"), "plain");

        let merged = agents_section(Some(b"before\n".to_vec()), false).unwrap();
        assert!(merged.starts_with("before\n<!-- CHAIN-HOME-START -->\n# Chain Home"));
        assert!(!merged.contains('\r'));
        assert!(!merged.contains("trigger: always_on"));
    }

    #[test]
    fn scaffold_preserves_existing_and_dry_run_creates_nothing() {
        let tmp = TempDir::new();
        scaffold(&tmp.0, false, true).unwrap();
        assert!(!tmp.0.join("docs").exists());
        scaffold(&tmp.0, false, false).unwrap();
        let dir = tmp.0.join("docs").join("verification");
        assert_eq!(dir.read_dir().unwrap().count(), TEMPLATES.len());
        let file = dir.join("README.md");
        fs::write(&file, "existing").unwrap();
        scaffold(&tmp.0, false, false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "existing");
        scaffold(&tmp.0, true, false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), TEMPLATES[0].1);
    }

    fn test_layout(tmp: &TempDir) -> Layout {
        let layout = Layout {
            config: tmp.0.join("config"),
            home: tmp.0.join("home"),
            executable: tmp.0.join("binary"),
        };
        fs::write(&layout.executable, "initial").unwrap();
        layout
    }

    #[test]
    fn full_init_upgrades_only_stale_binaries_and_dry_run_creates_no_locks() {
        let tmp = TempDir::new();
        let target = tmp.0.join("repo");
        let layout = test_layout(&tmp);
        let full = |dry| {
            layout
                .init(Mode::Full, TargetHost::All, &target, false, dry)
                .unwrap()
        };
        full(true);
        assert!(!layout.config.exists());
        assert!(!layout.home.exists());
        assert!(!target.exists());
        full(false);
        for name in ["init-claude.lock", "init-agents.lock"] {
            assert!(layout.config.join(name).is_file());
        }
        let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
        let installed = [
            layout.config.join("bin").join(&binary),
            join_rel(&layout.home, ".gemini/config/plugins/chain-home/bin").join(&binary),
        ];
        fs::write(&layout.executable, "updated").unwrap();
        full(true);
        for path in &installed {
            assert_eq!(fs::read_to_string(path).unwrap(), "initial");
        }
        full(false);
        for path in &installed {
            assert_eq!(fs::read_to_string(path).unwrap(), "updated");
            assert!(!install(path, b"updated", true, false, true).unwrap());
        }
    }

    #[test]
    fn full_init_requires_each_selected_merge_lock_before_installing() {
        for (host, name) in [
            (TargetHost::Claude, "init-claude.lock"),
            (TargetHost::Codex, "init-agents.lock"),
            (TargetHost::All, "init-agents.lock"),
        ] {
            let tmp = TempDir::new();
            let target = tmp.0.join("repo");
            let layout = test_layout(&tmp);
            fs::create_dir_all(layout.config.join(name)).unwrap();
            layout.init(Mode::Full, host, &target, false, true).unwrap();
            assert!(layout
                .init(Mode::Full, host, &target, false, false)
                .is_err());
            assert!(!layout.home.exists());
            assert!(!target.exists());
            assert!(!layout.config.join("config.toml").exists());
        }
    }

    #[test]
    fn init_merges_only_selected_hosts_and_converges() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let target = tmp.0.join("repo");
        let exe = tmp.0.join("binary");
        fs::write(&exe, "binary").unwrap();
        let layout = Layout {
            config: home.join(".config").join("chain-home"),
            home: home.clone(),
            executable: exe,
        };
        layout
            .init(Mode::Lite, TargetHost::Codex, &target, false, false)
            .unwrap();
        assert!(layout.config.join("config.toml").is_file());
        assert!(join_rel(&home, ".agents/skills/orchestrate/SKILL.md").is_file());
        assert!(!home.join(".claude").exists());
        assert!(!target.join("AGENTS.md").exists());
        fs::create_dir_all(home.join(".claude")).unwrap();
        let settings = home.join(".claude").join("settings.json");
        fs::write(&settings,r#"{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"other"}]}],"SessionStart":[{"hooks":[{"type":"command","command":"orca-hook"}]}]}}"#).unwrap();
        let agents = target.join("AGENTS.md");

        fs::write(&agents, "before\n").unwrap();
        let full = || {
            layout
                .init(Mode::Full, TargetHost::All, &target, false, false)
                .unwrap()
        };
        full();
        for base in [".agents", ".codex", ".claude", ".gemini/config"] {
            assert_eq!(
                fs::read_to_string(
                    join_rel(&home, base)
                        .join("skills")
                        .join("launch-checklist")
                        .join("SKILL.md")
                )
                .unwrap(),
                CHECKLIST
            );
        }
        let first = fs::read(&settings).unwrap();
        let manifest = join_rel(&home, ".gemini/config/plugins/chain-home");
        for (name, expected) in PLUGIN {
            let expected = if name == "hooks.json" {
                antigravity_hooks(expected)
            } else {
                expected.to_owned()
            };
            assert_eq!(
                fs::read_to_string(join_rel(&manifest, name)).unwrap(),
                expected
            );
        }
        let v: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(
            v["hooks"]["Stop"],
            json!([{"hooks":[{"type":"command","command":"other"}]}])
        );
        assert_eq!(v["hooks"].as_object().unwrap().len(), 4);
        assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert!(v["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook PreInvocation --host claude"));
        let session_hooks = v["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(session_hooks.len(), 2);
        assert_eq!(session_hooks[0]["hooks"][0]["command"], "orca-hook");
        assert!(session_hooks[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook SessionStart --host claude"));
        let before = fs::read_to_string(&agents).unwrap() + "after\n";
        fs::write(&agents, &before).unwrap();
        full();
        assert_eq!(fs::read(&settings).unwrap(), first);
        assert_eq!(fs::read_to_string(agents).unwrap(), before);
        assert!(before.starts_with("before\n") && before.ends_with("after\n"));
    }

    #[test]
    fn init_options_skip_scaffold_and_opt_in_without_changing_defaults() {
        let tmp = TempDir::new();
        let exe = tmp.0.join("binary");
        fs::write(&exe, "binary").unwrap();
        let layout = |name: &str| Layout {
            config: tmp.0.join(name).join(".config").join("chain-home"),
            home: tmp.0.join(name),
            executable: exe.clone(),
        };
        let config =
            |layout: &Layout| fs::read_to_string(layout.config.join("config.toml")).unwrap();

        let defaults = layout("defaults");
        let repo = tmp.0.join("default-repo");
        defaults
            .init(Mode::Lite, TargetHost::Claude, &repo, false, false)
            .unwrap();
        assert_eq!(config(&defaults), "[auto_detect]\nenabled = true\n");
        assert!(join_rel(&repo, "docs/verification/README.md").is_file());

        let custom = layout("custom");
        let repo = tmp.0.join("custom-repo");
        let options = InitOptions {
            no_scaffold: true,
            opt_in: true,
            ..Default::default()
        };
        custom
            .init_with_options(Mode::Lite, TargetHost::Claude, &repo, options)
            .unwrap();
        assert_eq!(config(&custom), "[auto_detect]\nenabled = false\n");
        assert!(!repo.join("docs").exists());
        assert!(join_rel(&custom.home, ".claude/skills/orchestrate/SKILL.md").is_file());

        defaults
            .init_with_options(Mode::Lite, TargetHost::Claude, &repo, options)
            .unwrap();
        assert_eq!(config(&defaults), "[auto_detect]\nenabled = true\n");
        assert!(!repo.join("docs").exists());
    }

    #[test]
    fn installed_antigravity_hooks_are_valid_json_with_platform_commands() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let exe = tmp.0.join("binary");
        fs::write(&exe, "binary").unwrap();
        let layout = Layout {
            config: home.join(".config").join("chain-home"),
            home: home.clone(),
            executable: exe,
        };
        layout
            .init(
                Mode::Full,
                TargetHost::Antigravity,
                &tmp.0.join("repo"),
                false,
                false,
            )
            .unwrap();
        let text = fs::read_to_string(join_rel(
            &home,
            ".gemini/config/plugins/chain-home/hooks.json",
        ))
        .unwrap();
        let hooks = serde_json::from_str::<Value>(&text).unwrap();
        let guard = &hooks["chain-home-guard"];
        let prefix = if cfg!(windows) {
            r".\bin\chain-home.exe hook "
        } else {
            "./bin/chain-home hook "
        };
        assert_eq!(guard.as_object().unwrap().len(), 4);
        assert_eq!(guard["enabled"], true);
        assert_eq!(
            guard["PreInvocation"][0]["command"],
            format!("{prefix}PreInvocation --host antigravity")
        );
        assert_eq!(
            guard["PreToolUse"][0]["hooks"][0]["command"],
            format!("{prefix}PreToolUse")
        );
        assert_eq!(guard["Stop"][0]["command"], format!("{prefix}Stop"));
    }

    #[test]
    fn pre_commit_respects_git_hook_path_preview_and_force() {
        let tmp = TempDir::new();
        let exe = tmp.0.join("bin's folder/chain-home");
        let apply = |force, dry| install_pre_commit(&tmp.0, &exe, force, dry);
        assert!(apply(false, true).is_err());
        tmp.git(&["init", "-q"]);
        tmp.git(&["config", "core.hooksPath", "custom hooks"]);
        let path = tmp.0.join("custom hooks/pre-commit");
        apply(false, true).unwrap();
        assert!(!path.exists());
        apply(false, false).unwrap();
        let script = fs::read_to_string(&path).unwrap();
        assert!(script.starts_with("#!/bin/sh\n# CHAIN-HOME-PRE-COMMIT\n"));
        assert!(script.contains(r"bin'\''s folder/chain-home' static-audit --cached ."));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let can_execute = || fs::metadata(&path).unwrap().permissions().mode() & 0o100 != 0;
            assert!(can_execute());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            apply(false, false).unwrap();
            assert!(can_execute());
        }
        fs::write(&path, "custom").unwrap();
        apply(false, false).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "custom");
        apply(true, false).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), script);
    }
}
