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

fn is_macos_os_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos") && matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

pub(super) fn reject_symlink_ancestors(root: &Path, path: &Path) -> io::Result<()> {
    let abs_root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let mut anc = PathBuf::new();
    for comp in abs_root.components() {
        anc.push(comp);
        if matches!(comp, std::path::Component::Normal(_)) && !is_macos_os_symlink(&anc) {
            check_not_symlink(&anc)?;
        }
    }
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
    // Preserve Unix permissions on upgrade. New executables still respect the
    // process umask, and first-install hard links must never replace a file.
    #[cfg(unix)]
    if replace {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = (meta.permissions().mode() & 0o777) | if executable { 0o100 } else { 0 };
            crate::fs_util::atomic_write_repo_bytes(path, content, Some(mode))?;
            return Ok(true);
        }
    }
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
            let permissions = {
                use std::os::unix::fs::PermissionsExt;
                let mode = (permissions.mode() & 0o777) | if executable { 0o100 } else { 0 };
                fs::Permissions::from_mode(mode)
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
    let mut git_cmd = std::process::Command::new("git");
    crate::child_env::sanitize_path_env(&mut git_cmd);
    crate::child_env::scrub_git_env(&mut git_cmd);
    let result = git_cmd
        .arg("-C")
        .arg(&root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--git-path",
            "hooks",
        ])
        .output()?;
    let dir = std::str::from_utf8(&result.stdout)
        .map_err(io::Error::other)?
        .trim_end_matches(['\r', '\n']);
    if !result.status.success() || dir.is_empty() {
        return Err(io::Error::other("Git 훅 디렉터리를 찾을 수 없습니다."));
    }
    let hooks_dir = root.join(dir);
    let path = hooks_dir.join("pre-commit");
    let hook_root = if path.starts_with(&root) {
        &root
    } else {
        &hooks_dir
    };
    reject_symlink_ancestors(hook_root, &path)?;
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
    install_under(
        hook_root,
        &path,
        script.as_bytes(),
        existing.is_some(),
        dry,
        true,
    )?;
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

fn merge_antigravity_hooks(
    existing: Option<Vec<u8>>,
    desired: &str,
    force: bool,
) -> io::Result<Vec<u8>> {
    let Some(bytes) = existing.filter(|_| !force) else {
        return Ok(desired.as_bytes().to_vec());
    };
    let (Ok(mut root), Ok(want)) = (
        serde_json::from_slice::<Value>(&bytes),
        serde_json::from_str::<Value>(desired),
    ) else {
        return Ok(bytes);
    };
    let (Some(guard), Some(items)) = (
        root.get_mut("chain-home-guard")
            .and_then(Value::as_object_mut),
        want["chain-home-guard"]["PreInvocation"].as_array(),
    ) else {
        return Ok(bytes);
    };
    let Some(arr) = guard
        .entry("PreInvocation")
        .or_insert_with(|| json!([]))
        .as_array_mut()
    else {
        return Ok(bytes);
    };
    let mut changed = false;
    for item in items {
        if !arr.iter().any(|e| e["command"] == item["command"]) {
            arr.push(item.clone());
            changed = true;
        }
    }
    if !changed {
        return Ok(bytes);
    }
    let mut out = serde_json::to_vec_pretty(&root)?;
    out.push(b'\n');
    Ok(out)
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

    #[cfg(test)]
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
        let lock_cursor = host == TargetHost::Cursor;
        let lock_claude =
            mode == Mode::Full && matches!(host, TargetHost::All | TargetHost::Claude);
        let lock_agents =
            options.provider_neutral || matches!(host, TargetHost::All | TargetHost::Codex);
        if options.dry || (!lock_cursor && !lock_claude && !lock_agents) {
            return apply();
        }
        let claude = self.config.join("modes.lock");
        let agents = self.config.join("init-agents.lock");
        let cursor = self.config.join("init-cursor.lock");
        for (need, lock) in [
            (lock_cursor, &cursor),
            (lock_claude, &claude),
            (lock_agents, &agents),
        ] {
            if need {
                reject_symlink_ancestors(&self.config, lock)?;
            }
        }
        crate::fs_util::ensure_private_dir(&self.config)?;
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
        if !dry {
            crate::fs_util::ensure_private_dir(&self.config)?;
        }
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

    fn install_antigravity(
        &self,
        plugin: &Path,
        bin_name: &str,
        force: bool,
        dry: bool,
    ) -> io::Result<()> {
        for (name, data) in PLUGIN {
            let dest = join_rel(plugin, name);
            if name == "hooks.json" {
                reject_symlink_ancestors(&self.home, &dest)?;
                let merged =
                    merge_antigravity_hooks(read(&dest)?, &antigravity_hooks(data), force)?;
                install_under(&self.home, &dest, &merged, true, dry, false)?;
            } else {
                install_under(&self.home, &dest, data.as_bytes(), force, dry, false)?;
            }
        }
        install_binary(
            &self.home,
            &plugin.join("bin").join(bin_name),
            &self.executable,
            dry,
        )?;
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
            self.install_antigravity(&plugin, &bin_name, force, dry)?;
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
mod tests;
