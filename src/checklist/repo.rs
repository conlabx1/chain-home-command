use regex::Regex;
use std::{collections::BTreeSet, fs, io, path::Path, process::Command};

pub(super) fn forbidden(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    let name = name.to_ascii_lowercase();
    if example(&name) {
        return false;
    }
    if name == "secrets" || name.starts_with("secrets.") {
        return !rx!(r"\.(rs|swift|tsx?|jsx?|mjs|cjs|py|go|rb|java|kt|md)$").is_match(&name);
    }
    matches!(
        name.as_str(),
        ".env" | "auth.json" | "credentials.json" | "passwords.txt"
    ) || name.starts_with(".env.")
        || [
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".keystore",
            ".mobileprovision",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

pub(super) fn example(name: &str) -> bool {
    matches!(name, ".env.example" | ".env.template" | ".env.sample")
        || ["secrets.example", "secrets.template", "secrets.sample"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    let out = cmd
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(super) fn head(root: &Path) -> Option<String> {
    git(root, &["rev-parse", "--verify", "HEAD"]).map(|s| s.trim().to_owned())
}

fn paths(root: &Path, args: &[&str]) -> Option<Vec<String>> {
    Some(
        git(root, args)?
            .split_terminator('\0')
            .map(String::from)
            .collect(),
    )
}

pub(super) fn diff(root: &Path, base: &str) -> Option<Vec<String>> {
    if base.eq_ignore_ascii_case("WORKTREE") {
        let mut files = BTreeSet::new();
        for args in [
            &["diff", "--name-only", "-z", "--relative"][..],
            &["diff", "--cached", "--name-only", "-z", "--relative"],
            &["ls-files", "--others", "--exclude-standard", "-z"],
        ] {
            files.extend(paths(root, args)?);
        }
        return Some(files.into_iter().collect());
    }
    if base.starts_with('-') || base.is_empty() {
        return None;
    }
    if base == "HEAD~1" && git(root, &["rev-parse", "--verify", base]).is_none() {
        return paths(
            root,
            &[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "--relative",
                "-z",
                "-r",
                "--root",
                "HEAD",
            ],
        );
    }
    paths(
        root,
        &[
            "diff",
            "--name-only",
            "--relative",
            "-z",
            &format!("{base}..HEAD"),
            "--",
        ],
    )
}

fn safe_text(root: &Path, canonical_root: &Path, rel: &str) -> String {
    let rel = Path::new(rel);
    if forbidden(rel) {
        return String::new();
    }
    let mut path = root.to_path_buf();
    for component in rel.components() {
        let std::path::Component::Normal(name) = component else {
            return String::new();
        };
        path.push(name);
        if !path.symlink_metadata().is_ok_and(|m| !m.is_symlink()) {
            return String::new();
        }
    }
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 512 * 1024)
        || !path
            .canonicalize()
            .is_ok_and(|c| c.starts_with(canonical_root))
    {
        return String::new();
    }
    match fs::read(path) {
        Ok(b) if !b.contains(&0) => String::from_utf8_lossy(&b).into_owned(),
        _ => String::new(),
    }
}

// Outside a Git worktree, apply local ignore rules before descending into directories.
fn walk(
    root: &Path,
    dir: &str,
    rules: &mut Vec<(Regex, bool)>,
    out: &mut Vec<String>,
) -> io::Result<()> {
    let start = rules.len();
    for line in safe_text(root, root, &format!("{dir}.gitignore"))
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let pattern = line.trim_start_matches('!').trim_end_matches('/');
        let prefix = if pattern.contains('/') {
            ""
        } else {
            "(?:.*/)?"
        };
        let body = regex::escape(pattern.trim_start_matches('/'))
            .replace(r"\*\*", ".*")
            .replace(r"\*", "[^/]*")
            .replace(r"\?", "[^/]");
        if let Ok(rx) = Regex::new(&format!("^{}{prefix}{body}$", regex::escape(dir))) {
            rules.push((rx, !line.starts_with('!')));
        }
    }
    for entry in fs::read_dir(root.join(dir))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("{dir}{name}");
        if rules
            .iter()
            .rev()
            .find(|(rx, _)| rx.is_match(&rel))
            .is_some_and(|(_, skip)| *skip)
        {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if !matches!(
                name.as_str(),
                ".git"
                    | ".build"
                    | "target"
                    | "node_modules"
                    | "dist"
                    | ".next"
                    | ".nuxt"
                    | ".svelte-kit"
                    | "venv"
                    | ".venv"
                    | "__pycache__"
                    | "build"
                    | "vendor"
                    | ".cache"
            ) {
                walk(root, &format!("{rel}/"), rules, out)?;
            }
        } else if kind.is_file() {
            out.push(rel);
        }
    }
    rules.truncate(start);
    Ok(())
}

pub(super) fn test_path(path: &str) -> bool {
    rx!(r"(?i)(^|/)(tests?|specs?|__tests__|fixtures|e2e|DebugUXSelfTest|selftest)(/|[._-])|(test|spec|tests)\.[a-z0-9]+$|Tests\.swift$").is_match(path)
}

pub(super) struct File {
    pub path: String,
    pub lower: String,
    pub text: String,
    pub test: bool,
    pub code: bool,
    pub image: bool,
    pub manifest: bool,
    pub size: u64,
}
impl File {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
    pub fn seo(&self) -> bool {
        matches!(
            self.name(),
            "robots.txt" | "robots.ts" | "sitemap.xml" | "sitemap.ts"
        )
    }
    pub fn cloud(&self) -> bool {
        matches!(
            self.name(),
            "Dockerfile"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "vercel.json"
                | "fly.toml"
                | "railway.json"
                | "Procfile"
                | "render.yaml"
        ) || self.lower.ends_with(".tf")
            || self.lower.contains("/k8s/")
            || self.lower.starts_with("k8s/")
    }
    fn load(root: &Path, canonical_root: &Path, path: String) -> Self {
        let lower = path.to_ascii_lowercase();
        let test = test_path(&path);
        let name = path.rsplit('/').next().unwrap_or(&path);
        let source = rx!(
            r"\.(rs|swift|tsx?|jsx?|mjs|cjs|py|go|rb|java|kt|html?|vue|svelte|astro|sql|prisma)$"
        )
        .is_match(&lower);
        let allowed = !forbidden(Path::new(&path));
        let code = source && !test && allowed;
        let image = !test && rx!(r"\.(png|jpe?g|webp|gif|avif)$").is_match(&lower);
        let manifest = matches!(
            name,
            "package.json"
                | "Cargo.toml"
                | "Package.swift"
                | "pyproject.toml"
                | "requirements.txt"
                | "go.mod"
                | "Gemfile"
                | "next.config.js"
                | "next.config.mjs"
                | "next.config.ts"
                | "vite.config.ts"
                | "nuxt.config.ts"
                | "svelte.config.js"
                | "astro.config.mjs"
                | "Dockerfile"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "vercel.json"
                | "fly.toml"
                | "railway.json"
        );
        let readable = manifest
            || source
            || rx!(r"\.(css|scss|sh|ps1|toml|ya?ml|json|md|txt|xml)$").is_match(&lower)
            || matches!(name, ".gitignore" | "Procfile" | "check" | "Makefile");
        let text = if allowed
            && readable
            && (!test || manifest || lower.ends_with(".sql") || lower.ends_with(".prisma"))
        {
            safe_text(root, canonical_root, &path)
        } else {
            String::new()
        };
        let size = if image {
            root.join(&path).symlink_metadata().map_or(0, |m| m.len())
        } else {
            0
        };
        Self {
            path,
            lower,
            text,
            test,
            code,
            image,
            manifest,
            size,
        }
    }
}

pub(super) struct Repo {
    pub files: Vec<File>,
    pub sha: Option<String>,
    pub changes: Vec<String>,
}
impl Repo {
    pub fn load(root: &Path, base: Option<&str>) -> io::Result<Self> {
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let tracked = paths(root, &["ls-files", "-z"]);
        let git = tracked.is_some();
        let mut names = tracked.unwrap_or_default();
        if !git {
            walk(&canonical_root, "", &mut Vec::new(), &mut names)?;
        }
        names.sort();
        names.dedup();
        let changes = match base {
            Some(base) if git => diff(root, base)
                .ok_or_else(|| io::Error::other("Git 비교 기준을 확인할 수 없습니다"))?,
            _ => Vec::new(),
        };
        Ok(Self {
            files: names
                .into_iter()
                .map(|p| File::load(root, &canonical_root, p))
                .collect(),
            sha: if git { head(root) } else { None },
            changes,
        })
    }
    pub fn code(&self) -> impl Iterator<Item = &File> {
        self.files.iter().filter(|f| f.code)
    }
    pub fn contains(&self, rx: &Regex) -> bool {
        self.code().any(|f| rx.is_match(&f.text))
    }
    pub fn text(&self, path: &str) -> &str {
        self.files
            .iter()
            .find(|f| f.path == path)
            .map_or("", |f| &f.text)
    }
}
