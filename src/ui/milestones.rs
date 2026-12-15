use crate::{
    classifier::{combined_protected_paths, protected},
    config::{ChainHomeConfig, ProtectedPathConfig},
    paths::{absolute_path, find_git_root, resolve_path, same_path},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

pub(super) const FILE: &str = ".chain-home-milestones.json";
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Default, Deserialize)]
#[serde(default)]
struct MilestoneFile {
    project: Option<String>,
    summary: String,
    #[serde(alias = "updatedAt")]
    updated_at: String,
    milestones: Vec<MilestoneEntryInput>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct MilestoneStep {
    label: String,
    done: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MilestoneEntryInput {
    id: String,
    title: String,
    status: String,
    progress: Option<u8>,
    branch: String,
    note: String,
    steps: Vec<MilestoneStep>,
}

#[derive(Serialize)]
struct MilestoneEntry {
    id: String,
    title: String,
    status: String,
    progress: u8,
    branch: String,
    note: String,
    steps: Vec<MilestoneStep>,
}

impl From<MilestoneEntryInput> for MilestoneEntry {
    fn from(input: MilestoneEntryInput) -> Self {
        let steps = input.steps;
        let progress = match input.progress {
            Some(p) => p.min(100),
            None if steps.is_empty() => 0,
            None => ((steps.iter().filter(|s| s.done).count() * 100) / steps.len()).min(100) as u8,
        };
        let status = if input.status.trim().is_empty() {
            match progress {
                0 => "planned",
                100 => "done",
                _ => "in_progress",
            }
            .into()
        } else {
            input.status
        };
        Self {
            id: input.id,
            title: input.title,
            status,
            progress,
            branch: input.branch,
            note: input.note,
            steps,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Board {
    project: String,
    workdir: PathBuf,
    summary: String,
    updated_at: String,
    milestones: Vec<MilestoneEntry>,
}

fn read_board(dir: &Path, path: &Path) -> Option<Board> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    let file: MilestoneFile = serde_json::from_slice(&bytes).ok()?;
    let project = file
        .project
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            dir.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        });
    Some(Board {
        project,
        workdir: dir.to_owned(),
        summary: file.summary,
        updated_at: file.updated_at,
        milestones: file.milestones.into_iter().map(Into::into).collect(),
    })
}

fn permitted(path: &Path, bases: &[&Path], rules: &[ProtectedPathConfig]) -> Option<PathBuf> {
    let blocked = |p: &Path| {
        protected(p, None, rules) || bases.iter().any(|base| protected(p, Some(base), rules))
    };
    if blocked(path) {
        return None;
    }
    let resolved = resolve_path(path.to_str()?, None);
    (!blocked(&resolved)).then_some(resolved)
}

pub(super) fn discover(workdir: &Path, cfg: &ChainHomeConfig) -> io::Result<Vec<Board>> {
    let rules = combined_protected_paths(cfg)?;
    let root = find_git_root(workdir);
    let registered = cfg
        .registered_projects
        .values()
        .flat_map(|project| &project.paths)
        .filter(|path| !path.trim().is_empty())
        .map(|path| absolute_path(path, None));
    let candidates = root
        .iter()
        .cloned()
        .chain([workdir.to_owned()])
        .chain(registered);
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut boards = Vec::new();
    for candidate in candidates {
        let mut bases = vec![workdir, root.as_deref().unwrap_or(workdir)];
        let Some(dir) = permitted(&candidate, &bases, &rules) else {
            continue;
        };
        if !dir.is_dir() || seen.iter().any(|other| same_path(other, &dir)) {
            continue;
        }
        bases.push(&dir);
        if protected(&dir, Some(&dir), &rules) {
            continue;
        }
        if let Some(file) = permitted(&dir.join(FILE), &bases, &rules) {
            if let Some(board) = read_board(&dir, &file) {
                boards.push(board);
            }
        }
        seen.push(dir);
    }
    Ok(boards)
}
