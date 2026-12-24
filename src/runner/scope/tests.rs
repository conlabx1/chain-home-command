use super::*;
use crate::test_support::TempDir;
#[cfg(unix)]
use std::os::unix::fs::symlink;

#[test]
fn normalize_rejects_escape_and_control_chars_and_folds_case_and_nfc() {
    let dir = TempDir::new();
    for bad in [
        "",
        "../outside",
        "src/../../outside",
        "/etc/passwd",
        "a\0b",
        "a\nb",
        "src/\u{202E}file.rs",
    ] {
        assert!(
            normalize_repo_path(&dir.0, bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }

    let root_norm = normalize_repo_path(&dir.0, ".").unwrap();
    assert_eq!(root_norm.display, "");
    assert!(root_norm.key_components.is_empty());

    let a_lower = normalize_repo_path(&dir.0, "src/a").unwrap();
    let a_upper = normalize_repo_path(&dir.0, "src/A/../a").unwrap();
    let ab = normalize_repo_path(&dir.0, "src/ab").unwrap();
    let a_sub = normalize_repo_path(&dir.0, "src/a/sub").unwrap();
    assert!(paths_overlap(&a_lower, &a_upper));
    assert!(paths_overlap(&a_lower, &a_sub));
    assert!(paths_overlap(&root_norm, &a_sub));
    assert!(!paths_overlap(&a_lower, &ab));

    let nfd = normalize_repo_path(&dir.0, "cafe\u{301}/file.rs").unwrap();
    let nfc_path = normalize_repo_path(&dir.0, "CAFÉ/FILE.rs").unwrap();
    assert!(paths_overlap(&nfd, &nfc_path));
    assert!(path_allowed(&nfd, &[nfc_path]));
}

#[test]
fn lexical_and_resolved_paths_keep_literal_tilde_and_reject_transient_escape() {
    let dir = TempDir::new();
    fs::write(dir.0.join("~"), "literal").unwrap();
    for normalize in [normalize_repo_path, normalize_lexical_repo_path] {
        assert_eq!(normalize(&dir.0, "~").unwrap().display, "~");
        let path = dir.0.join("src/./a/../Café");
        let normalized = normalize(&dir.0, path.to_str().unwrap()).unwrap();
        assert_eq!(normalized.display, "src/Café");
        assert_eq!(normalized.key_components, ["src", "café"]);
        let reentry = dir.0.join("..").join(dir.0.file_name().unwrap());
        assert!(normalize(&dir.0, reentry.to_str().unwrap()).is_err());
    }
    let other = TempDir::new();
    assert_eq!(
        normalize_repo_path(&other.0, "~/lib.rs").unwrap().display,
        "~/lib.rs"
    );
}

#[cfg(unix)]
#[test]
fn normalize_resolves_in_repo_symlink_and_rejects_escape_symlink() {
    let dir = TempDir::new();
    let outside = TempDir::new();
    fs::create_dir_all(dir.0.join("src/a")).unwrap();
    symlink(dir.0.join("src/a"), dir.0.join("alias")).unwrap();
    symlink(&outside.0, dir.0.join("escape")).unwrap();
    symlink(outside.0.join("missing"), dir.0.join("dangling_escape")).unwrap();

    let aliased = normalize_repo_path(&dir.0, "alias/mod.rs").unwrap();
    let direct = normalize_repo_path(&dir.0, "src/a/mod.rs").unwrap();
    assert_eq!(aliased.key_components, direct.key_components);
    assert!(normalize_repo_path(&dir.0, "escape/file").is_err());
    assert!(normalize_repo_path(&dir.0, "dangling_escape").is_err());
}

#[cfg(unix)]
#[test]
fn scope_checks_the_link_name_and_target_for_changes_and_each_rename_side() {
    let dir = TempDir::new();
    let root = &dir.0;
    fs::create_dir_all(root.join("src/a")).unwrap();
    fs::create_dir_all(root.join("src/b")).unwrap();
    fs::write(root.join("src/a/hijack.rs"), "in scope").unwrap();
    symlink("../a/hijack.rs", root.join("src/b/auth.rs")).unwrap();
    symlink("../b/missing.rs", root.join("src/a/link")).unwrap();
    symlink("link", root.join("src/a/indirect")).unwrap();
    let allowed = [normalize_repo_path(root, "src/a").unwrap()];
    for (name, target) in [
        ("src/b/auth.rs", "src/a/hijack.rs"),
        ("src/a/link", "src/b/missing.rs"),
        ("src/a/indirect", "src/b/missing.rs"),
    ] {
        assert_eq!(
            normalize_lexical_repo_path(root, name).unwrap().display,
            name
        );
        assert_eq!(normalize_repo_path(root, name).unwrap().display, target);
        let ok = "src/a/ok.rs";
        for (files, pairs) in [
            (vec![name.to_owned()], vec![]),
            (vec![], vec![(name.to_owned(), ok.to_owned())]),
            (vec![], vec![(ok.to_owned(), name.to_owned())]),
        ] {
            assert_eq!(
                collect_scope_violations(root, &files, &pairs, &allowed).unwrap(),
                [name]
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn dangling_links_cannot_escape_in_chains_or_as_intermediate_components() {
    let dir = TempDir::new();
    let root = &dir.0;
    let outside = TempDir::new();
    fs::create_dir_all(root.join("src/a")).unwrap();
    symlink("hop2", root.join("hop1")).unwrap();
    symlink(outside.0.join("missing"), root.join("hop2")).unwrap();
    symlink(outside.0.join("missing"), root.join("src/a/dir_link")).unwrap();
    symlink("../b/missing", root.join("src/a/inside")).unwrap();
    let allowed = [normalize_repo_path(root, ".").unwrap()];
    for raw in ["hop1", "src/a/dir_link/child.rs", "src/a/dir_link/../a"] {
        assert!(normalize_repo_path(root, raw).is_err());
        assert_eq!(
            collect_scope_violations(root, &[raw.into()], &[], &allowed).unwrap(),
            [raw]
        );
    }
    assert_eq!(
        normalize_repo_path(root, "src/a/inside/child.rs")
            .unwrap()
            .display,
        "src/b/missing/child.rs"
    );
    assert_eq!(
        normalize_repo_path(root, "src/a/inside/../child.rs")
            .unwrap()
            .display,
        "src/b/child.rs"
    );
}

#[cfg(unix)]
#[test]
fn symlink_walk_accepts_32_hops_and_rejects_longer_chains_and_cycles() {
    let dir = TempDir::new();
    for i in 0..33 {
        symlink(format!("link{}", i + 1), dir.0.join(format!("link{i}"))).unwrap();
    }
    assert_eq!(
        normalize_repo_path(&dir.0, "link1").unwrap().display,
        "link33"
    );
    assert!(normalize_repo_path(&dir.0, "link0").is_err());
    symlink("cycle", dir.0.join("cycle")).unwrap();
    assert!(normalize_repo_path(&dir.0, "cycle/child").is_err());
}

#[test]
fn collect_scope_violations_checks_prefix_boundary_and_both_rename_sides() {
    let dir = TempDir::new();
    let allowed = vec![normalize_repo_path(&dir.0, "src/a").unwrap()];
    let changed = vec![
        "src/a/ok.rs".into(),
        "src/ab/not_ok.rs".into(),
        "src/b/out.rs".into(),
    ];
    let renames = vec![
        ("src/a/old.rs".into(), "src/c/moved_out.rs".into()),
        ("src/d/moved_in.rs".into(), "src/a/new.rs".into()),
    ];
    let violations = collect_scope_violations(&dir.0, &changed, &renames, &allowed).unwrap();
    assert_eq!(
        violations,
        vec![
            "src/ab/not_ok.rs",
            "src/b/out.rs",
            "src/c/moved_out.rs",
            "src/d/moved_in.rs",
        ]
    );
}

fn init_repo() -> TempDir {
    let repo = TempDir::new();
    repo.git(&["init", "-q"]);
    fs::create_dir_all(repo.0.join("src")).unwrap();
    fs::write(repo.0.join("src/lib.rs"), "v1\n").unwrap();
    fs::write(repo.0.join("src/unrelated.rs"), "original\n").unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "init",
    ]);
    repo
}

#[test]
fn save_scope_patch_persists_diff_and_untracked_without_reverting_worktree() {
    let repo = init_repo();
    let state = TempDir::new();
    fs::write(repo.0.join("src/lib.rs"), "v2\n").unwrap();
    fs::write(repo.0.join("src/extra.rs"), "new\n").unwrap();
    fs::write(repo.0.join("src/unrelated.rs"), "private dirty edit\n").unwrap();

    let patch_path = save_scope_patch(
        &state.0,
        &repo.0,
        "HEAD",
        "ORCH-SCOPE-1",
        &["src/lib.rs".into(), "src/extra.rs".into()],
        &["src/lib.rs".into(), "src/extra.rs".into()],
    )
    .unwrap();
    let content = fs::read_to_string(&patch_path).unwrap();
    assert!(content.contains("# violation: src/lib.rs"));
    assert!(content.contains("# untracked_changed: src/extra.rs"));
    assert!(content.contains("+v2"));
    assert!(!content.contains("unrelated.rs"));
    assert!(!content.contains("private dirty edit"));
    assert_eq!(
        fs::read_to_string(repo.0.join("src/lib.rs")).unwrap(),
        "v2\n"
    );
    assert!(repo.0.join("src/extra.rs").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&patch_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(save_scope_patch(&state.0, &repo.0, "HEAD", "../bad", &[], &[]).is_err());
}

#[cfg(unix)]
#[test]
fn patch_disables_git_helpers_uses_literal_paths_and_sanitizes_headers() {
    use std::os::unix::fs::PermissionsExt;
    let repo = init_repo();
    let state = TempDir::new();
    let helper = state.0.join("diff-helper");
    fs::write(&helper, "#!/bin/sh\ntouch helper-ran\nexit 1\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let helper = helper.to_str().unwrap();
    repo.git(&["config", "diff.external", helper]);
    repo.git(&["config", "diff.custom.textconv", helper]);
    fs::write(repo.0.join(".gitattributes"), "*.rs diff=custom\n").unwrap();
    fs::write(repo.0.join("src/unrelated.rs"), "dirty\n").unwrap();
    fs::write(repo.0.join("src/*.rs"), "literal\n").unwrap();
    repo.git(&["--literal-pathspecs", "add", "--", "src/*.rs"]);
    let hostile = "src/\x1b[31mnew\n# injected.rs";
    fs::write(repo.0.join(hostile), "new\n").unwrap();
    let changed = ["src/*.rs".into(), hostile.into()];
    let path = save_scope_patch(&state.0, &repo.0, "HEAD", "literal", &changed, &changed).unwrap();
    let patch = fs::read_to_string(path).unwrap();
    assert!(!repo.0.join("helper-ran").exists());
    assert!(patch.contains("+literal"));
    assert!(!patch.contains("unrelated.rs"));
    assert!(patch.contains("# violation: src/new # injected.rs\n"));
    assert!(patch.contains("# untracked_changed: src/new # injected.rs\n"));
    assert!(!patch.contains('\x1b'));
}

#[test]
fn empty_changes_do_not_dump_a_diff_and_git_errors_are_not_silenced() {
    let repo = init_repo();
    let state = TempDir::new();
    fs::write(repo.0.join("src/unrelated.rs"), "dirty\n").unwrap();
    let patch = save_scope_patch(&state.0, &repo.0, "HEAD", "empty", &[], &[]).unwrap();
    let text = fs::read_to_string(patch).unwrap();
    assert!(!text.contains("diff --git"));
    assert!(!text.contains("dirty"));
    let changed = ["src/lib.rs".into()];
    let bad = save_scope_patch(&state.0, &repo.0, "no-such-base", "bad", &[], &changed);
    assert!(bad.unwrap_err().to_string().contains("git diff failed"));
    assert!(!state.0.join("scope-patches/bad.patch").exists());
    assert!(collect_untracked_changed(&state.0, &changed).is_err());
}

#[test]
fn prunes_only_old_patch_files_under_the_history_lock() {
    let repo = TempDir::new();
    let state = TempDir::new();
    let dir = state.0.join("scope-patches");
    fs::create_dir_all(dir.join("keep.patch")).unwrap();
    fs::write(dir.join("keep.txt"), "keep").unwrap();
    for i in 0..55 {
        save_scope_patch(&state.0, &repo.0, "HEAD", &format!("run{i:02}"), &[], &[]).unwrap();
    }
    assert!(state.0.join("scope-patches.lock").is_file());
    assert_eq!(history::oldest_first(&dir, "patch").unwrap().len(), 50);
    assert!(!dir.join("run04.patch").exists());
    assert!(dir.join("run05.patch").is_file());
    assert!(dir.join("run54.patch").is_file());
    assert!(dir.join("keep.patch").is_dir());
    assert!(dir.join("keep.txt").is_file());
}

#[test]
fn large_binary_patch_is_bounded_and_marked_truncated() {
    use rand::{RngCore, SeedableRng};
    let repo = init_repo();
    let state = TempDir::new();
    let mut bytes = vec![0; MAX_SCOPE_PATCH_BYTES + 1];
    rand::rngs::StdRng::seed_from_u64(211).fill_bytes(&mut bytes);
    bytes[0] = 0;
    fs::write(repo.0.join("src/lib.rs"), bytes).unwrap();
    let changed = ["src/lib.rs".into()];
    let path = save_scope_patch(&state.0, &repo.0, "HEAD", "big", &changed, &changed).unwrap();
    let patch = fs::read_to_string(path).unwrap();
    assert!(patch.contains("GIT binary patch"));
    assert!(patch.ends_with("# [diff truncated at 4 MiB]\n"));
    assert!(patch.len() <= MAX_SCOPE_PATCH_BYTES + 256);
}
