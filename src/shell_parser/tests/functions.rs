use super::*;

#[test]
fn function_install_resolves_local_paths_and_command_substitutions() {
    let tmp = TempDir::new();
    let script = r#"atomic_install() { local src="$1"; local dst="$2"; local parent; parent="$(/usr/bin/dirname "$dst")"; tmp="$(/usr/bin/mktemp "$parent/.tmp.XXXX")"; /bin/cp "$src" "$tmp"; /bin/mv -f "$tmp" "$dst"; }; atomic_install stage ~/.gemini/config/plugins/chain-home/bin/chain-home-guard"#;
    let writes = inspect(script, &tmp.0).shell_write_targets;
    for name in ["chain-home-guard", ".tmp.XXXX"] {
        let path = format!("~/.gemini/config/plugins/chain-home/bin/{name}");
        assert!(writes.contains(&resolve_path(&path, None)), "{writes:?}");
    }
}

#[test]
fn function_definitions_are_deferred_and_arguments_preserve_boundaries() {
    let tmp = TempDir::new();
    let definition = r#"function wipe { rm -rf "$@"; };"#;
    let unused = inspect(definition, &tmp.0);
    assert!(unused.shell_write_targets.is_empty());
    assert!(unused.deletion_signals.is_empty());
    let wipe = inspect(&format!("{definition} wipe ~/.gemini/x"), &tmp.0);
    let expected = [resolve_path("~/.gemini/x", None)];
    assert_eq!(wipe.shell_write_targets, expected);
    assert_eq!(wipe.shell_recursive_delete_targets, expected);
    for script in [
        r#"function wipe() { { rm -rf "${@}"; }; }; wipe "a b" c"#,
        r#"wipe() ( ( rm -rf $@ ) ); wipe "a b" c"#,
        r#"wipe() { rm -rf "$@"; }; call() { wipe "$@"; }; call "a b" c"#,
    ] {
        let r = inspect(script, &tmp.0);
        let expected = ["a b", "c"].map(|p| resolve_path(p, Some(&tmp.0)));
        assert_eq!(r.shell_write_targets, expected, "{script}");
        assert_eq!(r.shell_recursive_delete_targets, expected, "{script}");
    }
}

#[test]
fn function_arguments_and_declarations_are_scoped_and_bounded() {
    let tmp = TempDir::new();
    for (declaration, expected) in [
        ("local -r", vec!["inner", "outer"]),
        ("declare -x", vec!["inner", "outer"]),
        ("typeset -g", vec!["inner"]),
        ("readonly", vec!["inner"]),
        ("export", vec!["inner"]),
    ] {
        let script = format!(
            r#"dst=outer; save() {{ {declaration} dst="$1"; cp src "$dst"; }}; save inner; cp src "$dst""#
        );
        let expected: Vec<_> = expected
            .into_iter()
            .map(|p| resolve_path(p, Some(&tmp.0)))
            .collect();
        assert_eq!(
            inspect(&script, &tmp.0).shell_write_targets,
            expected,
            "{script}"
        );
    }
    let star = r#"save() { cp src "$*"; cp src "${*}"; }; save a b"#;
    assert_eq!(
        inspect(star, &tmp.0).shell_write_targets,
        [resolve_path("a b", Some(&tmp.0))]
    );
    let nested = r#"inner() { touch "$2" "$@"; }; outer() { inner first; }; outer x stale"#;
    assert!(!inspect(nested, &tmp.0)
        .shell_write_targets
        .contains(&resolve_path("stale", Some(&tmp.0))));
    assert!(inspect("f() { f; f; }; f", &tmp.0)
        .shell_write_targets
        .is_empty());
    let mut script = String::from(r#"f() { cp src "$1"; };"#);
    for i in 0..40 {
        script.push_str(&format!(" f {i};"));
    }
    assert_eq!(inspect(&script, &tmp.0).shell_write_targets.len(), 32);
}

#[test]
fn bounded_for_loops_bind_nested_items_and_function_arguments() {
    let tmp = TempDir::new();
    let script = r#"for p in ~/.gemini/a ~/.gemini/b; do cp src "$p"; done"#;
    assert_eq!(
        inspect(script, &tmp.0).shell_write_targets,
        ["~/.gemini/a", "~/.gemini/b"].map(|p| resolve_path(p, None))
    );
    let script = r#"copy_all() {
        for p in "$@"; do
            for name in x y; do echo done; cp src "$p/$name"; done
        done
    }; copy_all "a b" c"#;
    assert_eq!(
        inspect(script, &tmp.0).shell_write_targets,
        ["a b/x", "a b/y", "c/x", "c/y"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
    let words = (0..40).map(|i| format!(" {i}")).collect::<String>();
    let script = format!(r#"for p in{words}; do touch "$p"; done"#);
    assert_eq!(inspect(&script, &tmp.0).shell_write_targets.len(), 32);
}

#[test]
fn macos_launchers_only_record_protected_mutations() {
    let tmp = TempDir::new();
    let app = "~/Applications/Chain Home Control.app";
    let plist = "~/Library/LaunchAgents/com.chainhome.updater.plist";
    let config = ChainHomeConfig {
        protected_paths: [app, "~/Library/LaunchAgents", "private"]
            .map(|path| crate::config::ProtectedPathConfig {
                path: path.into(),
                allow_exceptions: vec![],
            })
            .into(),
        ..Default::default()
    };
    let writes = |script: &str| inspect_shell_command(script, &tmp.0, &config).shell_write_targets;
    for script in [
        r#"open -a "Chain Home Control""#,
        r#"open ~/Applications/"Chain Home Control.app""#,
        r#"/usr/bin/open -a "$HOME/Applications/Chain Home Control.app" README.md"#,
    ] {
        assert_eq!(writes(script), [resolve_path(app, None)], "{script}");
    }
    for verb in [
        "bootstrap",
        "bootout",
        "load",
        "unload",
        "enable",
        "disable",
        "remove",
        "kickstart",
    ] {
        let script = format!("launchctl {verb} gui/501 {plist}");
        assert_eq!(writes(&script), [resolve_path(plist, None)], "{verb}");
    }
    for script in [
        "open README.md",
        "open -a TextEdit README.md",
        "launchctl bootout gui/501 ~/Library/Other/x.plist",
        "launchctl print gui/501/com.chainhome.ui",
        "launchctl list ~/Library/LaunchAgents/example.plist",
        "launchctl print ~/Library/LaunchAgents/example.plist",
    ] {
        assert!(writes(script).is_empty(), "{script}");
    }
    assert_eq!(
        writes("cd sub; open ../private/item"),
        [resolve_path("private/item", Some(&tmp.0))]
    );
}

#[test]
fn nested_function_definitions_and_conditional_loops_respect_command_boundaries() {
    let tmp = TempDir::new();
    let outer = r#"function outer {
        function save { local -r target="$1"; cp src "$target"; }
        save "$1"
    }"#;
    assert!(inspect(outer, &tmp.0).shell_write_targets.is_empty());
    let call = format!("{outer}; outer ~/.gemini/settings");
    assert_eq!(
        inspect(&call, &tmp.0).shell_write_targets,
        [resolve_path("~/.gemini/settings", None)]
    );
    let conditional = r#"
        if test -d .; then for d in a b; do
            for f in x y; do cp src "$d/$f"; done
        done; fi
    "#;
    assert_eq!(
        inspect(conditional, &tmp.0).shell_write_targets,
        ["a/x", "a/y", "b/x", "b/y"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
}

#[test]
fn nested_loop_limit_preserves_following_commands() {
    let tmp = TempDir::new();
    let script = r#"
        for a in one; do for b in two; do for c in three; do for d in four; do
            touch "$a/$b/$c/$d"
            for e in five; do touch "$e"; done
        done; done; done; done
        touch after
    "#;
    let result = inspect(script, &tmp.0);
    assert!(result.checks.is_empty());
    assert_eq!(
        result.shell_write_targets,
        ["one/two/three/four", "$e", "after"].map(|p| resolve_path(p, Some(&tmp.0)))
    );
}

#[test]
fn decoy_shadow_functions_hyphen_names_side_effects_and_partial_at() {
    let tmp = TempDir::new();
    for s in [
        "rm() { :; }; command rm -rf ~/.gemini/x",
        "cp() { :; }; env cp evil ~/.gemini/settings.json",
        r#"my-install() { cp src "$1"; }; my-install ~/.gemini/settings.json"#,
        r#"set_dst() { dst=~/.gemini/y; }; set_dst; cp src "$dst""#,
        "set_dir() { cd ~/.gemini; }; set_dir; cp src target",
        r#"wrap() { cp src ~/.gemini/"$@"; }; wrap a b"#,
        r#"wrap() { for p; do cp src "$p"; done; }; wrap ~/.gemini/p1 ~/.gemini/p2"#,
    ] {
        let targets = inspect(s, &tmp.0).shell_write_targets;
        assert!(
            targets
                .iter()
                .any(|p| p.to_string_lossy().contains(".gemini")),
            "{s}"
        );
    }
    let rm_at = inspect(r#"w() { rm -rf ~/.gemini/"$@"; }; w a b"#, &tmp.0).shell_write_targets;
    assert!(
        rm_at.contains(&resolve_path("~/.gemini/a", None))
            && rm_at.contains(&resolve_path("~/.gemini/b", None))
    );
    let pfx = inspect(
        r#"f() { cp src "$DST"; }; DST=~/.gemini/z f; cp src "$DST""#,
        &tmp.0,
    )
    .shell_write_targets;
    assert_eq!(
        pfx,
        [
            resolve_path("~/.gemini/z", None),
            resolve_path("$DST", Some(&tmp.0))
        ]
    );
    let unset = inspect(
        r#"p="$(dirname "$UNSET_DIR/file")"; cp src "$p/out""#,
        &tmp.0,
    )
    .shell_write_targets;
    assert!(!unset.contains(&PathBuf::from("/out")));
    let mut cfg = ChainHomeConfig::default();
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: "~/Applications/Chain Home Control.app".into(),
            ..Default::default()
        });
    let attached =
        inspect_shell_command(r#"open -a"Chain Home Control""#, &tmp.0, &cfg).shell_write_targets;
    assert_eq!(
        attached,
        [resolve_path("~/Applications/Chain Home Control.app", None)]
    );
}

#[test]
fn fn_expansion_cap_clears_audit_attestation_and_local_stays_scoped() {
    let tmp = TempDir::new();
    let s = r#"dst=safe; f() { local dst=~/.gemini/x; local -r extra=1; cp src "$dst"; }; f; cp src "$dst""#;
    assert_eq!(
        inspect(s, &tmp.0).shell_write_targets,
        [
            resolve_path("~/.gemini/x", None),
            resolve_path("safe", Some(&tmp.0))
        ]
    );
    assert!(inspect(
        &format!("noop() {{ :; }}; git status; {}", "noop; ".repeat(40)),
        &tmp.0
    )
    .checks
    .is_empty());
}
