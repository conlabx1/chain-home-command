//! Cross-module filesystem and live platform checks.
use super::*;
#[cfg(target_os = "macos")]
fn run_sh(script: &str, spec: &SandboxSpec) -> std::process::Output {
    use std::process::Command;
    let wrapped = wrap_command(
        Path::new("/bin/sh"),
        &["-c".into(), script.into()],
        SandboxMode::Enforce,
        spec,
    )
    .unwrap();
    let mut cmd = Command::new(&wrapped.program);
    cmd.current_dir(&spec.workdir).args(&wrapped.args);
    for (k, v) in &wrapped.env_overrides {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_live_blocks_numeric_procargs_and_sibling_lookup() {
    use std::process::{Command, Stdio};

    let tmp = TempDir::new();
    let path = tmp.0.join("profile.sb");
    let spec = test_spec(&tmp.0, "readonly", false);
    fs::write(&path, render_seatbelt_profile(&spec).unwrap()).unwrap();
    // Keep a sibling alive on an open pipe until the probe exits.
    let mut sibling = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let probe = r#"
import ctypes as c, os, sys
lib = c.CDLL(None, use_errno=True)
sibling = int(sys.argv[1])
buf = c.create_string_buffer(1024 * 1024)
for key in (49, 38):  # KERN_PROCARGS2, KERN_PROCARGS
    mib = (c.c_int * 3)(1, key, sibling)
    size = c.c_size_t(len(buf))
    rc = lib.sysctl(mib, 3, buf, c.byref(size), None, 0)
    assert rc == -1, (key, rc)
pids = (c.c_int * 100000)()
n = lib.proc_listpids(1, 0, pids, c.sizeof(pids))
assert n <= 0 or set(pids[:n // c.sizeof(c.c_int)]) <= {0, os.getpid()}, n
assert lib.proc_pidpath(sibling, buf, 4096) <= 0
assert lib.proc_pidpath(os.getpid(), buf, 4096) > 0, c.get_errno()
lib.sysctlbyname.argtypes = [c.c_char_p, c.c_void_p, c.POINTER(c.c_size_t), c.c_void_p, c.c_size_t]
lib.sysctlbyname.restype = c.c_int
ver = c.create_string_buffer(1024)
vsize = c.c_size_t(len(ver))
assert lib.sysctlbyname(b"kern.version", ver, c.byref(vsize), None, 0) == 0, c.get_errno()
assert vsize.value > 0 and b"Darwin" in ver.value, ver.value
"#;
    let output = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(path)
        .args(["/usr/bin/python3", "-I", "-B", "-c", probe])
        .arg(sibling.id().to_string())
        .output()
        .unwrap();
    assert!(sibling.try_wait().unwrap().is_none());
    assert!(sibling.wait().unwrap().success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(71)
        && stderr.trim() == "sandbox-exec: sandbox_apply: Operation not permitted"
    {
        eprintln!("Nested Seatbelt blocked. Verify the profile outside the worker.");
        return;
    }
    assert!(output.status.success(), "{stderr}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_blocks_outside_protected_git_state_key_and_hardlink() {
    if !detect_sandbox_support().is_supported() {
        return;
    }
    let temp = TempDir::new();
    let (workdir, state_dir, cfg_dir, outside) = (
        temp.0.join("work"),
        temp.0.join("state"),
        temp.0.join("cfg"),
        temp.0.join("outside"),
    );
    let (protected, git_dir, tokens_dir, run_dir) = (
        workdir.join("protected"),
        workdir.join(".git"),
        state_dir.join("leaf-tokens"),
        state_dir.join("run"),
    );
    let key_path = cfg_dir.join("receipt.key");
    for d in [
        &protected,
        &git_dir,
        &tokens_dir,
        &run_dir,
        &cfg_dir,
        &outside,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&key_path, "secret-hex-key\n").unwrap();
    let (own_tok, other_tok) = (tokens_dir.join("own.json"), tokens_dir.join("other.json"));
    fs::write(&own_tok, "own-token\n").unwrap();
    fs::write(&other_tok, "other-token\n").unwrap();

    let sock_path = PathBuf::from(format!("/tmp/ch-sbipc-{:08x}.sock", rand::random::<u32>()));
    let ipc_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let mut write_spec = test_spec(&temp.0, "write", false);
    write_spec.home_read_allows = default_home_read_allows(&home_dir(), &workdir, None, None, None);
    write_spec.protected_paths = vec![protected.clone()];
    write_spec.deny_write_paths = vec![state_dir.clone(), git_dir.clone()];
    write_spec.deny_read_paths = vec![tokens_dir];
    write_spec.allow_read_files = vec![own_tok.clone()];
    write_spec.deny_ipc_dirs = vec![run_dir, sock_path.parent().unwrap().to_owned()];

    let ok = |cmd: String, spec: &SandboxSpec| run_sh(&cmd, spec).status.success();
    assert!(ok(
        format!("echo hi > '{}'", workdir.join("ok.txt").display()),
        &write_spec
    ));
    assert!(ok(format!("cat '{}'", own_tok.display()), &write_spec));
    for blocked_cmd in [
        format!("cat '{}'", other_tok.display()),
        format!("echo no > '{}'", outside.join("bad.txt").display()),
        format!("echo no > '{}'", protected.join("bad.txt").display()),
        format!("echo no > '{}'", git_dir.join("config").display()),
        format!("echo no > '{}'", state_dir.join("ledger.jsonl").display()),
        format!("cat '{}'", key_path.display()),
        format!(
            "ln '{}' '{}' && cat '{}'",
            key_path.display(),
            cfg_dir.join("hl.key").display(),
            cfg_dir.join("hl.key").display()
        ),
        format!(
            "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"{}\")'",
            sock_path.display()
        ),
    ] {
        assert!(
            !ok(blocked_cmd.clone(), &write_spec),
            "expected block: {blocked_cmd}"
        );
    }
    drop(ipc_listener);
    drop(fs::remove_file(&sock_path));
    assert!(render_seatbelt_profile(&SandboxSpec {
        receipt_key_path: workdir.join("receipt.key"),
        ..write_spec.clone()
    })
    .is_err());
    let ro_spec = SandboxSpec {
        capabilities: test_spec(&temp.0, "readonly", false).capabilities,
        ..write_spec
    };
    assert!(!ok(
        format!("echo no > '{}'", workdir.join("ro.txt").display()),
        &ro_spec
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_live_blocks_home_outside_allowlist_and_loopback_tcp() {
    if !detect_sandbox_support().is_supported() {
        return;
    }
    let temp = TempDir::new();
    let workdir = temp.0.join("work");
    fs::create_dir_all(&workdir).unwrap();
    let home = home_dir();
    let mut spec = test_spec(&temp.0, "write", false);
    spec.home_read_allows = default_home_read_allows(&home, &workdir, None, None, None);
    spec.deny_loopback = true;

    let canon_home = canonicalize_existing_ancestor(&home);
    if canon_home != Path::new("/")
        && !canon_home.starts_with("/tmp")
        && !canon_home.starts_with("/private/tmp")
    {
        if let Some(denied_entry) = [
            "Library",
            "Library/Preferences",
            ".zshrc",
            ".bash_profile",
            "Applications",
        ]
        .into_iter()
        .map(|rel| home.join(rel))
        .find(|p| p.exists() && !spec.home_read_allows.iter().any(|a| p.starts_with(a)))
        {
            let probe = if denied_entry.is_dir() {
                format!("ls '{}'", denied_entry.display())
            } else {
                format!("cat '{}'", denied_entry.display())
            };
            assert!(
                !run_sh(&probe, &spec).status.success(),
                "expected Seatbelt to block reading HOME entry outside allowlist: {probe}"
            );
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let py = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let connect_cmd = format!(
        "{py} -c \"import socket; s = socket.create_connection(('127.0.0.1', {port}), 2); s.close()\""
    );
    let mut net_deny_loopback = spec.clone();
    net_deny_loopback.capabilities.capabilities.network = true;
    net_deny_loopback.deny_loopback = true;
    assert!(
        !run_sh(&connect_cmd, &net_deny_loopback).status.success(),
        "expected Seatbelt deny_loopback to block 127.0.0.1:{port} even when network=true"
    );
    let allow_loopback_spec = SandboxSpec {
        deny_loopback: false,
        ..net_deny_loopback
    };
    let output = run_sh(&connect_cmd, &allow_loopback_spec);
    assert!(
        output.status.success(),
        "expected 127.0.0.1:{port} to succeed when network=true and deny_loopback=false, got {}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(listener);
}

#[cfg(target_os = "macos")]
pub(super) fn check_profile(tmp: &Path, profile: &str) {
    let path = tmp.join("profile.sb");
    fs::write(&path, profile).unwrap();
    let output = std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&path)
        .arg("/usr/bin/true")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(71)
        && stderr.trim() == "sandbox-exec: sandbox_apply: Operation not permitted"
    {
        eprintln!("Nested Seatbelt blocked. Verify the profile outside the worker.");
        return;
    }
    assert_eq!(output.status.code(), Some(0), "{stderr}");
}

#[test]
fn prepare_masked_dirs_in_only_creates_directories_never_regular_files() {
    use crate::runner::process::prepare_masked_dirs_in;

    for workspace_tx in [false, true] {
        let tmp = TempDir::new();
        let state = tmp.0.join("state");
        fs::create_dir_all(&state).unwrap();
        let state = canonicalize_existing_ancestor(&state);
        let home = tmp.0.join("home");
        let mut spec = test_spec(&tmp.0, "write", false);
        if workspace_tx {
            spec.workdir = state.join("tx/tx-1/workspace");
        }
        fs::create_dir_all(&spec.workdir).unwrap();
        let staging = state.join("codex-staging");
        spec.codex_staging_root = Some(staging.clone());
        spec.deny_read_paths =
            default_deny_read_paths_with_env(&home, &state, &spec.workdir, None, None, |_| None);
        spec.deny_ipc_dirs = vec![state.join("worker.sock")];

        #[cfg(unix)]
        let raw_state = {
            let alias = tmp.0.join("state-link");
            std::os::unix::fs::symlink(&state, &alias).unwrap();
            alias
        };
        #[cfg(not(unix))]
        let raw_state = state.clone();
        prepare_masked_dirs_in(&spec, &raw_state);

        assert!(staging.is_dir());
        for dir in ["run", "leaf-tokens"] {
            assert!(state.join(dir).is_dir(), "{dir}");
        }
        if workspace_tx {
            for dir in STATE_DENY_DIRS {
                assert!(state.join(dir).is_dir(), "{dir}");
            }
        }
        for file in [
            "ui.token",
            "ledger.jsonl",
            "deletion-audit.jsonl",
            "boosts.json",
            "engine-health.json",
            "allocations.json",
            "quota.json",
            "watchdog.json",
            "modes.json",
            "worker.sock",
        ] {
            assert!(!state.join(file).exists(), "{file}");
        }
    }
}
