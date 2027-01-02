use super::*;
use crate::hooks::{handle_hook, HookEvent, Host};
use crate::{
    config::{ProtectedPathConfig, RegisteredProject},
    test_support::TempDir,
};

fn inspect(script: &str, base: &Path) -> ShellCommandInspection {
    let mut cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    cfg.registered_projects.insert(
        "sample".into(),
        RegisteredProject {
            paths: vec![base.to_string_lossy().into_owned()],
            ..Default::default()
        },
    );
    inspect_shell_command(script, base, &cfg)
}

// Each row checks the exact ordered targets of every script on its right.
macro_rules! targets {
    ($base:expr, $field:ident; $([$($p:literal),*] => $($script:literal),+;)+) => {
        $(for s in [$($script),+] {
            let expected: &[PathBuf] = &[$(resolve_path($p,Some($base))),*];
            assert_eq!(inspect(s,$base).$field,expected,"{s}");
        })+
    };
}
#[test]
fn write_operands() {
    let tmp = TempDir::new();
    targets!(&tmp.0,shell_write_targets;
        ["out.txt"] => "Set-Content out.txt hello", "Set-Content -Encoding utf8 out.txt \"hello\"",
            r#"node -e "require('fs').writeFileSync('out.txt', 'hi')""#,
            r#"awk '{print > "out.txt"}' in.txt"#, r#"lua -e "io.output('out.txt'); io.write('x')""#,
            "pwsh -Command \"Set-Content out.txt hello\"",
            "PowerShell.EXE -NoProfile -c Set-Content out.txt hello", "& Set-Content out.txt hello",
            "cd . && & Set-Content out.txt hello";
        ["a.txt"] => "set-content -Path:a.txt -Value x", "rm -LiteralPath:a.txt -Force", "ri -Path a.txt",
            "del a.txt", r#"node -e "const { rm } = require('fs'); rm('a.txt', () => {})""#,
            r#"node -e "require('fs').openSync('a.txt', 'w')""#,
            r#"node -e "require('fs').openSync('a.txt', 'r+')""#,
            r#"ruby -e "File.open('a.txt', 'w') { |f| f.write('x') }""#,
            r#"lua -e "io.open('a.txt', 'w+')""#;
        ["b.txt"] => "sc b.txt hello", r#"bun -e "Bun.write('b.txt', 'x')""#;
        ["c.txt"] => "Add-Content -LiteralPath c.txt -Value x";
        ["d.txt"] => "ac d.txt x", r#"deno eval "Deno.writeTextFileSync('d.txt', 'x')""#;
        ["e.txt"] => "Get-Content in.txt | Out-File -FilePath=e.txt";
        ["."] => "Out-File", "Copy-Item -Path src.txt", "Copy-Item src.txt", "Move-Item", "Remove-Item",
            "New-Item -ItemType Directory", "patch -p 1 -i update.patch", "tar xf archive.tar",
            "unzip bundle.zip", "git switch main", "git pull origin main", "git merge feature",
            "git rebase main", "git cherry-pick abc123", "git am patch.mbox", "git revert HEAD",
            "git stash pop", "git stash apply", "git stash drop", "git stash clear",
            "git stash branch rescue", r#"node -e "require('fs').writeFileSync(target, 'hi')""#,
            r#"ruby -e "system('rm -rf foo')""#, r#"awk 'BEGIN { system("touch x") }'"#,
            "ln -s /etc/passwd", "git stash", "git stash -u", "git stash push -m wip",
            r#"bun -e "Bun.spawn(['rm', 'a'])""#, "bun -e 'Bun.$`rm a`'",
            r#"lua -e "io.output(target); io.write('x')""#, r#"awk 'BEGIN { "rm a.txt" | getline x }'"#,
            "php -r '`rm a.txt`;'", r#"php -r "pcntl_exec('/bin/rm', ['a']);""#;
        ["dst.txt"] => "Copy-Item src.txt dst.txt", "cpi -Path src.txt dst.txt", "cp src.txt -Destination dst.txt",
            "cp -Destination:dst.txt -Path src.txt";
        ["a.txt", "b.txt"] => "mv -Path:a.txt -Destination:b.txt", "Remove-Item -Recurse -Force a.txt b.txt",
            "chmod 0644 a.txt b.txt";
        ["old.txt", "new.txt"] => "Move-Item old.txt new.txt", "mi -LiteralPath old.txt -Destination new.txt";
        ["f.txt"] => "New-Item -ItemType File -Path f.txt";  ["g.txt"] => "New-Item -Name g.txt -ItemType File";
        ["h.txt"] => "ni h.txt";
        [".no-chain-home", ".no-legacy-orchestrate", "src/a"] => "touch .no-chain-home .no-legacy-orchestrate src/a";
        ["-file"] => "touch --reference from -r file -t 01230000 -d yesterday -- -file";
        ["out"] => "touch -arref --date=now --reference=other out", "tar -xzf archive.tar.gz -C out";
        ["dest"] => "cp -a from dest";  ["target"] => "cp -rt target src/a src/b", "cp --target-directory=target a b";
        ["a", "b", "dest"] => "mv --target-directory dest a b";  ["a", "b", "other"] => "mv -tother a b";
        ["old", "new"] => "mv -f old new";  ["a", "b", "-c", "d"] => "rm -rf a b -- -c; unlink d";
        ["output file"] => "dd if=input of='output file' bs=4";
        [] => "dd if=input of=/dev/null", "patch --dry-run -i diff", "curl -o - https://example.com/file",
            "rsync -anv src/ dst/", "rsync --dry-run -av src/ dst/",
            "rsync -av src/ user@host:/remote/dst", "rsync -av src/ host:dst", "find . -name '*.tmp'",
            "wget -O - https://example.com/file.txt", "tar -tf archive.tar", "unzip -l bundle.zip",
            "git stash list", "git switch --help", r#"node -e "console.log(1 + 1)""#,
            r#"awk '{if ($1 > 5) print $1}' in.txt"#, "tar -cf - src/", "git checkout -b newbranch",
            "git checkout -bfeature", "git checkout -b newbranch main", "git branch",
            "git restore --staged -- f", "git restore -S f", "git reset --soft HEAD", "git clean -nfd",
            "git clean -n", "git rm --dry-run src/a", "git apply --check p", "git apply --summary p",
            "git apply --stat p", "git apply --numstat p", "sed -e 's/a/b/' a", "python -c 'print(3 > 2)'",
            "Get-Content file.txt", "Write-Output \"hello\"",
            "ruby -rdigest -e 'puts Digest::SHA256.hexdigest(\"a\")'", "ruby -e'puts 1; #hi'",
            r#"node -e "require('fs').openSync('a.txt', 'r')""#,
            r#"node -e "require('fs').openSync('a.txt')""#,
            r#"ruby -e "File.open('a.txt', 'r') { |f| puts f.read }""#,
            r#"ruby -e "File.open('a.txt', 'rb') { |f| puts f.read }""#,
            r#"lua -e "local f = io.open('a.txt', 'r'); print(f:read('*a'))""#,
            r#"lua -e "local f = io.open('a.txt', 'rb')""#, r#"lua -e "local cur = io.output()""#,
            r#"python3 -c "print('bar')""#, r#"python3 -c "print('raw')""#, r#"python3 -c "print('w')""#,
            r#"python3 -c "open('bar')""#, r#"python3 -c "io.open('bar')""#,
            r#"python3 -c "open('raw', 'rb')""#, "time -o /dev/null echo hi";
        ["sub/result"] => "patch -i changes.diff -d sub -o result";
        ["sub"] => "patch --directory=sub --input=update.patch";  ["src/file"] => "patch src/file changes.patch";
        ["-a", "b"] => "sed --in-place=.old --expression 's/x/y/' -- -a b";
        ["file"] => "perl --in-place -pe 's/a/b/' file";
        ["f", "g"] => "sed --in-place 's/a/b/' f; perl --in-place=.bak -pe 's/c/d/' g";
        ["vault/secret.txt"] => "truncate -s 0 vault/secret.txt";
        ["-weird.txt", "a.txt"] => "truncate --size=0 --reference other.txt -- -weird.txt a.txt";
        ["target.log"] => "truncate -cs0 target.log";  ["dst/"] => "rsync -av src/ dst/";
        ["dst"] => "rsync -a --exclude '*.tmp' --exclude=bar src dst";
        ["local_dst"] => "rsync -a -e 'ssh -p 22' src local_dst";
        ["vault/out.txt"] => "curl -sS -o vault/out.txt https://example.com/file";
        ["vault/a.txt", "vault/b.txt"] => "curl -ovault/a.txt --output=vault/b.txt https://example.com/x";
        ["vault/item.bin"] => "curl -O --output-dir vault https://example.com/dl/item.bin?v=1";
        ["vault"] => "curl --remote-name --output-dir=vault https://example.com";
        ["dst/bin"] => "install -D -m 0755 src/bin dst/bin";
        ["outdir"] => "install -t outdir a b", "unzip -qd outdir bundle.zip", "unzip -qdoutdir bundle.zip",
            "unzip bundle.zip -x '*.md' -d outdir";
        ["newdir/sub"] => "install -d newdir/sub";  ["link.txt"] => "ln -sf target.txt link.txt";
        ["links"] => "ln -s -t links a b";  ["out.bin"] => "wget -O out.bin https://example.com/a";
        ["dl/pkg.tgz"] => "wget -P dl https://example.com/pkg.tgz";
        ["file.txt"] => "wget https://example.com/file.txt";  ["script.sh"] => "chmod -x script.sh";
        ["app.bin"] => "chown -R root:wheel app.bin";  ["data.db"] => "chgrp staff data.db";
        ["unpacked"] => "unzip bundle.zip -d unpacked";  [".", "../wt", "main"] => "git worktree add ../wt main";
        [".", "../wt"] => "git worktree remove ../wt";  [".", "../a", "../b"] => "git worktree move ../a ../b";
        ["r.txt"] => r#"ruby -e "File.write('r.txt', 'x')""#;
        ["p.txt"] => r#"php -r "file_put_contents('p.txt', 'x');""#;
        ["l.txt"] => r#"lua -e "local f = io.open('l.txt', 'w'); f:write('x')""#;
        ["data.txt"] => r#"gawk -i inplace '{print}' data.txt"#;
        ["dl.log"] => "wget -o dl.log -O - https://example.com/a";
        ["app.log"] => "wget -a app.log --spider https://example.com/a";
        ["out.log", "app2.log"] => "wget --output-file=out.log --append-output app2.log -O - https://example.com/a";
        ["archive.tar"] => "tar -cf archive.tar src/";  ["archive.tgz"] => "tar czf archive.tgz src/";
        ["bundle.tar"] => "tar --create --file=bundle.tar src/";
        ["src.txt", "dst.txt"] => r#"node -e "const { cpSync } = require('fs'); cpSync('src.txt', 'dst.txt')""#;
        ["a", "b"] => r#"node -e "require('fs').symlinkSync('a', 'b')""#,
            r#"node -e "require('fs').link('a', 'b', ()=>{})""#;
        ["sub/src/a"] => "git -C sub checkout HEAD -- src/a", "git -C sub checkout -- src/a",
            "git -C sub checkout src/a", "git -C sub restore -s HEAD -- src/a",
            "git -C sub restore -sSOURCE src/a", "git -C sub restore --staged --worktree src/a",
            "git -C sub restore -SW src/a";
        ["sub/."] => "git -C sub checkout -f", "git -C sub switch topic",
            "git -C sub switch --discard-changes branch", "git -C sub reset --hard HEAD",
            "git -C sub clean -fdx";
        ["sub/dir"] => "git -C sub clean -f -eignored dir", "git -C sub rm -r -- dir";
        ["sub/src"] => "git -C sub clean --force -- src";
        ["timing.log"] => "time -o timing.log echo hi", "time -otiming.log echo hi", "time -ao timing.log echo hi",
            "time --output timing.log echo hi", "time --output=timing.log echo hi";
        ["sub/old","sub/new"] => "git --work-tree=sub mv old new";
        ["protected/a"] => "curl -O --output-dir protected https://example.com/a --output-dir";
        ["a","b","c","sub","d"] => "sed -i '' 's/a/b/' a b; perl -pi -e 's/a/b/' c; git -C sub apply change.patch; python -c \"from pathlib import Path; Path('d').write_text('v')\"";
        ["a","b","c","d"] => r#"python3 -c "open('a', mode='r+'); os.unlink('b'); Path('c').open('wb'); shutil.copymode('c','d')""#;
        ["output","old","new","copy","arg","here"] => r#"python -c "open('input','r'); open('output','w+b'); os.rename('old','new'); shutil.copy('input','copy')"; python - arg <<'PY'
open(sys.argv[1], 'w')
PY
python <<< "Path('here').write_bytes(data)""#;
        ["결과.txt"] => r#"awk '{print "한글" > "결과.txt"}' in.txt"#;
        [] => r#"node -e "require('fs').openSync('한글.txt', 'r')""#;
        ["secret.txt"] => r#"node -e "require('fs').openSync('secret.txt', ('w'))""#;
    );
}
#[test]
fn recursive_targets_and_links() {
    let tmp = TempDir::new();
    macro_rules! recursive {
        ($($rows:tt)*) => {
            targets!(&tmp.0, shell_write_targets; $($rows)*);
            targets!(&tmp.0, shell_recursive_delete_targets; $($rows)*);
        };
    }
    recursive!(
        ["."] => "find . -exec rm -rf {} +", "find . -execdir rm -rf {} \\;", "rsync -a --del src/ .",
            "find . -exec find . -exec rm -rf {} + \\;";
        ["build"] => "find -O3 build -delete", "find -D stat build -delete", "find -- build -delete";
        ["foo"] => "rm --rec foo";  ["bar"] => "rm --recurs bar";
        ["a b","c"] => r#"function wipe() { { rm -rf "${@}"; }; }; wipe "a b" c"#,
            r#"wipe() ( ( rm -rf $@ ) ); wipe "a b" c"#,
            r#"wipe() { rm -rf "$@"; }; call() { wipe "$@"; }; call "a b" c"#;
        [] => "find build -name -delete", "find . -exec echo -delete \\;", "find . -fprintf out.txt -delete";
        [".","sub","-dir"] => "rm -rf . sub -- -dir";  [".","sub"] => "find . sub -name '*.tmp' -delete";
        ["dst/"] => "rsync -a --delete src/ dst/";
        ["~/.gemini/x"] => r#"function wipe { rm -rf "$@"; }; wipe ~/.gemini/x"#;
        ["~/.gemini/a","~/.gemini/b"] => r#"w() { rm -rf ~/.gemini/"$@"; }; w a b"#;
        ["protected"] => "env -iu HOME rm -rf protected";  [] => "cat ~/.gem*", "find . -name '*.tmp'";
    );
    targets!(&tmp.0,shell_recursive_write_targets;
        ["out"] => "unzip -d out bundle.zip", "install -t out a b", "ln -t out a b", "chmod -R 755 out",
            "chown -R user out", "chgrp -R staff out", "tar -xf a.tar -C out";
        ["."] => "tar xf a.tar";  [] => "chmod 644 a.txt";
    );
    targets!(&tmp.0,shell_link_sources;
        ["~/.gemini"] => "ln -s ~/.gemini g && echo x > g/settings.json";  ["secret.txt"] => "ln secret.txt hard.txt";
        ["a","dir/a"] => "ln -st dir a", "ln -s a dir/link";
    );
    targets!(&tmp.0,shell_recursive_delete_targets;
        [] => "rm -f file.txt";  ["~"] => "rm ~/.{a,b,c,d,e}/{1,2,3,4,5}", "rm ~/.gem*", "rm ~/.{a..z}";
    );
    let _=inspect("find . -exec find . -exec find . -exec find . -exec find . -exec find . -exec rm -rf {} + \\; \\; \\; \\; \\;",&tmp.0);
}

// The expression is checked independently for every script, with the failing input reported.
macro_rules! each {
    ($base:expr, $r:ident, $ok:expr; $($script:expr),+ $(,)?) => {
        for s in [$($script),+] {
            let $r=inspect(s,$base);
            assert!($ok,"{s}: {:?}",$r);
        }
    };
}
#[test]
fn wrappers_and_nested_commands() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let path = |s| resolve_path(s, Some(base));
    each!(base, r, r.deletion_signals.iter().any(|d|d.targets.contains(&path("x")));
        "env -iu HOME rm -rf x", "env -iS 'rm -rf x'", "env -iS'rm -rf' x",
        "env -iuSHELL --unset=HOME --split-string='rm -rf' x", "timeout -vk 5 10 rm -rf x",
        "gtimeout -vs TERM 10 rm -rf x", "sudo --user root rm -rf x",
        "sudo -nu root -ng staff -nh host -np prompt -nC 4 -nR / -nT 2 rm -rf x",
        "sudo --user=root --group=staff --host=host --prompt=p --chroot=/ --command-timeout=2 rm -rf x",
        "sudo --group staff --host host --prompt p --chroot / --command-timeout 2 rm -rf x",
        "doas -nC config -nu root rm -rf x", "nice -n5 rm -rf x", "nice -vn 5 rm -rf x",
        "caffeinate -it 5 -sw 42 rm -rf x", "time -vf fmt -ao out rm -rf x", "watch -tn 3 -tq 2 'rm -rf x'",
        "sshpass -vp dummy rm -rf x", "sshpass -vf file rm -rf x", "sshpass -vd 3 -vP prompt rm -rf x",
        "su -- root -c 'rm -rf x'", "su -- root --command 'rm -rf x'", "su -- root --command='rm -rf x'",
        "su -- root --session-command 'rm -rf x'", "su -- root --session-command='rm -rf x'",
        "env -P /usr/bin -a argv0 rm -rf x", "env -iP /usr/bin -ia argv0 rm -rf x",
        "sudo -r sysadm_r -t sysadm_t -U bob rm -rf x", "sudo -nr sysadm_r -nt sysadm_t -nU bob rm -rf x",
        "sudo --role sysadm_r --type sysadm_t --close-from 4 --other-user bob rm -rf x",
        "sudo --role=sysadm_r --type=sysadm_t --close-from=4 --other-user=bob rm -rf x", "doas -a bsdauth rm -rf x",
        "doas -na bsdauth rm -rf x", "rlwrap -c rm -rf x", "rlwrap -i -n -o -v rm -rf x", "rlwrap -cinov rm -rf x");
    each!(base, r, r.shell_write_targets.contains(&path("victim.txt"));
        "busybox rm victim.txt", "stdbuf -oL rm victim.txt", "setsid -f rm victim.txt", "chrt -f 50 rm victim.txt",
        "ionice -c 3 rm victim.txt", "taskset -c 0 rm victim.txt", "taskset 0x1 rm victim.txt",
        "doas -u root rm victim.txt", "su -c 'rm victim.txt' root", "flock /tmp/l.lock rm victim.txt",
        "flock /tmp/l.lock -c 'rm victim.txt'", "strace -f -e trace=file rm victim.txt",
        "ltrace -o trace.log rm victim.txt", "unbuffer rm victim.txt", "rlwrap rm victim.txt",
        "watch -n 1 rm victim.txt", "watch -n 1 'rm victim.txt'", "sshpass -p pw rm victim.txt",
        "env -S 'rm -f victim.txt'", "env --split-string='rm -f victim.txt'", "find . -exec sh -c 'rm victim.txt' \\;",
        "flock /tmp/l.lock -c'rm victim.txt'", "flock -c'rm victim.txt' /tmp/l.lock", "su -lc 'rm victim.txt' root",
        "su -lc'rm victim.txt' root", "echo a | xargs -J % rm victim.txt %", "echo a | xargs -R 2 rm victim.txt",
        "echo a | xargs -S 255 rm victim.txt", "watch -n 1 echo hi ';' rm victim.txt");
    targets!(base, shell_write_targets;
        ["/tmp/x"] => "env -iC /tmp rm -rf x", "env -iC/tmp rm -rf x", "env --chdir=/tmp rm -rf x";
        ["/dir/x"] => "sudo -D /dir rm -rf x", "sudo -nD /dir rm -rf x", "sudo --chdir /dir rm -rf x", "sudo --chdir=/dir rm -rf x";
        ["file.txt"] => "rm -f file.txt", r"touch $'file\x2etxt'", r#"touch $"file.txt""#;
        ["sub/one two","sub/a","sub/b","sub/c","sub/d e","sub/f g","sub/$OUT"] =>
            r#"OUT="one two"; cd sub && printf x >> "${OUT}" 2>/dev/null; echo ok >|a; echo x 1>b &>c; tee 'd e' f\ g; echo x >'$OUT' 2>&1"#;
        ["before","src/a","b","sub/c","sub/d"] => r#"echo 1 > "$OLDPWD/before"; (cd /tmp && echo x > "$OLDPWD/src/a"); { cd sub && touch "$OLDPWD/b"; }; cd next && touch "$OLDPWD/c"; cd - && touch d"#;
        ["file"] => r#"{ ROOT="$PWD"; cd /tmp && touch "$ROOT/file"; }"#;
        ["f","*"] => r#"{ echo x > f; }; for f in *; do sed -i "" s/a/b/ "$f"; done"#;
        ["out.txt","alt.txt"] => "touch ${UNSET:-out.txt} ${OTHER:=alt.txt}";
        ["real.txt"] => "X=real.txt; touch ${X:-fallback.txt}";  ["fallback.txt"] => "X=; touch ${X:-fallback.txt}";
        ["assigned.txt"] => "echo ${TARGET:=assigned.txt}; rm $TARGET";
        ["~/.gemini","~/.ssh"] => "rm -rf ~/.{gemini,ssh}";  ["~/.gemini","dir/d"] => "rm ~/.gemin{i..i} dir/{d..d}";
        ["03","02","01"] => "touch {03..01}";
        ["한글/가🦀","한글/나🦀","한글/다🦀","끝"] => "touch 한글/{가,{나,다}}🦀 && echo 완료 > 끝";
        ["🦀1번","🦀2번","🦀{글}번"] => "touch 🦀{1..2}번 🦀{글}번";
        ["한글"] => r"touch $'\xed\x95\x9c\xea\xb8\x80'", r"touch $'\uD55C\uAE00'";
        ["data.txt"] => "ruby -i -e 'puts 1' data.txt", "ruby -pi.bak -e 'puts 1' data.txt";
        ["ok.txt","."] => r#"node -e "fs.writeFileSync('ok.txt','1'); fs.rmSync(target)""#, r#"awk '{print > "ok.txt"; print > dyn}' in.txt"#;
    );
    let r = inspect("OUT=$(mktemp -p \"$TMPDIR\" work.XXXXXX); echo x > \"$OUT\"\npython3 - <<-'PY'\n\tif a > b: pass\n\tPY\npython <<EOF\nopen('file','wb')\nEOF\nsh -c 'eval \"cargo test\"'\necho `tee other`\ncat <<< 'x > y'",base);
    assert!(r.has_test_command);
    let temp = resolve_path("work.XXXXXX", Some(&std::env::temp_dir()));
    assert_eq!(r.shell_write_targets, [temp, path("file"), path("other")]);
    each!(base, r, r.analysis_incomplete && r.shell_write_targets.contains(&path("."));
        "sh evil.sh", "bash -e /tmp/pwn.sh", "source ./setup.sh", ". ./setup.sh", "find . | xargs rm",
        "echo 'rm -rf ~/.gemini' > verify.sh && sh verify.sh", r#"node -e "require('fs').writeFileSync(target, 'hi')""#,
        r#"awk '{print > dyn}' in.txt"#, r#"ruby -e "system('rm foo')""#, "echo victim.txt | xargs env -S 'rm -f'",
        "echo victim.txt | xargs flock /tmp/l.lock -c 'rm -f'", "echo a.rs | xargs git diff --output=out.diff",
        "echo a.rs | xargs git diff --output out.diff", "echo a.rs | xargs git log -o out.log",
        "echo HEAD | xargs git show --ext-diff", "echo HEAD | xargs git show --textconv",
        r#"python3 -c "open(name, 'w')""#, r#"python3 -c "p.open('a')""#, r#"python3 -c "open(name, mode='rb+')""#);
    each!(base, r, !r.analysis_incomplete && r.shell_write_targets.is_empty() && r.deletion_signals.is_empty();
        "bash -n script.sh", "sh --version", "sh verify.sh", "bash ./check.sh", "[ -f x ]", "[[ -f x ]]", "test -f x",
        "if [ -f x ]; then echo ok; fi", "echo a.rs | xargs git status", "echo a.rs | xargs git diff --",
        "echo a.rs | xargs git log -n 1", "echo HEAD | xargs git show", r#"function wipe { rm -rf "$@"; };"#);
    each!(base, r, r.analysis_incomplete && r.shell_write_targets.contains(&path("target.txt"))
        && r.deletion_signals.iter().any(|d|d.tool=="<dynamic>"&&!d.allow_if_all_temp);
        "$(echo rm) target.txt", "$CMD target.txt", "/bin/r? target.txt");
    each!(base, r, r.deletion_signals.iter().any(|d|!d.allow_if_all_temp);"rm ${VAR/a/b}", "find . | xargs rm");
    let nested = (0..9).fold("echo ok".to_owned(), |s, _| format!("bash -c {s:?}"));
    let r = inspect(&nested, base);
    assert!(r.analysis_incomplete && r.shell_write_targets.contains(&path(".")));
    let d = &r.deletion_signals[0];
    assert_eq!(d.category, DeletionCategory::ScriptDelete);
    assert!(d.target_label == "<max-depth>" && !d.allow_if_all_temp);
    let var = (0..40).fold("x".to_owned(), |s, i| format!("${{V{i}:-{s}}}"));
    assert!(inspect(&format!("rm {var}"), base).analysis_incomplete);
}
#[test]
fn functions_and_loops() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    targets!(base, shell_write_targets;
        ["~/.gemini/config/plugins/chain-home/bin/.tmp.XXXX","~/.gemini/config/plugins/chain-home/bin/chain-home-guard"] =>
            r#"atomic_install() { local src="$1"; local dst="$2"; local parent; parent="$(/usr/bin/dirname "$dst")"; tmp="$(/usr/bin/mktemp "$parent/.tmp.XXXX")"; /bin/cp "$src" "$tmp"; /bin/mv -f "$tmp" "$dst"; }; atomic_install stage ~/.gemini/config/plugins/chain-home/bin/chain-home-guard"#;
        ["a b"] => r#"save() { cp src "$*"; cp src "${*}"; }; save a b"#;
        ["앞/가🦀","앞/나🦀"] => r#"save() { touch "앞/$@🦀"; }; save 가 나"#;
        ["~/.gemini/a","~/.gemini/b"] => r#"for p in ~/.gemini/a ~/.gemini/b; do cp src "$p"; done"#;
        ["a b/x","a b/y","c/x","c/y"] => r#"copy_all() { for p in "$@"; do for n in x y; do echo done; cp src "$p/$n"; done; done; }; copy_all "a b" c"#;
        ["a/x","a/y","b/x","b/y"] => r#"if test -d .; then for d in a b; do for f in x y; do cp src "$d/$f"; done; done; fi"#;
        ["one/two/three/four","$e","after"] => r#"for a in one; do for b in two; do for c in three; do for d in four; do touch "$a/$b/$c/$d"; for e in five; do touch "$e"; done; done; done; done; done; touch after"#;
        ["~/.gemini/z","$DST"] => r#"f() { cp src "$DST"; }; DST=~/.gemini/z f; cp src "$DST""#;
        ["~/.gemini/x","safe"] => r#"dst=safe; f() { local dst=~/.gemini/x; local -r extra=1; cp src "$dst"; }; f; cp src "$dst""#;
    );
    let outer = r#"function outer { function save { local -r target="$1"; cp src "$target"; }; save "$1"; }"#;
    assert!(inspect(outer, base).shell_write_targets.is_empty());
    let call = format!("{outer}; outer ~/.gemini/settings");
    assert_eq!(
        inspect(&call, base).shell_write_targets,
        [resolve_path("~/.gemini/settings", None)]
    );
    each!(base, r, r.shell_write_targets.iter().any(|p|p.to_string_lossy().contains(".gemini"));
        "rm() { :; }; command rm -rf ~/.gemini/x", "cp() { :; }; env cp evil ~/.gemini/settings.json",
        r#"my-install() { cp src "$1"; }; my-install ~/.gemini/settings.json"#,
        r#"set_dst() { dst=~/.gemini/y; }; set_dst; cp src "$dst""#,
        "set_dir() { cd ~/.gemini; }; set_dir; cp src target", r#"wrap() { cp src ~/.gemini/"$@"; }; wrap a b"#,
        r#"wrap() { for p; do cp src "$p"; done; }; wrap ~/.gemini/p1 ~/.gemini/p2"#);
    for decl in ["local -r", "declare -x", "typeset -g", "readonly", "export"] {
        let cmd = format!(
            r#"dst=outer; save() {{ {decl} dst="$1"; cp src "$dst"; }}; save inner; cp src "$dst""#
        );
        let expected = ["inner", "outer"].map(|p| resolve_path(p, Some(base)));
        let n = if matches!(decl, "local -r" | "declare -x") {
            2
        } else {
            1
        };
        assert_eq!(inspect(&cmd, base).shell_write_targets, expected[..n]);
    }
    each!(base, r, r.analysis_incomplete&&r.shell_write_targets.is_empty();"f() { f; }; f","f() { f; f; }; f");
    each!(base, r, !r.shell_write_targets.contains(&resolve_path("stale",Some(base)));r#"inner() { touch "$2" "$@"; }; outer() { inner first; }; outer x stale"#);
    each!(base, r, !r.shell_write_targets.contains(&PathBuf::from("/out"));r#"p="$(dirname "$UNSET_DIR/file")"; cp src "$p/out""#);
    let words = (0..40).map(|i| format!(" {i}")).collect::<String>();
    let calls = (0..40).map(|i| format!("f {i};")).collect::<String>();
    for s in [
        format!("f() {{ cp src $1; }}; {calls}"),
        format!("for p in{words}; do touch \"$p\"; done"),
    ] {
        let r = inspect(&s, base);
        assert_eq!(r.shell_write_targets.len(), 32);
        assert!(r.analysis_incomplete);
    }
    let noop = "noop; ".repeat(40);
    let s = format!("noop() {{ :; }}; git status; {noop}");
    assert!(inspect(&s, base).checks.is_empty());
}

#[test]
fn implicit_loops_use_shell_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    targets!(base, shell_write_targets;
        ["~/.gemini/settings.json"] =>
            "set -- a; for p; do touch ~/.gemini/settings.json; done",
            r#"f() { set -- ~/.gemini/settings.json; for p; do rm -f "$p"; done; }; f"#;
        ["keep"] => r#"f() { shift; for p; do touch "$p"; done; }; f skip keep"#;
    );

    let settings = resolve_path("~/.gemini/settings.json", Some(base));
    let removal = inspect(
        r#"set -- ~/.gemini/settings.json; for p; do rm -f "$p"; done"#,
        base,
    );
    assert!(removal.shell_write_targets.contains(&settings));
    assert!(!removal.deletion_signals.is_empty());

    let unknown = inspect("for p; do touch ~/.gemini/settings.json; done", base);
    assert!(unknown.analysis_incomplete);
    assert!(unknown.shell_write_targets.contains(&settings));

    let options = inspect("set -euo pipefail; ls", base);
    assert!(!options.analysis_incomplete);
    assert!(options.shell_write_targets.is_empty());
    assert!(inspect("set -opipefail; ls", base).analysis_incomplete);
}

#[test]
fn invalid_set_options_preserve_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let settings = resolve_path("~/.gemini/settings.json", Some(base));
    each!(base, result, result.analysis_incomplete && result.shell_write_targets.contains(&settings);
        r#"set -- ~/.gemini/settings.json; set -o bogus safe; for p; do rm -f "$p"; done"#,
        r#"set -- ~/.gemini/settings.json; set +; for p; do rm -f "$p"; done"#,
        r#"set -- ~/.gemini/settings.json; set + safe; for p; do rm -f "$p"; done"#,
    );
}

#[test]
fn set_option_listing_and_invalid_flags() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    each!(base, result, !result.analysis_incomplete; "set -o; ls", "set +o; ls");
    each!(base, result, result.analysis_incomplete; "set --posix; ls", "set -z; ls");
}

#[test]
fn invalid_shifts_preserve_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let settings = resolve_path("~/.gemini/settings.json", Some(base));
    let overflow = inspect(
        r#"set -- ~/.gemini/settings.json; shift 2; for p; do rm -f "$p"; done"#,
        base,
    );
    assert!(overflow.analysis_incomplete);
    assert!(overflow.shell_write_targets.contains(&settings));
    assert!(!overflow.deletion_signals.is_empty());

    for script in [
        r#"f() { shift 3; for p; do rm -f "$p"; done; }; f ~/.gemini/settings.json"#,
        r#"set -- a ~/.gemini/settings.json; shift 1 extra; for p; do rm -f "$p"; done"#,
    ] {
        let result = inspect(script, base);
        assert!(result.analysis_incomplete, "{script}");
        assert!(result.shell_write_targets.contains(&settings), "{script}");
    }
}

#[test]
fn shifts_without_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    each!(base, result, result.analysis_incomplete; "shift; ls", "shift abc; ls", "shift -1; ls");
    assert!(!inspect("shift 0; ls", base).analysis_incomplete);
}

#[test]
fn bash_command_uses_its_own_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let settings = resolve_path("~/.gemini/settings.json", Some(base));
    let result = inspect(
        r#"set -- a; bash -c 'rm -f "$1"' _ ~/.gemini/settings.json"#,
        base,
    );
    assert!(result.shell_write_targets.contains(&settings));
    assert!(!result.deletion_signals.is_empty());
}

#[test]
fn shells_reading_stdin_do_not_inherit_positional_args() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let safe = resolve_path("safe", Some(base));
    each!(base, result, !result.shell_write_targets.contains(&safe);
        r#"set -- safe; echo 'rm -f "$1"' | sh"#,
        "set -- safe; sh <<'EOF'\nrm -f \"$1\"\nEOF",
    );
}

#[test]
fn loop_limit_and_missing_oldpwd_fail_closed() {
    let tmp = TempDir::new();
    let dirs = (1..=32).map(|i| format!(" /tmp/d{i}")).collect::<String>();
    let settings = "~/.gemini/settings.json";
    let run = |extra: &str| {
        let cmd = format!(r#"for p in{dirs}{extra}; do touch "$p"; done"#);
        inspect(&cmd, &tmp.0)
    };
    assert!(!run("").analysis_incomplete);
    assert!(run(&format!(" {settings}")).analysis_incomplete);

    let args = (1..=33).map(|i| format!(" {i}")).collect::<String>();
    let implicit = format!(r#"f() {{ for p; do touch "${{p:-fallback}}"; done; }}; f{args}"#);
    let r = inspect(&implicit, &tmp.0);
    let fallback = resolve_path("fallback", Some(&tmp.0));
    assert!(r.analysis_incomplete && r.shell_write_targets.contains(&fallback));

    let cmd = format!(r#"f() {{ for OLDPWD in "$@"; do cd -; done; }}; f{args}; rm -f {settings}"#);
    let r = inspect(&cmd, &tmp.0);
    assert!(r.analysis_incomplete);
    let target = resolve_path(settings, None);
    assert!(r.shell_write_targets.contains(&target));
    assert!(inspect("OLDPWD=; cd -", &tmp.0).analysis_incomplete);
}

#[test]
fn workers_and_self_approval() {
    let tmp = TempDir::new();
    let b = &tmp.0;
    each!(b, r, r.raw_worker_blocked;
        "agy --print prompt", "agy plugin install name", "agy plugin validate --prompt task", "agy usage --json -p task",
        "agy usage --mode=plan", "agy usage --prompt task", "agy usage --print=task", "gemini -p x",
        "chain-home pipeline approve --gate auth", "chain-home-guard pipeline approve --gate delete --reason ok",
        "orch-guard checklist --attest 5 --by me --evidence ok", "chain-home checklist --attest=12 --by me",
        "chain-home checklist --record-pass 12", "chain-home-guard checklist --record-pass=12",
        "chain-home record-worker --run-id ORCH-1", "chain-home-guard record-worker --run-id ORCH-1",
        "arch -arm64 chain-home pipeline approve --gate auth",
        "arch -arch x86_64 chain-home record-worker --run-id ORCH-1",
        "script -q /dev/null chain-home pipeline approve --gate auth",
        "script -qc 'chain-home pipeline approve --gate auth' /dev/null",
        "builtin eval 'chain-home pipeline approve --gate auth'", "env KEY=value nohup codex exec task",
        "exec command codex exec task", "time sudo -u user codex exec task", "caffeinate -i nice -n 3 codex exec task",
        "gtimeout -k 2 10 codex exec task", "timeout 5 codex exec task", "xargs -n 1 codex exec task");
    each!(b, r, r.raw_worker_blocked && matches!(r.raw_worker_engine.as_deref(),Some("claude"|"codex"));
        "& claude -p task", "& codex exec task", "& 'C:\\Tools\\Claude.EXE' -p task", "CODEX exec task",
        "pwsh -Command \"& codex exec task\"");
    each!(b, r, !r.raw_worker_blocked;
        "agy plugin validate", "agy plugin validate .", "agy plugin list", "agy plugin info name", "agy usage",
        "agy usage --json", "pwsh -Command \"& AGY.EXE plugin validate .\"", "chain-home pipeline approve --help",
        "chain-home checklist --mode dev", "chain-home checklist --help", "chain-home record-worker --help");
    let cfg = ChainHomeConfig {
        exempt_paths: vec![],
        protected_paths: vec![ProtectedPathConfig {
            path: "private".into(),
            allow_exceptions: vec!["public".into()],
        }],
        ..Default::default()
    };
    tmp.git(&["init", "-q"]);
    for engine in CLIS {
        for q in "--version|-v|-V|--help|-h|login status|auth status|plugin list|plugins list|mcp list|models|whoami".split('|') {
            let args = q.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
            assert!(is_simple_cli_query(&args));
            let r = inspect(&format!("{engine} {q}"), b);
            assert_eq!(r.raw_worker_engine.as_deref(), Some(engine));
            assert!(!r.raw_worker_blocked);
        }
        let exe = engine.to_ascii_uppercase();
        each!(b, r, r.raw_worker_blocked;
            &format!("{{ {engine} exec x; }}"), &format!("if true; then {engine} exec x; fi"),
            &format!("if false; then true; elif {engine} -p x; then true; fi"),
            &format!("if false; then true; else ! time {engine} --prompt task; fi"),
            &format!("while true; do {engine} task; done"), &format!("for f in a b; do {engine} -p task; done"),
            &format!("case x in x) {engine} -p task ;; esac"), &format!("(cd sub && {engine} -p task)"),
            &format!(r#"pwsh -Command "& {exe}.EXE -p task""#), &format!("{engine} --help task"));
        for dir in ["private", "private/public"] {
            let r = inspect_shell_command(&format!("cd {dir} && {engine} -p x"), b, &cfg);
            assert_eq!(r.raw_worker_blocked, dir == "private");
        }
    }
    let r = inspect("chain-home run --help; run-worker.sh --selftest; chain-home-guard run --mode write --workdir sub; orca orchestration worker-start --workdir other; orch-guard static-audit; git -C sub status",b);
    assert_eq!(r.detected_worker_calls.len(), 2);
    let call = &r.detected_worker_calls[0];
    assert_eq!(call.workdir, resolve_path("sub", Some(b)));
    assert_eq!(call.mode, "write");
    assert!(r.has_orca_worker_start && r.has_run_worker_wrapper);
    assert!(r.has_static_audit_command && r.has_git_diff_or_status);
    assert!(!inspect("chain-home run --self-test", b).has_run_worker_wrapper);
    let mut first = inspect("chain-home run codex write sub prompt && git status", b);
    first.merge(inspect("orca orchestration worker-start && rm -rf 한글", b));
    assert_eq!(first.detected_worker_mode.as_deref(), Some("write"));
    assert_eq!(first.detected_worker_workdir, Some(call.workdir.clone()));
    assert!(first.has_run_worker_wrapper && first.has_orca_worker_start);
    assert_eq!(first.detected_worker_calls.len(), 2);
    assert_eq!(first.checks.len(), 1);
    assert_eq!(
        first.shell_recursive_delete_targets,
        first.deletion_signals[0].targets
    );
}
#[test]
fn checks_and_attestations() {
    let tmp = TempDir::new();
    let b = &tmp.0;
    each!(b, r, r.has_test_command;
        "swift build", "cargo clippy", "pytest", "vitest run", "jest", "tsc", "npm run typecheck", "pnpm lint",
        "yarn test", "bun run build", "npx -y jest", "bunx tsc", "pnpx vitest", "python -m unittest",
        "uv run python -m ruff", "make verify", "node --test", "./gradlew check", "mvn verify", "bazel build //target",
        "go test ./...", "agy plugin validate", "./check", "./verify.sh", "dotnet test", "dotnet.exe build",
        "DotNet Test", ".\\check.ps1", ".\\verify.ps1", "./check.ps1", "run-worker.sh --self-test",
        "cargo test -- --list");
    each!(b, r, !r.has_test_command;"echo cargo test","printf 'pytest'","git status","npm publish","dotnet restore","echo --selftest");
    each!(b, r, r.has_test_command&&r.checks.is_empty();
        "cargo test || echo failed", "echo ok || cargo test", "cargo test | tee log", "echo $(cargo test)",
        "cargo test &", "cargo test & echo ok", "dotnet test; echo ok");
    each!(b, r, r.has_test_command&&r.checks.len()==1;
        "& dotnet test", "pwsh -Command \"dotnet test\"", "powershell -NoProfile -c dotnet test");
    each!(b, r, r.checks.is_empty();
        "true --self-test", "true --selftest", "chain-home --self-test", "chain-home --selftest", "! cargo test",
        "cargo test -- --list", "dotnet test --list-tests", "pwsh -c \"dotnet test --list-tests\"");
    for cmd in r#"cargo test|pytest|npm test|swift test|python3 -m pytest|./check|check|verify.sh|agy plugin validate|dotnet build|dotnet test|& .\verify.ps1"#.split('|') {
        assert!(matches!(
            inspect(cmd, b).checks.as_slice(),
            [(CheckKind::Test, _)]
        ));
        for flag in ["--help", "-h", "--version", "-V", "--list", "--no-run"] {
            let r = inspect(&format!("{cmd} {flag}"), b);
            assert!(!r.has_test_command && r.checks.is_empty());
        }
    }
    for flag in "--allow-new-md --allow-style --allow-forbidden-style --allow-workaround --allow-workaround-comment --allow-test-weakening --allow-branding --allow-branding-injection --cached --help -h".split_whitespace() {
        let r = inspect(&format!("chain-home static-audit . {flag}"), b);
        assert!(!r.has_static_audit_command && r.checks.is_empty());
    }
    let checks = "git status && cargo test && chain-home static-audit";
    assert_eq!(inspect(&format!("{checks};"), b).checks.len(), 3);
    for cmd in r#"chain-home run --mode write . p|chain-home run codex write . prompt|orca orchestration worker-start --mode write|run-worker.sh --mode write|echo ok > f|touch f|git reset --hard|echo $(touch f && cargo test)|pwsh -Command "& Set-Content -Path f -Value x"|PowerShell.EXE -c cp -Path src -Destination dst"#.split('|') {
        let s=format!("touch f && {checks} && {cmd}");
        assert!(inspect(&s,b).checks.is_empty(),"{cmd}");
    }
    for cmd in "chain-home run --mode readonly|chain-home run --mode write --help".split('|') {
        assert_eq!(inspect(&format!("{checks} && {cmd}"), b).checks.len(), 3);
    }
    for s in [
        format!("{checks} && touch f && ./check"),
        r#"dotnet test && pwsh -c "Set-Content f x && & .\check.ps1""#.into(),
    ] {
        let r = inspect(&s, b);
        assert!(matches!(r.checks.as_slice(), [(CheckKind::Test, _)]));
        assert_eq!(r.shell_write_targets, [resolve_path("f", Some(b))]);
    }
}
#[test]
fn protected_paths_and_deletions() {
    let tmp = TempDir::new();
    let base = &tmp.0;
    let app = "~/Applications/Chain Home Control.app";
    let plist = "~/Library/LaunchAgents/com.chainhome.updater.plist";
    let mut cfg = ChainHomeConfig::default();
    cfg.exempt_paths.clear();
    for p in [
        app,
        "~/Library/LaunchAgents",
        "private",
        "~/.gemini",
        "protected",
    ] {
        let path = p.into();
        cfg.protected_paths.push(ProtectedPathConfig {
            path,
            ..Default::default()
        });
    }
    let writes = |s: &str| inspect_shell_command(s, base, &cfg).shell_write_targets;
    for s in [
        r#"open -a "Chain Home Control""#,
        r#"open ~/Applications/"Chain Home Control.app""#,
        r#"/usr/bin/open -a "$HOME/Applications/Chain Home Control.app" README.md"#,
        r#"open -a"Chain Home Control""#,
    ] {
        assert_eq!(writes(s), [resolve_path(app, None)]);
    }
    for v in "bootstrap bootout load unload enable disable remove kickstart".split_whitespace() {
        let cmd = format!("launchctl {v} gui/501 {plist}");
        assert_eq!(writes(&cmd), [resolve_path(plist, None)]);
    }
    for s in "open README.md|open -a TextEdit README.md|launchctl bootout gui/501 ~/Library/Other/x.plist|launchctl print gui/501/com.chainhome.ui|launchctl list ~/Library/LaunchAgents/example.plist|launchctl print ~/Library/LaunchAgents/example.plist".split('|') {
        assert!(writes(s).is_empty());
    }
    let private = resolve_path("private/item", Some(base));
    assert_eq!(writes("cd sub; open ../private/item"), [private]);
    for cmd in ["env -iu HOME rm -rf protected", "rm ~/.gem*"] {
        let args = serde_json::json!({"cwd":base,"session_id":"test","tool_name":"Bash","tool_input":{"command":cmd}});
        let response = handle_hook(HookEvent::PreToolUse, Host::Claude, &args, &cfg, base).unwrap();
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    let win = r"C:\Users\example\outer\vault";
    for cmd in ["Remove-Item -Recurse -Force", "Re`move-Item"] {
        let r = inspect_powershell_command(&format!("{cmd} {win}"), base, &cfg);
        assert_eq!(r.shell_write_targets, [resolve_path(win, Some(base))]);
        assert_eq!(r.deletion_signals[0].targets, r.shell_write_targets);
    }
    let cmd = format!(r#"pwsh -Command "Remove-Item -Force {win}""#);
    let nested = inspect(&cmd, base);
    assert_eq!(nested.shell_write_targets, [resolve_path(win, Some(base))]);
    use DeletionCategory::*;
    for (s, kind) in [
        ("rm x", FsDelete),
        (": > x", FileTruncate),
        ("git reset --hard", GitDestructive),
        ("node -e 'fs.rmSync(x)'", ScriptDelete),
        ("echo 'DELETE FROM x' | sqlite3", DbDelete),
        ("curl -XDELETE url", ExternalDelete),
    ] {
        assert_eq!(inspect(s, base).deletion_signals[0].category, kind);
    }
}
