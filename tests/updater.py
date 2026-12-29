"""Offline release and rollback checks. All updater state lives under a temporary home."""

import hashlib
import io
import json
import os
import platform
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPDATER = ROOT / "scripts/chain-home-updater.sh"
BUNDLE = "chain-home-plugin-assets.tar.gz"
CHECKSUMS = "SHA256SUMS.txt"
FILES = ("plugin.json", "skills/orchestrate/SKILL.md", "skills/launch-checklist/SKILL.md", "agents/diff-auditor.md")
GUARD = "bin/chain-home-guard"
HOSTS = (".claude/skills", ".codex/skills", ".agents/skills", ".hermes/skills/software-development")
REPO = "example/command"
WORKFLOW = REPO + "/.github/workflows/release.yml"

FAKE_GH = r'''#!/bin/bash
set -eu
case "$1" in
    api)
        [[ $2 == "repos/$EXPECTED_REPO/releases/latest" ]] || exit 2
        echo api >> "$TRACE"
        cat "$FIXTURE/latest.json"
        ;;
    release)
        [[ $2 == download && $3 == "$EXPECTED_TAG" && $4 == --repo && $5 == "$EXPECTED_REPO" ]] || exit 3
        [[ $6 == --pattern && $8 == --dir && -d $9 ]] || exit 4
        printf 'download %s\n' "$7" >> "$TRACE"
        cp "$FIXTURE/$7" "$9/$7"
        ;;
    attestation)
        [[ $2 == verify && -f $3 && $4 == --repo && $5 == "$EXPECTED_REPO" ]] || exit 5
        [[ $6 == --signer-workflow && $7 == "$EXPECTED_WORKFLOW" ]] || exit 6
        [[ $8 == --source-ref && $9 == "refs/tags/$EXPECTED_TAG" && ${10} == --deny-self-hosted-runners ]] || exit 7
        printf 'verify %s\n' "${3##*/}" >> "$TRACE"
        [[ $FAIL != "${3##*/}" ]] || exit 8
        ;;
    *) exit 9 ;;
esac
'''

CANDIDATE = r'''#!/bin/bash
set -eu
where=staged
if [[ $0 == "$TEST_PLUGIN/bin/chain-home-guard" ]]; then where=installed; fi
printf '%s %s\n' "$where" "$1" >> "$TRACE"
case "$1" in
    --version)
        echo "chain-home ${EXPECTED_TAG#v}"
        if [[ $FAIL == "$where-version" ]]; then exit 10; fi
        ;;
    --self-test)
        [[ $FAIL != "$where-test" ]] || exit 11
        ;;
    *) exit 12 ;;
esac
'''


def write(path, content, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    path.chmod(mode)


def archive(path, entries):
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as out:
        for name, data in entries:
            entry = tarfile.TarInfo(name)
            if isinstance(data, bytes):
                entry.type = data
                if data in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    entry.linkname = "plugin.json"
                out.addfile(entry)
            else:
                content = data.encode()
                entry.size = len(content)
                out.addfile(entry, io.BytesIO(content))


def tree(root):
    return {
        str(p.relative_to(root)): (p.stat().st_mode & 0o777, p.read_bytes() if p.is_file() else None)
        for p in root.rglob("*")
    }


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="updater test ")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.plugin = self.work / "plugin"
        self.host = self.work / "hosts"
        self.backups = self.work / "backups"
        self.log = self.work / "logs/updater.log"
        self.lock = self.log.parent / ".updater.lock"
        self.assets = self.work / "release"
        self.trace = self.work / "trace"
        self.tmp = self.work / "tmp"
        self.tmp.mkdir()
        self.assets.mkdir()
        self.home = self.work / "private home"
        self.home.mkdir()
        self.gh = self.work / "mock gh"
        write(self.gh, FAKE_GH, 0o755)
        self.installed("3.1.0")
        for rel in FILES + ("hooks.json", "projects.json", "rules/local", "scripts/local",
                            "templates/local", "agents/security-auditor.md", "bin/other"):
            write(self.plugin / rel, f"old {rel}", 0o600)
        for root in HOSTS:
            write(self.host / root / "orchestrate/SKILL.md", "prior skill", 0o640)
        arch = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
        os_tag = "apple-darwin" if platform.system() == "Darwin" else "unknown-linux-gnu"
        self.binary = f"chain-home-{arch}-{os_tag}.tar.gz"
        self.names = [CHECKSUMS, self.binary, BUNDLE]
        self.env = dict(
            HOME=str(self.home), TMPDIR=str(self.tmp), FIXTURE=str(self.assets), TRACE=str(self.trace),
            TEST_PLUGIN=str(self.plugin), EXPECTED_REPO=REPO, EXPECTED_WORKFLOW=WORKFLOW, FAIL="",
        )
        self.release("3.2.0")

    def installed(self, version):
        write(self.plugin / GUARD, f'#!/bin/sh\necho "chain-home {version}"\n', 0o750)

    def release(self, version):
        tag = f"v{version}"
        self.env["EXPECTED_TAG"] = tag
        self.metadata = dict(tag_name=tag, draft=False, prerelease=False,
                             assets=[{"name": name} for name in self.names])
        self.plugin_entries = [(s, f"new {s}") for s in FILES]
        self.plugin_entries[0] = ("plugin.json", json.dumps({"version": version}))
        self.binary_entries = [("chain-home", CANDIDATE)]
        write(self.assets / "latest.json", json.dumps(self.metadata))
        archive(self.assets / self.binary, self.binary_entries)
        archive(self.assets / BUNDLE, self.plugin_entries)
        self.checksums()

    def checksums(self):
        lines = []
        for name in (self.binary, BUNDLE):
            digest = hashlib.sha256((self.assets / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}\n")
        write(self.assets / CHECKSUMS, "".join(lines))
        return lines

    def invoke(self, *extra, expected=0):
        self.trace.write_text("")
        result = subprocess.run(
            [str(UPDATER), "--plugin-dir", str(self.plugin), "--host-home", str(self.host),
             "--backup-dir", str(self.backups), "--log-file", str(self.log), "--gh-bin", str(self.gh),
             "--repo", REPO, "--skip-ui-restart", "--skip-agy-validate", *extra],
            env=self.env, capture_output=True, text=True, timeout=20, cwd=self.work,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertFalse(self.lock.exists())
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.assertEqual(list(self.home.iterdir()), [])
        return self.trace.read_text().splitlines()

    def test_dry_run_requires_all_four_attestations_before_execution(self):
        self.installed("3.9.0")
        self.release("3.10.0")
        self.env["EXPECTED_WORKFLOW"] = "example/builder/.github/workflows/publish.yml"
        before = tree(self.plugin), tree(self.host)
        trace = self.invoke("--workflow", self.env["EXPECTED_WORKFLOW"], "--dry-run")
        self.assertEqual(trace, ["api"] + ["download " + n for n in self.names]
                         + ["verify " + n for n in self.names + ["chain-home"]]
                         + ["staged --version", "staged --self-test"])
        self.assertIn("Dry-run verified", self.log.read_text())
        self.assertEqual(before, (tree(self.plugin), tree(self.host)))
        self.assertFalse(self.backups.exists())

    def test_install_updates_only_selected_files_and_existing_hosts(self):
        before = tree(self.plugin)
        (self.host / HOSTS[2]).rename(self.host / "inactive")
        trace = self.invoke()
        self.assertEqual(trace[-2:], ["installed --version", "installed --self-test"])
        backup, = self.backups.glob("plugin-pre-3.2.0-*")
        after = tree(self.plugin)
        self.assertEqual(set(after), set(before))
        for rel, old in before.items():
            if old[1] is not None:
                self.assertEqual((backup / rel).read_bytes(), old[1])
            if rel not in FILES + (GUARD,):
                self.assertEqual(after[rel], old)
        self.assertEqual(after[GUARD], (0o755, CANDIDATE.encode()))
        for rel, text in self.plugin_entries:
            self.assertEqual(after[rel], (0o644, text.encode()))
        self.assertFalse((self.host / HOSTS[2]).exists())
        manifest = (backup / "host-skills.tsv").read_text()
        for base in (HOSTS[0], HOSTS[1], HOSTS[3]):
            for skill, state in (("orchestrate", "present"), ("launch-checklist", "absent")):
                rel = f"{base}/{skill}/SKILL.md"
                self.assertIn(f"{state}\t{rel}\n", manifest)
                self.assertEqual((self.host / rel).read_bytes(), (self.plugin / f"skills/{skill}/SKILL.md").read_bytes())
                self.assertEqual((self.host / rel).stat().st_mode & 0o777, 0o644)

    def test_post_install_failure_restores_files_modes_and_absence(self):
        (self.plugin / "agents/diff-auditor.md").unlink()
        before = tree(self.plugin), tree(self.host)
        for failure in ("installed-test", "installed-version"):
            with self.subTest(failure=failure):
                self.env["FAIL"] = failure
                trace = self.invoke(expected=1)
                self.assertIn("installed --version", trace)
                self.assertEqual(before, (tree(self.plugin), tree(self.host)))
                self.assertIn("ROLLED BACK", self.log.read_text())

    def test_rollback_removes_new_shared_skill_directory(self):
        (self.plugin / "skills").rename(self.work / "prior skills")
        before = tree(self.plugin), tree(self.host)
        self.env["FAIL"] = "installed-test"
        self.assertIn("installed --self-test", self.invoke(expected=1))
        self.assertEqual(before, (tree(self.plugin), tree(self.host)))
        self.assertIn("ROLLED BACK", self.log.read_text())
        self.assertNotIn("ROLLBACK INCOMPLETE", self.log.read_text())

    def test_unsafe_host_destination_stops_during_backup(self):
        other = self.work / "unrelated"
        write(other / "SKILL.md", "unchanged")
        (self.host / HOSTS[-1] / "launch-checklist").symlink_to(other, target_is_directory=True)
        before = tree(self.plugin), tree(self.host), tree(other)
        self.assertNotIn("installed --version", self.invoke(expected=1))
        self.assertEqual(before, (tree(self.plugin), tree(self.host), tree(other)))
        self.assertIn("Update failed during backup", self.log.read_text())
        self.assertNotIn("ROLLED BACK", self.log.read_text())
        symlink_backup = self.work / "backup_link"
        symlink_backup.symlink_to(self.work / "unrelated", target_is_directory=True)
        res = subprocess.run(
            [str(UPDATER), "--plugin-dir", str(self.plugin), "--host-home", str(self.host),
             "--backup-dir", str(symlink_backup), "--log-file", str(self.log),
             "--gh-bin", str(self.gh), "--repo", REPO, "--skip-ui-restart", "--skip-agy-validate"],
            env=self.env, capture_output=True, text=True, timeout=20, cwd=self.work,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("Unsafe backup directory", res.stderr)

    def test_rejects_unverified_or_broken_candidates_before_backup(self):
        before = tree(self.plugin), tree(self.host)
        for failure in self.names + ["chain-home", "staged-version", "staged-test"]:
            with self.subTest(failure=failure):
                self.env["FAIL"] = failure
                trace = self.invoke(expected=1)
                if failure in self.names + ["chain-home"]:
                    self.assertNotIn("staged --version", trace)
                self.assertFalse(self.backups.exists())
                self.assertEqual(before, (tree(self.plugin), tree(self.host)))

    def test_strict_releases_and_no_downgrades(self):
        for version in ("3.1.0", "2.99.99"):
            self.release(version)
            self.assertEqual(self.invoke(), ["api"])
            self.assertIn("Up to date", self.log.read_text())
        self.release("3.2.0")
        for change in [
            {"draft": True}, {"draft": 0}, {"prerelease": True}, {"prerelease": None},
            {"tag_name": "v03.2.0"}, {"tag_name": "v3.2.0-rc"}, {"tag_name": "3.2.0"},
            {"assets": self.metadata["assets"][1:]}, {"assets": self.metadata["assets"] * 2},
        ]:
            with self.subTest(change=change):
                write(self.assets / "latest.json", json.dumps(dict(self.metadata, **change)))
                self.assertEqual(self.invoke(expected=1), ["api"])
        write(self.assets / "latest.json", '{"draft":true,' + json.dumps(self.metadata)[1:])
        self.assertEqual(self.invoke(expected=1), ["api"])
        self.installed("03.1.0")
        self.assertEqual(self.invoke(expected=1), [])
        self.assertFalse(self.backups.exists())

    def test_exact_checksums_and_manifest_version(self):
        first, second = self.checksums()
        for data in (first, second, first + second * 2, first + second.replace(BUNDLE, "x" + BUNDLE),
                     first + "0" * 64 + "  " + BUNDLE + "\n"):
            write(self.assets / CHECKSUMS, data)
            self.assertNotIn("staged --version", self.invoke(expected=1))
        for manifest in ('{"version":"0.0.0"}', '{"version":"0.0.0","version":"3.2.0"}'):
            self.plugin_entries[0] = ("plugin.json", manifest)
            archive(self.assets / BUNDLE, self.plugin_entries)
            self.checksums()
            self.assertNotIn("staged --version", self.invoke(expected=1))
        self.assertFalse(self.backups.exists())

    def test_archive_allowlists_reject_unsafe_missing_and_duplicate_members(self):
        for extra in ("../escape", str(self.work / "escape"), "hooks.json", "rules/orchestration.md",
                      "agents/security-auditor.md", "scripts/run-worker.sh", "plugin.json"):
            with self.subTest(extra=extra):
                archive(self.assets / BUNDLE, self.plugin_entries + [(extra, "extra")])
                self.checksums()
                self.assertNotIn("staged --version", self.invoke(expected=1))
                self.assertFalse((self.work / "escape").exists())
        archive(self.assets / BUNDLE, self.plugin_entries[:-1])
        self.checksums()
        self.invoke(expected=1)
        archive(self.assets / BUNDLE, self.plugin_entries)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE):
            archive(self.assets / self.binary, [("chain-home", kind)])
            self.checksums()
            self.assertNotIn("staged --version", self.invoke(expected=1))
        archive(self.assets / self.binary, self.binary_entries + [("other", "unexpected")])
        self.checksums()
        self.invoke(expected=1)
        self.assertFalse(self.backups.exists())

    def test_lock_recovery_and_log_rotation(self):
        write(self.lock / "pid", f"{os.getpid()}\n")
        result = subprocess.run(
            [str(UPDATER), "--log-file", str(self.log), "--skip-ui-restart", "--dry-run"],
            env=self.env, capture_output=True, timeout=10, cwd=self.work,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.lock / "pid").read_text(), f"{os.getpid()}\n")
        write(self.lock / "pid", "2147483647\n")
        write(self.log, "discard" * 40000 + "\n" + "keep\n" * 200)
        self.invoke("--dry-run")
        log = self.log.read_text()
        self.assertNotIn("discard", log)
        self.assertEqual(log.count("keep\n"), 200)


if __name__ == "__main__":
    unittest.main()
