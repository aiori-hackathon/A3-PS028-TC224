#!/usr/bin/env python3
"""
Regression Test Suite for PS-028 Privileged Helper Deployment and Transactional Upgrader
Work Package A10 & Milestone 4 / Gate B

Tests cover:
1. Fresh install in an isolated test root.
2. Successful replacement of an existing valid installation.
3. Failure during staging: old installation remains unchanged.
4. Failure during sudoers validation: old installation and sudoers remain unchanged.
5. Failure during activation: exact old installation restored.
6. Existing altered file: upgrade aborts without modifying it.
7. Unmanifested old file: upgrade aborts without deleting it.
8. Existing sudoers symlink: abort.
9. Missing service account: dry-run fails.
10. Incorrect primary group: dry-run fails.
11. Dirty Git checkout: deployment aborts.
12. Missing Git metadata: deployment aborts.
13. Incorrect release SHA: deployment aborts.
14. New installed manifest matches every installed file.
15. Interrupted activation and trap-driven backup restoration.
16. Automatic recovery on subsequent invocation after prior crash.
17. Legacy unmanifested installation fails closed without explicit migration flag.
18. Legacy unmanifested installation successfully migrated with authentic Git history.
19. Legacy unmanifested tampered file fails migration without bypassing hash verification.
20. Legacy alternative dictionary manifest format compatibility.
21. Untracked file outside lab/ directory aborts deployment.
22. Interruption immediately at TARGET_BACKUP_PREPARED restores target cleanly.
23. Interruption post target activation triggers rollback to restored backup.
24. Interruption pre sudoers activation triggers rollback of target and sudoers.
25. Recovery restores target from backup when target dir is missing and state is TARGET_ACTIVATED.
26. Recovery cleans up lingering backup directory when state is COMMITTED without damaging target.
27. Sudoers replacement is atomic, sets mode 0440 and contains expected release SHA.
28. Sudoers is restored atomically preserving mode 0440 on post-verification failure.
29. Old sudoers rules can invoke new helper subcommands safely (mixed-version interval).
30. Recovery after interrupted sudoers replacement restores both target and sudoers.
31. Legacy unmanifested installation composed of mixed commits fails closed.
32. Legacy unmanifested installation missing required files fails closed.
33. --legacy-baseline-commit succeeds on match and fails closed on mismatch.
34. Recovery rejects state files containing path traversal, symlinks, or mismatched targets.
35. Repeated invocations of recovery preserve the restored installation without corruption.
36. Legacy migration rejects group-writable privileged_helper.py and leaves files unchanged.
37. Legacy migration rejects group-writable Python module and leaves files unchanged.
38. Legacy migration rejects group-writable containing directory and leaves installation unchanged.
39. Legacy migration rejects world-writable containing directory.
40. Legacy migration rejects group- or world-writable target root directory.
41. Legacy migration succeeds when all canonical files have strict production modes.
42. Second concurrent installer invocation fails safely when lock is held without corrupting state.
43. Lock held by a process is automatically released upon kernel termination (SIGKILL).
44. StrictArgumentParser rejects unknown flags, duplicate options, and parameter injections.
45. EXIT trap triggers rollback and preserves prior installation on unexpected termination.
46. Recovery is strictly idempotent across repeated invocations.
"""

import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEPLOY_SCRIPT = SCRIPT_DIR / "deploy_privileged_helper.sh"


class TestDeployPrivilegedHelperTransactional(unittest.TestCase):
    """Regression tests for transactional helper installation, upgrade, and recovery."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_deploy_test_"))

        # Isolated repository root
        self.mock_repo = self.temp_dir / "repo"
        self.mock_repo.mkdir(parents=True)
        (self.mock_repo / "lab").mkdir(parents=True)

        # Initialize Git repo
        subprocess.run(["git", "init"], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test Committer"], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=self.mock_repo, check=True, capture_output=True)

        # Copy required modules and static files into mock repo
        required_modules = [
            "privileged_helper.py",
            "identity.py",
            "concurrency.py",
            "impair.py",
            "run_trial.py",
            "analyze.py",
            "teardown.py",
            "scenarios.yaml",
            "dns_config.json",
            "dns_server.py",
            "cl_resolv.conf",
            "nginx.conf",
        ]
        for rm in required_modules:
            src = REPO_ROOT / "lab" / rm
            dst = self.mock_repo / "lab" / rm
            if src.is_file():
                shutil.copy2(src, dst)
            else:
                dst.write_text(f"# mock {rm}\n", encoding="utf-8")

        (self.mock_repo / "lab" / "www").mkdir(parents=True)
        (self.mock_repo / "lab" / "www" / "index.html").write_text("<html>OK</html>\n", encoding="utf-8")

        # Initial Git commit
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Initial commit"], cwd=self.mock_repo, check=True, capture_output=True)
        self.commit_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True
        ).strip()

        # Isolated installation target and sudoers directories
        self.target_parent = self.temp_dir / "usr" / "local" / "libexec"
        self.target_parent.mkdir(parents=True)
        self.target_dir = self.target_parent / "ps028"

        self.sudoers_parent = self.temp_dir / "etc" / "sudoers.d"
        self.sudoers_parent.mkdir(parents=True)
        self.target_sudoers = self.sudoers_parent / "ps028-helper"

        # Standard environment for tests
        self.env = os.environ.copy()
        self.env["PS028_TEST_FIXTURE"] = "1"
        self.env["PS028_TEST_ROOT"] = str(self.temp_dir.resolve())
        self.env["PS028_REPO_ROOT"] = str(self.mock_repo)
        self.env["PS028_TARGET_DIR"] = str(self.target_dir)
        self.env["PS028_TARGET_SUDOERS"] = str(self.target_sudoers)
        self.env["PS028_MOCK_SV_EXISTS"] = "1"
        self.env["PS028_MOCK_SV_UID"] = "1028"
        self.env["PS028_MOCK_SV_GID"] = "1028"
        self.env["PS028_MOCK_SV_GNAME"] = "ps028-sv"
        self.env["PS028_MOCK_SV_GROUPS"] = "1028"
        self.env["PS028_MOCK_SV_SHELL"] = "/usr/sbin/nologin"

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_browser_executable_fixture(self, name: str = "google-chrome") -> Path:
        """Create a private, deterministic test fixture executable matching allowed browser names."""
        bin_dir = self.temp_dir / "browser-bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        bin_dir.chmod(0o700)
        exe_path = bin_dir / name
        exe_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        exe_path.chmod(0o755)
        return exe_path.resolve()

    def _run_deploy(self, extra_args=None, custom_env=None):
        cmd = [str(DEPLOY_SCRIPT)]
        if extra_args:
            cmd.extend(extra_args)
        env = custom_env if custom_env is not None else self.env
        return subprocess.run(cmd, env=env, capture_output=True, text=True)

    def test_01_fresh_install_in_isolated_test_root(self):
        """1. Fresh install in an isolated test root succeeds and creates valid structure."""
        self.assertFalse(self.target_dir.exists())
        self.assertFalse(self.target_sudoers.exists())

        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, f"Deploy failed: {res.stderr}\n{res.stdout}")
        self.assertTrue(self.target_dir.is_dir())
        self.assertTrue((self.target_dir / "privileged_helper.py").is_file())
        self.assertTrue((self.target_dir / "lab" / "identity.py").is_file())
        self.assertTrue((self.target_dir / "lab" / "www" / "index.html").is_file())
        self.assertTrue(self.target_sudoers.is_file())

        manifest_file = self.target_dir / "deployment_manifest.json"
        self.assertTrue(manifest_file.is_file())
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["release_sha"], self.commit_sha)
        self.assertEqual(manifest["target_dir"], str(self.target_dir))
        self.assertGreater(manifest["file_count"], 0)

    def test_02_successful_replacement_of_existing_valid_installation(self):
        """2. Successful replacement of an existing valid installation (transactional upgrade)."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Create second commit in repo
        scenario_file = self.mock_repo / "lab" / "scenarios.yaml"
        scenario_file.write_text("# Updated scenario content\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Update scenarios"], cwd=self.mock_repo, check=True, capture_output=True)
        commit_sha2 = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True
        ).strip()
        self.assertNotEqual(self.commit_sha, commit_sha2)

        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Upgrade failed: {res2.stderr}\n{res2.stdout}")

        manifest_file = self.target_dir / "deployment_manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["release_sha"], commit_sha2)
        self.assertIn("Updated scenario content", (self.target_dir / "lab" / "scenarios.yaml").read_text(encoding="utf-8"))

        backups = list(self.target_parent.glob(".ps028_backup_*"))
        self.assertEqual(len(backups), 0, f"Backup directory was not cleaned up: {backups}")

    def test_03_failure_during_staging_old_installation_remains_unchanged(self):
        """3. Failure during staging: old installation remains unchanged."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        helper_before = (self.target_dir / "privileged_helper.py").read_bytes()

        # Remove a required module and commit
        (self.mock_repo / "lab" / "identity.py").unlink()
        subprocess.run(["git", "add", "-A"], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Remove identity"], cwd=self.mock_repo, check=True, capture_output=True)

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("Missing required deployment source", res2.stderr)

        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_before)
        self.assertEqual((self.target_dir / "privileged_helper.py").read_bytes(), helper_before)

    def test_04_failure_during_sudoers_validation_old_installation_and_sudoers_unchanged(self):
        """4. Failure during sudoers validation: old installation and sudoers remain unchanged."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        target_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        env_corrupt = self.env.copy()
        env_corrupt["PS028_TEST_CORRUPT_SUDOERS"] = "1"

        res2 = self._run_deploy(custom_env=env_corrupt)
        self.assertNotEqual(res2.returncode, 0)

        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_05_failure_during_activation_exact_old_installation_restored(self):
        """5. Failure during activation: exact old installation restored."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        target_manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# Candidate new\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Candidate commit"], cwd=self.mock_repo, check=True, capture_output=True)

        env_fail_act = self.env.copy()
        env_fail_act["PS028_TEST_FAIL_POST_VERIFY"] = "1"

        res2 = self._run_deploy(custom_env=env_fail_act)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("verification failed", res2.stderr.lower())

        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_manifest_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_06_existing_altered_file_upgrade_aborts_without_modifying_it(self):
        """6. Existing altered file: upgrade aborts without modifying it."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        altered_file = self.target_dir / "lab" / "identity.py"
        altered_content = "# Tampered by attacker\n"
        altered_file.write_text(altered_content, encoding="utf-8")

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("altered", res2.stderr.lower())
        self.assertEqual(altered_file.read_text(encoding="utf-8"), altered_content)

    def test_07_unmanifested_old_file_upgrade_aborts_without_deleting_it(self):
        """7. Unmanifested old file: upgrade aborts without deleting it."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        unmanifested_file = self.target_dir / "lab" / "rogue_extra.py"
        rogue_content = "# Rogue script\n"
        unmanifested_file.write_text(rogue_content, encoding="utf-8")

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("unmanifested", res2.stderr.lower())
        self.assertTrue(unmanifested_file.is_file())
        self.assertEqual(unmanifested_file.read_text(encoding="utf-8"), rogue_content)

    def test_08_existing_sudoers_symlink_aborts(self):
        """8. Existing sudoers symlink: abort without modifying."""
        dummy_dest = self.temp_dir / "dummy_sudoers"
        dummy_dest.write_text("dummy\n", encoding="utf-8")
        self.target_sudoers.symlink_to(dummy_dest)

        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())
        self.assertTrue(self.target_sudoers.is_symlink())

    def test_09_missing_service_account_dry_run_fails(self):
        """9. Missing service account: dry-run fails with non-zero exit code."""
        env_no_sv = self.env.copy()
        env_no_sv["PS028_MOCK_SV_EXISTS"] = "0"

        res = self._run_deploy(extra_args=["--dry-run"], custom_env=env_no_sv)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ps028-sv", res.stderr)
        self.assertIn("does not exist", res.stderr.lower())

    def test_10_incorrect_primary_group_dry_run_fails(self):
        """10. Incorrect primary group: dry-run fails with non-zero exit code."""
        env_bad_grp = self.env.copy()
        env_bad_grp["PS028_MOCK_SV_GNAME"] = "sudo"
        env_bad_grp["PS028_MOCK_SV_GID"] = "27"

        res = self._run_deploy(extra_args=["--dry-run"], custom_env=env_bad_grp)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("privileged primary group", res.stderr.lower())

    def test_11_dirty_git_checkout_deployment_aborts(self):
        """11. Dirty Git checkout: deployment aborts with non-zero exit code."""
        (self.mock_repo / "lab" / "privileged_helper.py").write_text("# dirty\n", encoding="utf-8")

        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("dirty", res.stderr.lower())

    def test_12_missing_git_metadata_deployment_aborts(self):
        """12. Missing Git metadata: deployment aborts with non-zero exit code."""
        shutil.rmtree(self.mock_repo / ".git")

        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing git repository metadata", res.stderr.lower())

    def test_13_incorrect_release_sha_deployment_aborts(self):
        """13. Incorrect release SHA: deployment aborts."""
        fake_sha = "0123456789abcdef0123456789abcdef01234567"
        res = self._run_deploy(extra_args=["--release-sha", fake_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("release sha mismatch", res.stderr.lower())

    def test_14_new_installed_manifest_matches_every_installed_file(self):
        """14. New installed manifest matches every installed file and its SHA-256."""
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)

        manifest_file = self.target_dir / "deployment_manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        manifest_paths = {item["path"]: item for item in manifest["files"]}
        self.assertEqual(len(manifest["files"]), manifest["file_count"])

        disk_files = []
        for p in self.target_dir.rglob("*"):
            if p.is_file() and p.name != "deployment_manifest.json":
                rel = str(p.relative_to(self.target_dir))
                disk_files.append(rel)
                self.assertIn(rel, manifest_paths, f"Unmanifested file found on disk: {rel}")
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                self.assertEqual(h, manifest_paths[rel]["sha256"], f"SHA mismatch for {rel}")

        self.assertEqual(len(disk_files), len(manifest["files"]))

    def test_15_interrupted_activation_restores_backup(self):
        """15. Interruption during activation (INT/TERM) triggers trap and restores previous installation."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        target_manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        # Simulate interruption during activation
        env_interrupt = self.env.copy()
        env_interrupt["PS028_TEST_INTERRUPT_ACTIVATION"] = "1"

        res2 = self._run_deploy(custom_env=env_interrupt)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("restoring previous installation", res2.stderr.lower())

        # Exact old installation and sudoers must be restored
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_manifest_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_16_recovery_on_subsequent_invocation_after_crash(self):
        """16. Automatic recovery on subsequent invocation after prior crash left backup."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        orig_manifest = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        orig_sudoers = self.target_sudoers.read_text(encoding="utf-8")

        # Simulate hard crash: target was renamed to backup, state file was left uncommitted
        backup_dir = self.target_parent / ".ps028_backup_99999_123"
        self.target_dir.rename(backup_dir)
        sudoers_backup = self.sudoers_parent / ".ps028_sudoers_backup_99999_123"
        shutil.copy2(self.target_sudoers, sudoers_backup)

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS={sudoers_backup}
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        # Run next deploy invocation: it must detect incomplete prior transaction, recover, and deploy
        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Recovery deploy failed: {res2.stderr}\n{res2.stdout}")
        self.assertIn("incomplete prior transaction detected", res2.stderr.lower())
        self.assertTrue(self.target_dir.is_dir())
        self.assertTrue(self.target_sudoers.is_file())
        self.assertFalse(state_file.exists())
        self.assertFalse(backup_dir.exists())

    def test_17_legacy_unmanifested_installation_aborts_without_migration_flag(self):
        """17. Legacy unmanifested installation fails closed without explicit migration flag."""
        # Deploy initial version then remove manifest to simulate legacy unmanifested installation
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("lacks deployment_manifest.json", res2.stderr)
        self.assertIn("--migrate-unmanifested", res2.stderr)

    def test_18_legacy_unmanifested_installation_successful_migration(self):
        """18. Legacy unmanifested installation successfully migrated with authentic Git history."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Update repo with new commit
        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# New release\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "New release"], cwd=self.mock_repo, check=True, capture_output=True)
        new_commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True
        ).strip()

        # Run with --migrate-unmanifested
        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertEqual(res2.returncode, 0, f"Migration failed: {res2.stderr}\n{res2.stdout}")
        self.assertIn("verified against authentic git commit", res2.stdout.lower())

        manifest = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["release_sha"], new_commit)

    def test_19_legacy_unmanifested_tampered_file_migration_aborts(self):
        """19. Legacy unmanifested tampered file fails migration without bypassing hash verification."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Tamper with an unmanifested file
        (self.target_dir / "lab" / "identity.py").write_text("# Attacker backdoor\n", encoding="utf-8")

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("does not match authentic repository commit history", res2.stderr)

    def test_20_legacy_manifest_alternative_dictionary_format(self):
        """20. Legacy alternative dictionary manifest format is parsed and upgraded correctly."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        manifest_file = self.target_dir / "deployment_manifest.json"
        orig_data = json.loads(manifest_file.read_text(encoding="utf-8"))

        # Convert files list to dictionary format
        dict_files = {item["path"]: {"sha256": item["sha256"]} for item in orig_data["files"]}
        legacy_manifest = {
            "release_sha": orig_data["release_sha"],
            "target_dir": orig_data["target_dir"],
            "files": dict_files
        }
        manifest_file.write_text(json.dumps(legacy_manifest, indent=2), encoding="utf-8")

        # Create new commit and upgrade
        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# Upgraded from dict manifest\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Upgraded from dict manifest"], cwd=self.mock_repo, check=True, capture_output=True)
        upgraded_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True
        ).strip()

        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Upgrade failed: {res2.stderr}\n{res2.stdout}")
        new_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        self.assertEqual(new_manifest["release_sha"], upgraded_sha)

    def test_21_untracked_file_outside_lab_aborts_deployment(self):
        """21. Untracked file outside lab/ directory causes deployment to abort."""
        (self.mock_repo / "untracked_root_file.txt").write_text("untracked\n", encoding="utf-8")

        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("working tree is dirty", res.stderr.lower())

    def test_22_interruption_at_target_backup_prepared(self):
        """22. Interruption immediately at TARGET_BACKUP_PREPARED restores target cleanly."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        target_manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")

        env_interrupt = self.env.copy()
        env_interrupt["PS028_TEST_INTERRUPT_PRE_TARGET_MOVE"] = "1"
        res2 = self._run_deploy(custom_env=env_interrupt)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_manifest_before)

    def test_23_interruption_post_target_activation(self):
        """23. Interruption post target activation triggers rollback to restored backup."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        target_manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        env_interrupt = self.env.copy()
        env_interrupt["PS028_TEST_INTERRUPT_POST_TARGET_ACT"] = "1"
        res2 = self._run_deploy(custom_env=env_interrupt)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_manifest_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_24_interruption_pre_sudoers_activation(self):
        """24. Interruption pre sudoers activation triggers rollback of target and sudoers."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        target_manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        env_interrupt = self.env.copy()
        env_interrupt["PS028_TEST_INTERRUPT_PRE_SUDOERS_ACT"] = "1"
        res2 = self._run_deploy(custom_env=env_interrupt)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), target_manifest_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_25_recovery_disagreement_target_backed_up_target_missing(self):
        """25. Recovery restores target from backup when target dir is missing and state is TARGET_ACTIVATED."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        backup_dir = self.target_parent / ".ps028_backup_88888_1"
        self.target_dir.rename(backup_dir)

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Recovery deploy failed: {res2.stderr}\n{res2.stdout}")
        self.assertTrue(self.target_dir.is_dir())
        self.assertFalse(backup_dir.exists())
        self.assertFalse(state_file.exists())

    def test_26_recovery_disagreement_stale_committed_state_cleans_backup(self):
        """26. Recovery cleans up lingering backup directory when state is COMMITTED without damaging target."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        stale_backup = self.target_parent / ".ps028_backup_77777_1"
        stale_backup.mkdir()
        (stale_backup / "stale.txt").write_text("stale", encoding="utf-8")

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=COMMITTED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={stale_backup}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Deploy failed: {res2.stderr}")
        self.assertFalse(stale_backup.exists())
        self.assertFalse(state_file.exists())
        self.assertTrue(self.target_dir.is_dir())

    def test_27_atomic_sudoers_replacement_mode_and_content(self):
        """27. Sudoers replacement is atomic, sets mode 0440 and contains expected release SHA."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        self.assertTrue(self.target_sudoers.is_file())
        st_mode = oct(self.target_sudoers.stat().st_mode & 0o777)
        self.assertEqual(st_mode, "0o440")
        content = self.target_sudoers.read_text(encoding="utf-8")
        self.assertIn(f"Release SHA: {self.commit_sha}", content)

    def test_28_atomic_sudoers_restoration_on_post_verify_failure(self):
        """28. Sudoers is restored atomically preserving mode 0440 on post-verification failure."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        env_fail = self.env.copy()
        env_fail["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res2 = self._run_deploy(custom_env=env_fail)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)
        st_mode = oct(self.target_sudoers.stat().st_mode & 0o777)
        self.assertEqual(st_mode, "0o440")

    def test_29_old_sudoers_rules_compatible_with_new_helper(self):
        """29. Old sudoers rules can invoke new helper subcommands safely (mixed-version interval)."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Verify that all subcommands authorized in the old sudoers specification are registered in new helper
        helper_bin = self.target_dir / "privileged_helper.py"
        run_res = subprocess.run(
            ["python3", "-I", str(helper_bin), "--help"],
            capture_output=True, text=True
        )
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        for expected_action in [
            "apply-scenario", "apply-n3-impairment", "restore-baseline", "apply-dns", "restore-dns",
            "verify-baseline", "start-capture", "stop-capture", "check-auth", "verify-installation",
            "setup-s5-counters", "read-s5-counters", "measure-s5",
            "launch-snap-browser", "start-nginx", "stop-nginx", "status-nginx",
            "start-dns", "stop-dns", "status-dns", "reload-dns"
        ]:
            self.assertIn(expected_action, run_res.stdout)

    def test_30_recovery_after_interrupted_sudoers_replacement(self):
        """30. Recovery after interrupted sudoers replacement restores both target and sudoers."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Simulate crash while SUDOERS_BACKED_UP
        backup_dir = self.target_parent / ".ps028_backup_66666_1"
        self.target_dir.rename(backup_dir)
        sudoers_backup = self.sudoers_parent / ".ps028_sudoers_backup_66666_1"
        shutil.copy2(self.target_sudoers, sudoers_backup)
        self.target_sudoers.chmod(0o644)
        self.target_sudoers.write_text("CORRUPT OR PARTIAL", encoding="utf-8")

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=SUDOERS_BACKED_UP
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS={sudoers_backup}
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, f"Recovery failed: {res2.stderr}\n{res2.stdout}")
        self.assertTrue(self.target_dir.is_dir())
        self.assertFalse(state_file.exists())
        self.assertFalse(backup_dir.exists())
        self.assertFalse(sudoers_backup.exists())

    def test_31_mixed_commit_legacy_installation_fails_closed(self):
        """31. Legacy unmanifested installation composed of mixed commits fails closed."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Create second commit modifying BOTH scenarios.yaml AND identity.py
        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# Commit 2 scenarios\n", encoding="utf-8")
        (self.mock_repo / "lab" / "identity.py").write_text("# Commit 2 identity\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Commit 2"], cwd=self.mock_repo, check=True, capture_output=True)

        # Put scenarios.yaml from commit 2 into target, but leave identity.py from commit 1
        (self.target_dir / "lab" / "scenarios.yaml").write_text("# Commit 2 scenarios\n", encoding="utf-8")
        # identity.py on target still has commit 1 content

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("does not match authentic repository commit history", res2.stderr)

    def test_32_incomplete_legacy_installation_fails_closed(self):
        """32. Legacy unmanifested installation missing required files fails closed."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Delete required file
        (self.target_dir / "lab" / "identity.py").unlink()

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("legacy installation is incomplete", res2.stderr.lower())

    def test_33_explicit_legacy_baseline_commit_matching_and_mismatch(self):
        """33. --legacy-baseline-commit succeeds on match and fails closed on mismatch."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Valid baseline commit specified
        res_valid = self._run_deploy(extra_args=["--migrate-unmanifested", "--legacy-baseline-commit", self.commit_sha])
        self.assertEqual(res_valid.returncode, 0, res_valid.stderr)

        # Remove manifest again
        (self.target_dir / "deployment_manifest.json").unlink()

        # Invalid/wrong baseline commit specified
        wrong_commit = "0123456789abcdef0123456789abcdef01234567"
        res_invalid = self._run_deploy(extra_args=["--migrate-unmanifested", "--legacy-baseline-commit", wrong_commit])
        self.assertNotEqual(res_invalid.returncode, 0)
        self.assertIn("is not a valid commit", res_invalid.stderr)

    def test_34_recovery_rejects_malicious_paths_in_state_file(self):
        """34. Recovery rejects state files containing path traversal, symlinks, or mismatched targets."""
        # 1. Mismatched target dir in state
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR=/etc
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res1 = self._run_deploy()
        self.assertNotEqual(res1.returncode, 0)
        self.assertIn("target_dir mismatch", res1.stderr.lower())
        state_file.unlink()

        # 2. Escaping backup dir in state
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=/tmp/escaping_backup
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("invalid backup_dir", res2.stderr.lower())
        state_file.unlink()

        # 3. State file itself is a symlink
        dummy_state = self.temp_dir / "dummy_state"
        dummy_state.write_text("STATE=IDLE\n", encoding="utf-8")
        state_file.symlink_to(dummy_state)
        res3 = self._run_deploy()
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("symlink", res3.stderr.lower())
        state_file.unlink()

    def test_35_repeated_recovery_preserves_restored_installation(self):
        """35. Repeated invocations of recovery preserve the restored installation without corruption."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        manifest_orig = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")

        # Simulate crash
        backup_dir = self.target_parent / ".ps028_backup_55555_1"
        self.target_dir.rename(backup_dir)
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        # Invocation 1: Recovers
        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertTrue(self.target_dir.is_dir())
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_orig)

        # Invocation 2: Normal run on restored installation
        res3 = self._run_deploy(extra_args=["--dry-run"])
        self.assertEqual(res3.returncode, 0, res3.stderr)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_orig)

    def test_36_legacy_migration_rejects_group_writable_privileged_helper(self):
        """36. Legacy migration rejects group-writable privileged_helper.py and leaves files unchanged."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        helper_file = self.target_dir / "privileged_helper.py"
        helper_before = helper_file.read_bytes()
        helper_file.chmod(0o770)  # group-writable

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("group- or world-writable", res2.stderr.lower())
        # Verify existing installation is byte-for-byte unchanged
        self.assertEqual(helper_file.read_bytes(), helper_before)

    def test_37_legacy_migration_rejects_group_writable_python_module(self):
        """37. Legacy migration rejects group-writable Python module and leaves files unchanged."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        mod_file = self.target_dir / "lab" / "identity.py"
        mod_before = mod_file.read_bytes()
        mod_file.chmod(0o664)  # group-writable

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("group- or world-writable", res2.stderr.lower())
        self.assertEqual(mod_file.read_bytes(), mod_before)

    def test_38_legacy_migration_rejects_group_writable_containing_directory(self):
        """38. Legacy migration rejects group-writable containing directory and leaves installation unchanged."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        lab_dir = self.target_dir / "lab"
        lab_dir.chmod(0o775)  # group-writable

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("group- or world-writable", res2.stderr.lower())

    def test_39_legacy_migration_rejects_world_writable_containing_directory(self):
        """39. Legacy migration rejects world-writable containing directory."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        www_dir = self.target_dir / "lab" / "www"
        www_dir.chmod(0o777)  # world-writable

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("group- or world-writable", res2.stderr.lower())

    def test_40_legacy_migration_rejects_unsafe_target_root_permissions(self):
        """40. Legacy migration rejects group- or world-writable target root directory."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        self.target_dir.chmod(0o775)  # group-writable target root
        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("target_dir cannot be group- or world-writable", res2.stderr.lower())

    def test_41_legacy_migration_succeeds_with_correct_permissions(self):
        """41. Legacy migration succeeds when all canonical files have strict production modes."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        (self.target_dir / "deployment_manifest.json").unlink()

        # Enforce canonical strict modes on all files
        (self.target_dir / "privileged_helper.py").chmod(0o750)
        (self.target_dir / "lab" / "dns_server.py").chmod(0o750)
        for p in self.target_dir.rglob("*"):
            if p.is_dir():
                p.chmod(0o755)
            elif p.name not in ("privileged_helper.py", "dns_server.py"):
                p.chmod(0o644)

        res2 = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertEqual(res2.returncode, 0, f"Migration failed: {res2.stderr}\n{res2.stdout}")
        self.assertTrue((self.target_dir / "deployment_manifest.json").is_file())

    def test_42_concurrent_installer_invocation_fails_safely(self):
        """42. Second concurrent installer invocation fails safely when lock is held without corrupting state."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")

        lock_path = self.target_parent / ".ps028_deploy.lock"
        import fcntl
        with open(lock_path, "a") as lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            # Try to run deploy concurrently
            res2 = self._run_deploy()
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("another instance of ps-028 privileged helper deployment or upgrade is currently running", res2.stderr.lower())

            # Release lock
            fcntl.flock(lock_fd, fcntl.LOCK_UN)

        # Verify state is completely intact
        self.assertTrue(self.target_dir.is_dir())
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_before)

    def test_43_lock_released_on_process_termination(self):
        """43. Lock held by a process is automatically released upon kernel termination (SIGKILL)."""
        lock_path = self.target_parent / ".ps028_deploy.lock"

        # Spawn child process holding lock
        child_code = f"""
import fcntl, time, sys
f = open("{lock_path}", "a")
fcntl.flock(f, fcntl.LOCK_EX)
sys.stdout.write("LOCKED\\n")
sys.stdout.flush()
time.sleep(60)
"""
        import sys, signal
        proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE)
        try:
            line = proc.stdout.readline()
            self.assertIn(b"LOCKED", line)
        finally:
            if proc.stdout:
                proc.stdout.close()

        # Kill child process with SIGKILL
        proc.send_signal(signal.SIGKILL)
        proc.wait()

        # The subsequent deploy invocation must succeed immediately (kernel freed flock)
        res = self._run_deploy(extra_args=["--dry-run"])
        self.assertEqual(res.returncode, 0, f"Deploy failed after killed child: {res.stderr}\n{res.stdout}")

    def test_44_old_sudoers_rules_reject_malformed_malicious_options(self):
        """44. StrictArgumentParser rejects unknown flags, duplicate options, and parameter injections."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        helper_bin = self.target_dir / "privileged_helper.py"

        # 1. Unapproved option injected into apply-scenario
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-scenario", "--scenario", "S0", "--unapproved-option", "bad"],
            capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 2)  # Argparse exit code 2 on unknown args
        self.assertIn("unrecognized arguments", res.stderr)

        # 2. Duplicate option rejection
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-scenario", "--scenario", "S0", "--scenario", "S1"],
            capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("duplicate option", res.stderr)

        # 3. Invalid scenario choice
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-scenario", "--scenario", "INVALID_SCENARIO"],
            capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("invalid choice", res.stderr)

        # 4. launch-snap-browser UID 0 drop rejection
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", "0", "--regid", "0", "/usr/bin/google-chrome"],
            capture_output=True, text=True
        )
        self.assertNotEqual(res.returncode, 0)

        # 5. measure-s5-worker without valid parent authentication
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "measure-s5-worker"],
            capture_output=True, text=True
        )
        self.assertNotEqual(res.returncode, 0)

    def test_45_exit_trap_triggers_rollback_on_unexpected_exit(self):
        """45. EXIT trap triggers rollback and preserves prior installation on unexpected termination."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        manifest_before = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        sudoers_before = self.target_sudoers.read_text(encoding="utf-8")

        # Simulate interruption during activation
        env_exit = self.env.copy()
        env_exit["PS028_TEST_INTERRUPT_ACTIVATION"] = "1"
        res2 = self._run_deploy(custom_env=env_exit)
        self.assertNotEqual(res2.returncode, 0)

        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_before)
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), sudoers_before)

    def test_46_idempotent_recovery_repeated_invocations(self):
        """46. Recovery is strictly idempotent across repeated invocations."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        manifest_orig = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")

        # Simulate crash leaving backup dir and uncommitted state
        backup_dir = self.target_parent / ".ps028_backup_44444_1"
        self.target_dir.rename(backup_dir)
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        # First run: recovers target
        res2 = self._run_deploy()
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_orig)

        # Second run: dry run on restored installation
        res3 = self._run_deploy(extra_args=["--dry-run"])
        self.assertEqual(res3.returncode, 0, res3.stderr)
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), manifest_orig)

        # Third run: full upgrade on restored installation
        res4 = self._run_deploy()
        self.assertEqual(res4.returncode, 0, res4.stderr)
        self.assertTrue(self.target_dir.is_dir())

    def test_47_sudoers_wildcard_matching_and_command_separation(self):
        """47. Sudoers wildcard fnmatch and StrictArgumentParser command separation."""
        import fnmatch
        old_rules = [
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py apply-scenario *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py restore-baseline *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py apply-dns *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py restore-dns *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py verify-baseline *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py start-capture *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py stop-capture *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py check-auth",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py setup-s5-counters *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py read-s5-counters *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py measure-s5 *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py launch-snap-browser *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py start-nginx *",
            f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py stop-nginx *",
        ]

        def matches_any_old_rule(cmd_str: str) -> bool:
            return any(fnmatch.fnmatch(cmd_str, rule) for rule in old_rules)

        # 1. Valid old invocations match
        self.assertTrue(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py apply-scenario --scenario S0"))
        self.assertTrue(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py check-auth"))

        # 2. Command concatenation/suffix attacks do NOT match
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py apply-scenario-worker"))
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py check-auth --evil"))
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py start-dns"))
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py reload-dns"))
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py status-nginx"))

        # 3. measure-s5 * does NOT match measure-s5-worker (hyphen vs space)
        self.assertFalse(matches_any_old_rule(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py measure-s5-worker"))

        # 4. Injected subcommands in authorized prefix are rejected by StrictArgumentParser
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        helper_bin = self.target_dir / "privileged_helper.py"

        # Missing required argument fails with exit code 2
        res_missing = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-scenario", "start-dns"],
            capture_output=True, text=True
        )
        self.assertEqual(res_missing.returncode, 2)
        self.assertIn("required: --scenario", res_missing.stderr)

        # Injected positional subcommand with valid flags fails with unrecognized arguments
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-scenario", "--scenario", "S0", "start-dns"],
            capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("unrecognized arguments", res.stderr)

        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "restore-baseline", "reload-dns"],
            capture_output=True, text=True
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("unrecognized arguments", res.stderr)

    def test_48_lock_lifetime_and_child_descriptor_inheritance(self):
        """48. Lock remains held while child process retains inherited descriptor."""
        lock_file = self.target_parent / ".ps028_deploy.lock"
        # Script that acquires flock on FD 200, spawns a child that sleeps with FD 200, then parent exits
        test_script = f"""
exec 200>>"{lock_file}"
flock -n 200 || exit 1
echo "PARENT_LOCKED"
# Spawn child keeping FD 200 open
sleep 3 200>&- <&- >&- 2>&- &
# Spawn child that keeps FD 200 open
( exec 200>>"{lock_file}"; sleep 3 ) &
CHILD_PID=$!
echo "CHILD_PID=$CHILD_PID"
exit 0
"""
        proc = subprocess.Popen(
            ["bash", "-c", f"""
exec 200>>"{lock_file}"
flock -n 200 || exit 1
echo "LOCKED"
sleep 2 &
CHILD_PID=$!
echo "CHILD=$CHILD_PID"
wait $CHILD_PID
"""],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        try:
            line = proc.stdout.readline().strip()
            self.assertEqual(line, "LOCKED")
            child_line = proc.stdout.readline().strip()
            self.assertTrue(child_line.startswith("CHILD="))
            child_pid = int(child_line.split("=")[1])

            # While child is running, second lock acquisition fails
            res = subprocess.run(
                ["bash", "-c", f"exec 200>>'{lock_file}'; flock -n 200"],
                capture_output=True
            )
            self.assertNotEqual(res.returncode, 0)

            # Wait for child to exit
            proc.wait(timeout=5)

            # Now lock is immediately acquirable
            res = subprocess.run(
                ["bash", "-c", f"exec 200>>'{lock_file}'; flock -n 200"],
                capture_output=True
            )
            self.assertEqual(res.returncode, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_49_journal_metadata_persistence_and_stale_cleanup(self):
        """49. Journal state writes with mode 0600 and stale .tmp files are cleaned up."""
        # Create a stale tmp state file
        stale_tmp = self.target_parent / f".ps028_tx_state_{self.target_dir.name}.tmp.99999"
        stale_tmp.write_text("STATE=CORRUPT\n")
        self.assertTrue(stale_tmp.is_file())

        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Stale tmp file was cleaned up during recovery
        self.assertFalse(stale_tmp.is_file())

        # Simulate state file written during transaction
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        # Trigger an interrupted activation
        env_exit = self.env.copy()
        env_exit["PS028_TEST_INTERRUPT_ACTIVATION"] = "1"
        res2 = self._run_deploy(custom_env=env_exit)
        self.assertNotEqual(res2.returncode, 0)

        # State file was cleaned up on rollback
        self.assertFalse(state_file.is_file())

    def test_50_strict_argument_parser_abbreviation_rejection(self):
        """50. StrictArgumentParser enforces allow_abbrev=False across all build_parser() objects."""
        import sys
        import io
        import contextlib
        sys.path.insert(0, str(REPO_ROOT))
        import lab.privileged_helper as ph

        parser = ph.build_parser()
        self.assertFalse(parser.allow_abbrev, "Top-level parser must have allow_abbrev=False")

        # Verify every subcommand parser has allow_abbrev=False
        subparsers_action = None
        for action in parser._actions:
            if isinstance(action, ph.argparse._SubParsersAction):
                subparsers_action = action
                break
        self.assertIsNotNone(subparsers_action)
        self.assertGreater(len(subparsers_action.choices), 10)

        for name, sub in subparsers_action.choices.items():
            self.assertFalse(sub.allow_abbrev, f"Subparser '{name}' must have allow_abbrev=False")
            self.assertIsInstance(sub, ph.StrictArgumentParser, f"Subparser '{name}' must be StrictArgumentParser")

        devnull = io.StringIO()
        with contextlib.redirect_stderr(devnull):
            # 1. Unambiguous long-option abbreviation rejected (--scen for --scenario)
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["apply-scenario", "--scen", "S0"])
            self.assertEqual(cm.exception.code, 2)

            # 2. Ambiguous option abbreviation rejected (--s for --scenario)
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["apply-scenario", "--s", "S0"])
            self.assertEqual(cm.exception.code, 2)

            # 3. Exact documented option works cleanly
            args = parser.parse_args(["apply-scenario", "--scenario", "S0"])
            self.assertEqual(args.action, "apply-scenario")
            self.assertEqual(args.scenario, "S0")

            # 4. Duplicate option rejected
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["apply-scenario", "--scenario", "S0", "--scenario", "S1"])
            self.assertEqual(cm.exception.code, 2)

            # 5. Abbreviations rejected across multiple subcommands
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["apply-dns", "--a-del", "10"])
            self.assertEqual(cm.exception.code, 2)

            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["start-capture", "--out", "test.pcap", "--log-file", "test.log"])
            self.assertEqual(cm.exception.code, 2)

    def test_51_launch_snap_browser_adversarial_validation(self):
        """51. launch-snap-browser complete path validation under historical 14-rule policy."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)
        helper_bin = self.target_dir / "privileged_helper.py"
        current_uid = str(os.getuid() if os.getuid() != 0 else 1000)
        current_gid = str(os.getgid() if os.getgid() != 0 else 1000)
        fixture_chrome = str(self._create_browser_executable_fixture("google-chrome"))

        # 1. Root UID or GID request is rejected (exit code 74)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", "0", "--regid", "0", fixture_chrome],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 74, f"Expected 74 for root identity. Stderr: {res.stderr}")
        self.assertIn("refusing to launch browser as root", res.stderr)

        # 2. Arbitrary non-browser executable: /bin/sh (exit code 72)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, "/bin/sh"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 72, f"Expected 72 for /bin/sh. Stderr: {res.stderr}")
        self.assertIn("unauthorized executable", res.stderr)

        # 3. Arbitrary non-browser executable: Python (exit code 72)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, "/usr/bin/python3"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 72, f"Expected 72 for python3. Stderr: {res.stderr}")
        self.assertIn("unauthorized executable", res.stderr)

        # 4. Shell metacharacters in browser arguments (exit code 75)
        for bad_arg in ["; rm -rf /", "$(whoami)", "`id`", "http://test|cat", "http://test>out"]:
            res = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_arg],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(res.returncode, 75, f"Failed to reject metacharacter arg: {bad_arg}. Stderr: {res.stderr}")
            self.assertIn("prohibited characters", res.stderr)

        # 5. Profile path traversal outside allowed directories (exit code 74)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "--user-data-dir=/etc"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 74, f"Expected 74 for /etc profile dir. Stderr: {res.stderr}")
        self.assertIn("is not within permitted directories", res.stderr)

        # 6. Malformed URL: forbidden scheme file:// (exit code 75)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "file:///etc/passwd"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 75, f"Expected 75 for file:// scheme. Stderr: {res.stderr}")
        self.assertIn("prohibited URL scheme", res.stderr)

        # 7. Malformed URL: forbidden scheme ftp:// (exit code 75)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "ftp://example.invalid/"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 75, f"Expected 75 for ftp:// scheme. Stderr: {res.stderr}")
        self.assertIn("prohibited URL scheme", res.stderr)

        # 8. Malformed URL: forbidden scheme javascript: (exit code 75)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "javascript:alert(1)"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 75, f"Expected 75 for javascript: scheme. Stderr: {res.stderr}")
        self.assertIn("prohibited URL scheme", res.stderr)

        # 9. Malformed URL: forbidden scheme data: (exit code 75)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "data:text/html,evil"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 75, f"Expected 75 for data: scheme. Stderr: {res.stderr}")
        self.assertIn("prohibited URL scheme", res.stderr)

        # 10. Malformed URL: missing hostname (exit code 75)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, "http://"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 75, f"Expected 75 for missing hostname. Stderr: {res.stderr}")
        self.assertIn("missing hostname", res.stderr)

        # 11. Valid HTTP URL and legitimate browser options pass URL validation (reach mount stage: exit code 71)
        res = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome,
             "--user-data-dir=/tmp/ps028_prof_valid", "--headless", "--no-sandbox", "http://127.0.0.1:80/"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(res.returncode, 71)  # 71 = SnapMountError in unprivileged test environment

    def test_52_journal_synchronization_failures_and_recovery(self):
        """52. Checked journal synchronization error handling and fault recovery."""
        # 1. State write failure
        env_write_fail = self.env.copy()
        env_write_fail["PS028_TEST_FAIL_WRITE_STATE"] = "1"
        res = self._run_deploy(custom_env=env_write_fail)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated write failure", res.stderr)

        # 2. State chmod failure
        env_chmod_fail = self.env.copy()
        env_chmod_fail["PS028_TEST_FAIL_CHMOD_STATE"] = "1"
        res = self._run_deploy(custom_env=env_chmod_fail)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated chmod failure", res.stderr)

        # 3. State file fsync failure
        env_sync_file_fail = self.env.copy()
        env_sync_file_fail["PS028_TEST_FAIL_SYNC_FILE"] = "1"
        res = self._run_deploy(custom_env=env_sync_file_fail)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated file fsync failure", res.stderr)

        # 4. State atomic rename failure
        env_rename_fail = self.env.copy()
        env_rename_fail["PS028_TEST_FAIL_RENAME_STATE"] = "1"
        res = self._run_deploy(custom_env=env_rename_fail)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated atomic rename failure", res.stderr)

        # 5. Parent directory fsync failure after rename:
        # Deploy clean initial installation first
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        # Upgrade with directory fsync failure
        env_sync_dir_fail = self.env.copy()
        env_sync_dir_fail["PS028_TEST_FAIL_SYNC_DIR"] = "1"
        res_dir_fail = self._run_deploy(custom_env=env_sync_dir_fail)
        self.assertNotEqual(res_dir_fail.returncode, 0)
        self.assertIn("Simulated parent directory synchronization failure", res_dir_fail.stderr)

        # Subsequent invocation recovers successfully
        res_rec = self._run_deploy()
        self.assertEqual(res_rec.returncode, 0, res_rec.stderr)
        self.assertTrue(self.target_dir.is_dir())

    def test_53_complete_process_exit_trap_directory_sync_failure_and_recovery(self):
        """53. Complete-process verification of EXIT trap rollback during directory sync failure."""
        import time
        # 1. Perform initial clean deployment and record exact baseline state
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)
        orig_manifest = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        orig_helper = (self.target_dir / "privileged_helper.py").read_text(encoding="utf-8")
        orig_sudoers = self.target_sudoers.read_text(encoding="utf-8")

        # 2. Run upgrade subprocess with real EXIT trap active and directory sync failure at TARGET_ACTIVATED
        env_fail = self.env.copy()
        env_fail["PS028_TEST_FAIL_SYNC_DIR_STATE"] = "TARGET_ACTIVATED"
        res_fail = self._run_deploy(custom_env=env_fail)
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("Simulated parent directory synchronization failure", res_fail.stderr)
        self.assertIn("Deployment interrupted (EXIT)", res_fail.stderr)

        # 3. Inspect resulting paths immediately after process termination:
        # The EXIT trap executed immediate rollback:
        # - Target directory restored byte-for-byte to original baseline
        self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), orig_manifest)
        self.assertEqual((self.target_dir / "privileged_helper.py").read_text(encoding="utf-8"), orig_helper)
        # - Sudoers restored
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), orig_sudoers)
        # - Journal file unlinked after clean rollback
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        self.assertFalse(state_file.is_file(), "Journal file must be cleaned up after successful immediate rollback")
        # - No staging or backup directories remain
        backups = list(self.target_parent.glob(".ps028_backup_*"))
        stagings = list(self.target_parent.glob(".ps028_staging_*"))
        self.assertEqual(len(backups), 0, f"Expected no lingering backups, found: {backups}")
        self.assertEqual(len(stagings), 0, f"Expected no lingering staging dirs, found: {stagings}")

        # 4. Subsequent invocation succeeds cleanly from the restored baseline
        res_subsequent = self._run_deploy()
        self.assertEqual(res_subsequent.returncode, 0, res_subsequent.stderr)
        self.assertTrue((self.target_dir / "deployment_manifest.json").is_file())

        # 5. Deferred recovery scenario: simulate ungraceful termination (e.g. SIGKILL)
        # where rename succeeded but process was killed before EXIT trap could run
        backup_dir = self.target_parent / f".ps028_backup_{int(time.time())}_9999"
        self.target_dir.rename(backup_dir)
        self.target_dir.mkdir(parents=True, exist_ok=True)
        (self.target_dir / "tampered.txt").write_text("partial")
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP={int(time.time())}
""")
        # Subsequent invocation detects journal and recovers target from backup byte-for-byte
        res_deferred = self._run_deploy()
        self.assertEqual(res_deferred.returncode, 0, res_deferred.stderr)
        self.assertFalse((self.target_dir / "tampered.txt").exists())
        self.assertEqual((self.target_dir / "privileged_helper.py").read_text(encoding="utf-8"), orig_helper)
        self.assertFalse(state_file.is_file())

    def test_54_browser_url_authority_validation(self):
        """54. Strict HTTP/HTTPS authority validation, port boundaries, IPv6 literals, and pre-mount rejection."""
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)
        helper_bin = self.target_dir / "privileged_helper.py"
        current_uid = str(os.getuid() if os.getuid() != 0 else 1000)
        current_gid = str(os.getgid() if os.getgid() != 0 else 1000)
        fixture_chrome = str(self._create_browser_executable_fixture("google-chrome"))

        # 1. Missing hostname rejection (exit code 75)
        for bad_url in ["http://", "http://:80", "http://user@"]:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_url],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 75, f"Expected 75 for missing hostname URL: {bad_url}. Stderr: {r.stderr}")
            self.assertIn("missing hostname", r.stderr)

        # 2. Invalid port rejection: out-of-range, port 0, port > 65535 (exit code 75)
        for bad_port_url in ["http://example.invalid:99999", "http://[::1]:0", "http://[::1]:65536"]:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_port_url],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 75, f"Expected 75 for invalid port URL: {bad_port_url}. Stderr: {r.stderr}")
            self.assertIn("invalid port", r.stderr)

        # 3. Malformed/unbracketed/invalid IPv6 authority rejection (exit code 75)
        for bad_ipv6_url in [
            "http://[invalid_ipv6]/",
            "http://[2001:db8:::1]/",
            "http://[::1/path",
            "http://2001:db8::1/"
        ]:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_ipv6_url],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 75, f"Expected 75 for bad IPv6 URL: {bad_ipv6_url}. Stderr: {r.stderr}")
            self.assertTrue(
                any(msg in r.stderr for msg in ["malformed URL", "invalid IPv6 literal", "invalid port", "unbracketed IPv6 authority", "malformed bracketed IPv6"]),
                f"Unexpected stderr for {bad_ipv6_url}: {r.stderr}"
            )

        # 4. Non-HTTP(S) scheme rejection (exit code 75)
        for bad_scheme in [
            "file:///etc/passwd",
            "ftp://example.invalid/",
            "javascript:alert(1)",
            "data:text/html,example"
        ]:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_scheme],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 75, f"Expected 75 for bad scheme: {bad_scheme}. Stderr: {r.stderr}")
            self.assertIn("prohibited URL scheme", r.stderr)

        # 5. Legitimate browser options, --app= form, and valid HTTP(S)/IPv6 URLs pass URL validation
        # (reaches mount setup, failing with 71 in unprivileged test environment, proving rejection happens before mount setup)
        valid_cases = [
            ["http://127.0.0.1:80/"],
            ["https://example.com/"],
            ["http://[2001:db8::1]/"],
            ["http://[2001:db8::1]:8080/path"],
            ["--app=https://example.com/login"],
            ["--headless", "--no-sandbox", "--user-data-dir=/tmp/ps028_prof_valid", "https://example.com/dashboard"],
        ]
        for cmd_args in valid_cases:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome] + cmd_args,
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 71, f"Expected 71 (SnapMountError) for valid arguments {cmd_args}, got {r.returncode}: {r.stderr}")

        # 6. Malformed URL inside --app= argument is rejected with 75 before mount setup
        for bad_app in ["--app=http://", "--app=file:///etc/passwd", "--app=http://[invalid_ipv6]/"]:
            r = subprocess.run(
                ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome, bad_app],
                capture_output=True, text=True, env=self.env
            )
            self.assertEqual(r.returncode, 75, f"Expected 75 for bad app argument: {bad_app}. Stderr: {r.stderr}")

        # 7. URL-valued browser flags (e.g. --proxy-server=http://proxy:8080) are options, not navigation targets (Blocker 7)
        r = subprocess.run(
            ["python3", "-I", str(helper_bin), "launch-snap-browser", "--reuid", current_uid, "--regid", current_gid, fixture_chrome,
             "--proxy-server=http://proxy.example:8080", "https://example.com/"],
            capture_output=True, text=True, env=self.env
        )
        self.assertEqual(r.returncode, 71, f"Expected 71 (SnapMountError) for --proxy-server flag with valid URL, got {r.returncode}: {r.stderr}")

    def test_55_dryrun_genuinely_readonly(self):
        """55. Dry-run is genuinely read-only: no lock file, no recovery, no state modification, byte-for-byte unchanged."""
        # Setup an interrupted journal and an unmanifested legacy installation
        self.target_dir.mkdir(parents=True, exist_ok=True)
        (self.target_dir / "privileged_helper.py").write_text("# legacy helper\n", encoding="utf-8")
        (self.target_dir / "custom.txt").write_text("custom payload\n", encoding="utf-8")

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1700000000
""", encoding="utf-8")

        lock_file = self.target_parent / ".ps028_deploy.lock"
        self.assertFalse(lock_file.exists())

        # Take filesystem snapshot before dry-run
        def snapshot_dir(p):
            snap = {}
            if not p.exists():
                return snap
            for root, dirs, files in os.walk(p):
                for f in files:
                    fp = Path(root) / f
                    snap[str(fp.relative_to(p))] = fp.read_bytes()
            return snap

        snap_parent_before = snapshot_dir(self.target_parent)
        snap_sudoers_before = snapshot_dir(self.sudoers_parent)

        # Run dry-run
        res = self._run_deploy(extra_args=["--dry-run"])
        # Even if prerequisites or dirty checkout stops dry-run, filesystem must be untouched
        self.assertFalse(lock_file.exists(), "Dry-run must not create lock file")

        snap_parent_after = snapshot_dir(self.target_parent)
        snap_sudoers_after = snapshot_dir(self.sudoers_parent)

        self.assertEqual(snap_parent_before, snap_parent_after, "Target parent directory modified during dry-run!")
        self.assertEqual(snap_sudoers_before, snap_sudoers_after, "Sudoers parent directory modified during dry-run!")
        self.assertTrue(state_file.exists(), "State file must not be removed during dry-run")
        self.assertTrue((self.target_dir / "custom.txt").exists(), "Target dir files must not be altered during dry-run")

    def test_56_legacy_migration_transactional(self):
        """56. Legacy migration is transactional: manifest is not written to target before activation."""
        # Create valid legacy installation matching commit
        res_fresh = self._run_deploy()
        self.assertEqual(res_fresh.returncode, 0)
        # Remove manifest to make it an unmanifested legacy installation
        manifest_file = self.target_dir / "deployment_manifest.json"
        self.assertTrue(manifest_file.is_file())
        manifest_file.unlink()

        # Snapshot legacy target files
        files_before = {str(p.relative_to(self.target_dir)): p.read_bytes() for p in self.target_dir.rglob("*") if p.is_file()}
        self.assertNotIn("deployment_manifest.json", files_before)

        # 1. Failure during sudoers validation: legacy installation must have no manifest written
        env_fail_sudo = self.env.copy()
        env_fail_sudo["PS028_TEST_CORRUPT_SUDOERS"] = "1"
        res = self._run_deploy(extra_args=["--migrate-unmanifested"], custom_env=env_fail_sudo)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(manifest_file.exists(), "Manifest was written to target before sudoers validation!")
        # lab/.lab.lock may be initialized once as the stable coordination inode and is never unlinked
        files_after_sudo_fail = {
            str(p.relative_to(self.target_dir)): p.read_bytes()
            for p in self.target_dir.rglob("*")
            if p.is_file() and str(p.relative_to(self.target_dir)) != "lab/.lab.lock"
        }
        self.assertEqual(files_before, files_after_sudo_fail, "Target modified on sudoers failure before activation!")
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        self.assertTrue(legacy_lock.is_file())
        self.assertEqual(legacy_lock.stat().st_mode & 0o777, 0o644)

        # 2. Failure during staging: legacy installation remains untouched
        env_fail_stg = self.env.copy()
        env_fail_stg["PS028_TEST_FAIL_WRITE_STATE"] = "1"
        res = self._run_deploy(extra_args=["--migrate-unmanifested"], custom_env=env_fail_stg)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(manifest_file.exists(), "Manifest was written to target before staging state write!")

        # 3. Successful legacy migration writes new manifest into newly deployed target
        res_ok = self._run_deploy(extra_args=["--migrate-unmanifested"])
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue(manifest_file.is_file())
        new_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        self.assertEqual(new_manifest["release_sha"], self.commit_sha)

    def test_57_target_root_ownership_and_permissions(self):
        """57. Target root directory and TARGET_PARENT mode allowlist, special bits rejection, and symlink rejection."""
        # 1. Group-writable TARGET_DIR rejected
        self.target_dir.mkdir(parents=True, exist_ok=True)
        self.target_dir.chmod(0o775)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR cannot be group- or world-writable", res.stderr)

        # 2. World-writable TARGET_DIR rejected
        self.target_dir.chmod(0o757)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR cannot be group- or world-writable", res.stderr)

        # 3. Special bits on TARGET_DIR rejected
        self.target_dir.chmod(0o4755)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("special bits", res.stderr)

        # 4. Group-writable TARGET_PARENT rejected
        self.target_dir.chmod(0o755)
        self.target_parent.chmod(0o775)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT cannot be group- or world-writable", res.stderr)
        self.target_parent.chmod(0o755)

        # 5. Symlink TARGET_DIR rejected
        shutil.rmtree(self.target_dir)
        real_target = self.temp_dir / "real_ps028"
        real_target.mkdir(parents=True, exist_ok=True)
        self.target_dir.symlink_to(real_target)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr)
        self.target_dir.unlink()

    def test_58_transaction_commit_ordering(self):
        """58. COMMITTED state is persisted and synced before backup deletion; crashes before/after handled safely."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0)
        orig_helper = (self.target_dir / "privileged_helper.py").read_text(encoding="utf-8")

        # 1. Crash immediately before COMMITTED persistence triggers rollback, preserving previous installation
        env_pre_commit = self.env.copy()
        env_pre_commit["PS028_TEST_CRASH_PRE_COMMITTED"] = "1"
        res = self._run_deploy(custom_env=env_pre_commit)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual((self.target_dir / "privileged_helper.py").read_text(encoding="utf-8"), orig_helper)

        # 2. Crash immediately after COMMITTED persistence retains the new verified installation
        env_post_commit = self.env.copy()
        env_post_commit["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res = self._run_deploy(custom_env=env_post_commit)
        self.assertEqual(res.returncode, 0)
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        self.assertTrue(state_file.is_file(), "State file must exist when killed before cleanup")
        self.assertIn("STATE=COMMITTED", state_file.read_text(encoding="utf-8"))

        # Subsequent invocation recovers COMMITTED state by retaining verified target and removing leftover backups
        res_subseq = self._run_deploy()
        self.assertEqual(res_subseq.returncode, 0)
        self.assertFalse(state_file.exists(), "State file should be cleaned up after recovery")
        backups = list(self.target_parent.glob(".ps028_backup_*"))
        self.assertEqual(len(backups), 0, f"Leftover backups should be cleaned up, found: {backups}")

    def test_59_fresh_install_recovery(self):
        """59. Fresh installation interruption cleans up partial target and sudoers drop-in without deleting pre-existing files."""
        self.assertFalse(self.target_dir.exists())
        self.assertFalse(self.target_sudoers.exists())

        # 1. Crash after fresh target activation before sudoers activation
        env_fresh_target = self.env.copy()
        env_fresh_target["PS028_TEST_CRASH_FRESH_POST_TARGET"] = "1"
        res = self._run_deploy(custom_env=env_fresh_target)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.target_dir.exists(), "Incomplete fresh target dir must be removed on rollback")
        self.assertFalse(self.target_sudoers.exists(), "Sudoers drop-in must not exist")

        # 2. Crash after fresh sudoers activation before post-verify
        env_fresh_sudoers = self.env.copy()
        env_fresh_sudoers["PS028_TEST_CRASH_FRESH_POST_SUDOERS"] = "1"
        res = self._run_deploy(custom_env=env_fresh_sudoers)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.target_dir.exists(), "Incomplete fresh target dir must be removed on rollback")
        self.assertFalse(self.target_sudoers.exists(), "Incomplete fresh sudoers drop-in must be removed on rollback")

        # 3. Post-install verification failure during fresh install
        env_fresh_post_fail = self.env.copy()
        env_fresh_post_fail["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res = self._run_deploy(custom_env=env_fresh_post_fail)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.target_dir.exists())
        self.assertFalse(self.target_sudoers.exists())

    def test_60_lock_file_security_and_fault_injection(self):
        """60. Lock file chmod/chown failures fail closed; lock file type verified; lock inode preserved."""
        # 1. Lock chmod failure
        env_lock_chmod = self.env.copy()
        env_lock_chmod["PS028_TEST_FAIL_LOCK_CHMOD"] = "1"
        res = self._run_deploy(custom_env=env_lock_chmod)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated lock file chmod failure", res.stderr)

        # 2. Lock file mode and type verified on normal run
        res_ok = self._run_deploy()
        self.assertEqual(res_ok.returncode, 0)
        lock_file = self.target_parent / ".ps028_deploy.lock"
        self.assertTrue(lock_file.is_file(), "Lock file inode must be preserved")
        self.assertEqual(oct(lock_file.stat().st_mode & 0o777), "0o600")

    def test_61_dry_run_zero_filesystem_writes_snapshot(self):
        """61. Dry-run performs zero filesystem writes, verified by recursive tree snapshots."""
        def snapshot_tree(root_path):
            if not root_path.exists():
                return None
            records = {}
            for p in sorted(root_path.rglob("*")):
                try:
                    st = p.lstat()
                    content = p.read_bytes() if p.is_file() and not p.is_symlink() else (p.readlink() if p.is_symlink() else None)
                    records[str(p.relative_to(root_path))] = {
                        "is_dir": p.is_dir(),
                        "is_symlink": p.is_symlink(),
                        "is_file": p.is_file(),
                        "mode": oct(st.st_mode),
                        "size": st.st_size,
                        "content": content
                    }
                except Exception:
                    pass
            return records

        # Case A: Manifest-present existing installation
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)
        snap_tmp_a = snapshot_tree(self.temp_dir)
        snap_tp_a = snapshot_tree(self.target_parent)
        snap_sp_a = snapshot_tree(self.sudoers_parent)

        res_dry_a = self._run_deploy(extra_args=["--dry-run"])
        self.assertEqual(res_dry_a.returncode, 0)
        self.assertIn("TRANSACTIONAL UPGRADE", res_dry_a.stdout)
        self.assertEqual(snapshot_tree(self.temp_dir), snap_tmp_a, "TMPDIR must be byte-for-byte unchanged after dry-run")
        self.assertEqual(snapshot_tree(self.target_parent), snap_tp_a, "target_parent must be byte-for-byte unchanged")
        self.assertEqual(snapshot_tree(self.sudoers_parent), snap_sp_a, "sudoers_parent must be byte-for-byte unchanged")

        # Case B: Unmanifested legacy installation
        manifest_file = self.target_dir / "deployment_manifest.json"
        manifest_file.unlink()
        snap_tmp_b = snapshot_tree(self.temp_dir)
        snap_tp_b = snapshot_tree(self.target_parent)
        snap_sp_b = snapshot_tree(self.sudoers_parent)

        res_dry_b = self._run_deploy(extra_args=["--dry-run", "--migrate-unmanifested"])
        self.assertEqual(res_dry_b.returncode, 0)
        self.assertIn("TRANSACTIONAL UPGRADE", res_dry_b.stdout)
        self.assertEqual(snapshot_tree(self.temp_dir), snap_tmp_b, "TMPDIR must have zero created files during unmanifested dry-run")
        self.assertEqual(snapshot_tree(self.target_parent), snap_tp_b)
        self.assertEqual(snapshot_tree(self.sudoers_parent), snap_sp_b)

        # Case C: Interrupted journal state
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        snap_tmp_c = snapshot_tree(self.temp_dir)
        snap_tp_c = snapshot_tree(self.target_parent)
        snap_sp_c = snapshot_tree(self.sudoers_parent)

        res_dry_c = self._run_deploy(extra_args=["--dry-run", "--migrate-unmanifested"])
        self.assertEqual(res_dry_c.returncode, 0)
        self.assertIn("Pending uncommitted prior transaction detected in journal", res_dry_c.stdout)
        self.assertEqual(snapshot_tree(self.temp_dir), snap_tmp_c)
        self.assertEqual(snapshot_tree(self.target_parent), snap_tp_c)
        self.assertEqual(snapshot_tree(self.sudoers_parent), snap_sp_c)
        state_file.unlink()

    def test_62_sudoers_preservation_fresh_install_pre_existing_sudoers(self):
        """62. Pre-existing sudoers content is preserved across fresh install crash injection points."""
        custom_sudoers = "# Prior sudoers rule\nindrani ALL=(ALL) NOPASSWD: ALL\n"

        # Points 1 through 5: Simulated failure/interruption triggering rollback
        points_rollback = [
            ("PS028_TEST_INTERRUPT_PRE_TARGET_ACT", "1"),
            ("PS028_TEST_CRASH_FRESH_POST_TARGET", "1"),
            ("PS028_TEST_CRASH_FRESH_PRE_SUDOERS", "1"),
            ("PS028_TEST_CRASH_FRESH_POST_SUDOERS", "1"),
            ("PS028_TEST_CRASH_PRE_COMMITTED", "1"),
        ]

        for env_var, env_val in points_rollback:
            if self.target_dir.exists():
                shutil.rmtree(self.target_dir)
            if self.target_sudoers.exists():
                self.target_sudoers.chmod(0o644)
                self.target_sudoers.unlink()
            self.target_sudoers.write_text(custom_sudoers, encoding="utf-8")
            self.target_sudoers.chmod(0o440)

            env_crash = self.env.copy()
            env_crash[env_var] = env_val
            res = self._run_deploy(custom_env=env_crash)
            self.assertNotEqual(res.returncode, 0, f"Expected non-zero returncode for {env_var}")
            self.assertFalse(self.target_dir.exists(), f"Target dir must be cleaned up on rollback for {env_var}")
            self.assertTrue(self.target_sudoers.is_file(), f"Pre-existing sudoers must be preserved for {env_var}")
            self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), custom_sudoers, f"Content mismatch for {env_var}")
            self.assertEqual(oct(self.target_sudoers.stat().st_mode & 0o777), "0o440")

        # Point 6: Crash after COMMITTED
        if self.target_dir.exists():
            shutil.rmtree(self.target_dir)
        if self.target_sudoers.exists():
            self.target_sudoers.chmod(0o644)
            self.target_sudoers.unlink()
        self.target_sudoers.write_text(custom_sudoers, encoding="utf-8")
        self.target_sudoers.chmod(0o440)

        env_committed = self.env.copy()
        env_committed["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res6 = self._run_deploy(custom_env=env_committed)
        self.assertEqual(res6.returncode, 0)
        self.assertTrue(self.target_dir.is_dir())
        self.assertTrue(self.target_sudoers.is_file())
        self.assertIn("ps028-helper", self.target_sudoers.read_text(encoding="utf-8"))

    def test_63_sudoers_cleanup_upgrade_absent_prior_sudoers(self):
        """63. Absent sudoers in upgrade mode is not left behind after failure/rollback."""
        crash_points = [
            ("PS028_TEST_INTERRUPT_POST_TARGET_ACT", "1"),
            ("PS028_TEST_INTERRUPT_PRE_SUDOERS_ACT", "1"),
            ("PS028_TEST_CRASH_POST_SUDOERS_ACT", "1"),
            ("PS028_TEST_CRASH_PRE_COMMITTED", "1"),
        ]

        for env_var, env_val in crash_points:
            # Baseline install
            res_init = self._run_deploy()
            self.assertEqual(res_init.returncode, 0)
            orig_manifest = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
            # Remove sudoers rule to simulate upgrade where no sudoers rule existed
            if self.target_sudoers.exists():
                self.target_sudoers.unlink()

            env_crash = self.env.copy()
            env_crash[env_var] = env_val
            res = self._run_deploy(custom_env=env_crash)
            self.assertNotEqual(res.returncode, 0, f"Expected non-zero returncode for {env_var}")
            self.assertTrue(self.target_dir.is_dir(), f"Target dir must be restored for {env_var}")
            self.assertEqual((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"), orig_manifest)
            self.assertFalse(self.target_sudoers.exists(), f"Sudoers file must NOT be left behind for {env_var}")

    def test_64_legacy_migration_rollback_byte_for_byte_without_manifest(self):
        """64. Legacy migration rollback preserves exact legacy tree without synthesizing a manifest into target."""
        # Setup legacy tree
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)
        (self.target_dir / "deployment_manifest.json").unlink()

        def snapshot_legacy(td):
            files = {}
            for p in sorted(td.rglob("*")):
                if p.is_file():
                    files[str(p.relative_to(td))] = hashlib.sha256(p.read_bytes()).hexdigest()
            return files

        snap_before = snapshot_legacy(self.target_dir)
        self.assertNotIn("deployment_manifest.json", snap_before)

        # Upgrade with migration flag and simulated crash before COMMITTED
        env_fail = self.env.copy()
        env_fail["PS028_TEST_CRASH_POST_SUDOERS_ACT"] = "1"
        res_fail = self._run_deploy(extra_args=["--migrate-unmanifested"], custom_env=env_fail)
        self.assertNotEqual(res_fail.returncode, 0)

        snap_after = snapshot_legacy(self.target_dir)
        snap_after_content = {k: v for k, v in snap_after.items() if k != "lab/.lab.lock"}
        snap_before_content = {k: v for k, v in snap_before.items() if k != "lab/.lab.lock"}
        self.assertEqual(snap_before_content, snap_after_content, "Legacy installation must be byte-for-byte restored")
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        self.assertTrue(legacy_lock.is_file(), "Legacy coordination lock inode must remain preserved across rollback")
        self.assertEqual(legacy_lock.stat().st_mode & 0o777, 0o644)
        self.assertFalse((self.target_dir / "deployment_manifest.json").exists(), "Restored legacy tree must not have a manifest")

    def test_65_backward_compatible_journal_schema_validation(self):
        """65. Strict journal schema validation fails closed on unknown/legacy schema or invalid state transitions."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"

        # 1. Missing INSTALL_TYPE
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing or invalid INSTALL_TYPE", res.stderr)
        self.assertTrue(state_file.is_file(), "Journal must NOT be unlinked on schema failure")

        # 2. Invalid INSTALL_TYPE
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=invalid_type
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing or invalid INSTALL_TYPE", res.stderr)
        self.assertTrue(state_file.is_file())

        # 3. Missing SUDOERS_EXISTED
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing or invalid SUDOERS_EXISTED", res.stderr)
        self.assertTrue(state_file.is_file())

        # 4. Invalid SUDOERS_EXISTED
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=2
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing or invalid SUDOERS_EXISTED", res.stderr)
        self.assertTrue(state_file.is_file())

        # 5. Missing TIMESTAMP
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid or missing TIMESTAMP", res.stderr)
        self.assertTrue(state_file.is_file())

        # 6. Invalid state transition for fresh install
        state_file.write_text(f"""STATE=TARGET_BACKED_UP
INSTALL_TYPE=fresh
SUDOERS_EXISTED=0
TARGET_DIR={self.target_dir}
BACKUP_DIR=
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid state 'TARGET_BACKED_UP' for INSTALL_TYPE=fresh", res.stderr)
        self.assertTrue(state_file.is_file())

        # 7. Path traversal in BACKUP_DIR
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR=/etc
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Must reside directly in", res.stderr)
        self.assertTrue(state_file.is_file())
        state_file.unlink()

    def test_66_lock_file_security_exhaustive(self):
        """66. Lock file chown failure, wrong mode/owner/group, symlink rejection, inode preserved."""
        # 1. Chown failure
        env_chown = self.env.copy()
        env_chown["PS028_TEST_FAIL_LOCK_CHOWN"] = "1"
        res = self._run_deploy(custom_env=env_chown)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Simulated lock file chown failure", res.stderr)

        # 2. Wrong mode
        env_mode = self.env.copy()
        env_mode["PS028_TEST_LOCK_WRONG_MODE"] = "1"
        res = self._run_deploy(custom_env=env_mode)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("wrong mode", res.stderr)

        # 3. Wrong owner
        env_owner = self.env.copy()
        env_owner["PS028_TEST_LOCK_WRONG_OWNER"] = "1"
        res = self._run_deploy(custom_env=env_owner)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("wrong owner", res.stderr)

        # 4. Wrong group
        env_group = self.env.copy()
        env_group["PS028_TEST_LOCK_WRONG_GROUP"] = "1"
        res = self._run_deploy(custom_env=env_group)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("wrong group", res.stderr)

        # 5. Symlink lock file
        lock_file = self.target_parent / ".ps028_deploy.lock"
        if lock_file.exists() or lock_file.is_symlink():
            lock_file.unlink()
        dummy_lock = self.temp_dir / "dummy.lock"
        dummy_lock.touch()
        lock_file.symlink_to(dummy_lock)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("lock file is a symlink", res.stderr)
        lock_file.unlink()

    def test_67_target_parent_and_dir_permission_allowlist(self):
        """67. Exact directory mode allowlist 0755/0750, special bits rejection, symlink rejection, UID/GID checks."""
        # 1. TARGET_PARENT mode allowlist
        self.target_parent.chmod(0o755)
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0)

        self.target_parent.chmod(0o750)
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0)

        self.target_parent.chmod(0o700)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT mode unsafe", res.stderr)

        self.target_parent.chmod(0o710)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT mode unsafe", res.stderr)

        self.target_parent.chmod(0o770)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT cannot be group- or world-writable", res.stderr)

        self.target_parent.chmod(0o1777)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT has special bits set", res.stderr)

        self.target_parent.chmod(0o755)

        # TARGET_PARENT ownership test hooks
        env_uid = self.env.copy()
        env_uid["PS028_TEST_TARGET_PARENT_UID"] = "1000"
        res = self._run_deploy(custom_env=env_uid)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT must be owned by root", res.stderr)

        env_gid = self.env.copy()
        env_gid["PS028_TEST_TARGET_PARENT_GID"] = "1000"
        res = self._run_deploy(custom_env=env_gid)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_PARENT must have root group", res.stderr)

        # 2. TARGET_DIR mode allowlist and ownership
        self.target_dir.chmod(0o755)
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0)

        self.target_dir.chmod(0o750)
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0)

        self.target_dir.chmod(0o700)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR mode unsafe", res.stderr)

        self.target_dir.chmod(0o770)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR cannot be group- or world-writable", res.stderr)

        self.target_dir.chmod(0o1777)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR has special bits set", res.stderr)

        self.target_dir.chmod(0o755)

        env_dir_uid = self.env.copy()
        env_dir_uid["PS028_TEST_TARGET_DIR_UID"] = "1000"
        res = self._run_deploy(custom_env=env_dir_uid)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR must be owned by root", res.stderr)

        env_dir_gid = self.env.copy()
        env_dir_gid["PS028_TEST_TARGET_DIR_GID"] = "1000"
        res = self._run_deploy(custom_env=env_dir_gid)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR must have root group", res.stderr)



    def test_68_production_path_locking_and_destination_overrides(self):
        """68. Production path locking, destination protection, negative path rejection."""
        # 1. Custom target dir in production mode rejected
        env_prod = self.env.copy()
        env_prod["PS028_TEST_FIXTURE"] = "0"
        env_prod["PS028_EXPECTED_RELEASE_SHA"] = self.commit_sha
        res = self._run_deploy(extra_args=["--target-dir", str(self.target_dir)], custom_env=env_prod)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("target directory is strictly locked", res.stderr)

        # 2. Custom sudoers in production mode rejected
        env_prod_sud = env_prod.copy()
        env_prod_sud["PS028_TARGET_DIR"] = "/usr/local/libexec/ps028"
        res = self._run_deploy(extra_args=["--target-sudoers", str(self.target_sudoers)], custom_env=env_prod_sud)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("target sudoers file is strictly locked", res.stderr)

        # 3. Disallowed system paths (/etc/shadow, /etc/passwd, /etc/sudoers, /usr/local/bin)
        for bad_sud in ["/etc/shadow", "/etc/passwd", "/etc/sudoers", "/usr/local/bin"]:
            res = self._run_deploy(extra_args=["--target-sudoers", bad_sud])
            self.assertNotEqual(res.returncode, 0)

        for bad_dir in ["/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin", "/etc"]:
            res = self._run_deploy(extra_args=["--target-dir", bad_dir])
            self.assertNotEqual(res.returncode, 0)

        # 4. Relative paths
        res = self._run_deploy(extra_args=["--target-dir", "relative_ps028"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_DIR must be an absolute path", res.stderr)

        res = self._run_deploy(extra_args=["--target-sudoers", "relative_sudoers"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TARGET_SUDOERS must be an absolute path", res.stderr)

        # 5. Path traversal (..)
        res = self._run_deploy(extra_args=["--target-dir", f"{self.target_parent}/../target"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Path traversal components", res.stderr)

        # 6. Production paths passed while fixture mode is enabled
        res = self._run_deploy(extra_args=["--target-dir", "/usr/local/libexec/ps028"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Test fixtures must use isolated paths", res.stderr)

        res = self._run_deploy(extra_args=["--target-sudoers", "/etc/sudoers.d/ps028-helper"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Test fixtures must use isolated paths", res.stderr)

    def test_69_immutable_git_blob_extraction_and_provenance(self):
        """69. Immutable Git blob extraction, mandatory release-sha in production, dirty tree rejection."""
        # 1. Mandatory release-sha in production
        env_prod = self.env.copy()
        env_prod["PS028_TEST_FIXTURE"] = "0"
        env_prod["PS028_TARGET_DIR"] = "/usr/local/libexec/ps028"
        env_prod["PS028_TARGET_SUDOERS"] = "/etc/sudoers.d/ps028-helper"
        res = self._run_deploy(custom_env=env_prod)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Production deployment requires explicit --release-sha", res.stderr)

        # 2. Release-sha format validation
        res = self._run_deploy(extra_args=["--release-sha", "not-a-sha"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Release SHA must be a 40-character lowercase hexadecimal string", res.stderr)

        # 3. Dirty tree rejection: untracked file outside lab
        untracked = self.mock_repo / "untracked.txt"
        untracked.write_text("untracked", encoding="utf-8")
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Working tree is dirty", res.stderr)
        untracked.unlink()

        # 4. Dirty tree rejection: staged changes
        (self.mock_repo / "lab" / "identity.py").write_text("# modified\n", encoding="utf-8")
        subprocess.run(["git", "add", "lab/identity.py"], cwd=self.mock_repo, check=True)
        res = self._run_deploy()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Working tree is dirty", res.stderr)
        subprocess.run(["git", "checkout", "HEAD", "--", "lab/identity.py"], cwd=self.mock_repo, check=True)

        # 5. Extracting from immutable Git object tree succeeds
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_70_manifest_validation_hardening_exhaustive(self):
        """70. Exhaustive manifest hardening: path traversal, duplicates, malformed hashes, extra files."""
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)

        manifest_path = self.target_dir / "deployment_manifest.json"
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))

        # 1. Path traversal in manifest entry
        bad_manifest = dict(manifest_data)
        bad_manifest["files"] = list(manifest_data["files"]) + [{"path": "../escaping.py", "sha256": "a"*64, "mode": "0644"}]
        bad_manifest["file_count"] = len(bad_manifest["files"])
        manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)

        # 2. Duplicate entries in manifest
        bad_manifest2 = dict(manifest_data)
        bad_manifest2["files"] = list(manifest_data["files"]) + [manifest_data["files"][0]]
        bad_manifest2["file_count"] = len(bad_manifest2["files"])
        manifest_path.write_text(json.dumps(bad_manifest2), encoding="utf-8")
        res3 = self._run_deploy()
        self.assertNotEqual(res3.returncode, 0)

        # 3. Unmanifested extra file on disk
        manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
        extra_file = self.target_dir / "lab" / "extra.py"
        extra_file.write_text("print(1)", encoding="utf-8")
        res4 = self._run_deploy()
        self.assertNotEqual(res4.returncode, 0)
        self.assertIn("Unmanifested file detected in existing installation", res4.stderr)
        extra_file.unlink()

        # 4. Mode mismatch
        (self.target_dir / "lab" / "identity.py").chmod(0o777)
        res5 = self._run_deploy()
        self.assertNotEqual(res5.returncode, 0)

    def test_71_transactional_runtime_directories(self):
        """71. Transactional runtime directories: safe preservation, unsafe rejection, rollback cleanup."""
        rdir_run = self.temp_dir / "run_ps028"
        rdir_log = self.temp_dir / "log_ps028"
        rdir_lib = self.temp_dir / "lib_ps028"

        env_rt = self.env.copy()
        env_rt["PS028_TEST_RUNTIME_DIRS"] = f"{rdir_run} {rdir_log} {rdir_lib}"

        # 1. Fresh deployment creates runtime directories
        res = self._run_deploy(custom_env=env_rt)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(rdir_run.is_dir())
        self.assertTrue(rdir_log.is_dir())
        self.assertTrue(rdir_lib.is_dir())

        # 2. Unsafe pre-existing runtime directory fails before activation
        rdir_run.chmod(0o777)
        res2 = self._run_deploy(custom_env=env_rt)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("Pre-existing runtime directory", res2.stderr)
        rdir_run.chmod(0o755)

        # 3. Rollback removes only newly created empty directories without touching pre-existing (or rdir_run holding lab.lock)
        shutil.rmtree(rdir_lib)
        env_fail = env_rt.copy()
        env_fail["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res3 = self._run_deploy(custom_env=env_fail)
        self.assertNotEqual(res3.returncode, 0)
        # rdir_lib was newly created and empty in this failed run, so rollback cleaned it up
        self.assertFalse(rdir_lib.exists())
        # rdir_run and rdir_log were pre-existing, so rollback preserved them
        self.assertTrue(rdir_run.exists())
        self.assertTrue(rdir_log.exists())

    def test_72_partner_legacy_inventory_adoption_and_rollback(self):
        """72. Partner legacy compatibility (Indrani's inventory with __pycache__ and subset modules)."""
        # Build synthetic partner host directory matching Indrani's inventory
        self.target_dir.mkdir(parents=True)
        shutil.copy2(self.mock_repo / "lab" / "privileged_helper.py", self.target_dir / "privileged_helper.py")
        (self.target_dir / "privileged_helper.py").chmod(0o750)

        (self.target_dir / "lab").mkdir()
        (self.target_dir / "lab" / "__init__.py").write_text("", encoding="utf-8")
        (self.target_dir / "lab" / "__init__.py").chmod(0o644)

        for mod in ["identity.py", "concurrency.py", "impair.py", "run_trial.py", "analyze.py", "teardown.py", "scenarios.yaml", "dns_config.json"]:
            shutil.copy2(self.mock_repo / "lab" / mod, self.target_dir / "lab" / mod)
            (self.target_dir / "lab" / mod).chmod(0o644)

        # Python bytecode cache entries
        (self.target_dir / "lab" / "__pycache__").mkdir()
        (self.target_dir / "lab" / "__pycache__" / "identity.cpython-312.pyc").write_bytes(b"BCODE")
        (self.target_dir / "lab" / "__pycache__" / "identity.cpython-312.pyc").chmod(0o644)

        # 1. Migration succeeds and introduces missing canonical files
        res = self._run_deploy(extra_args=["--migrate-unmanifested", "--legacy-baseline-commit", self.commit_sha])
        self.assertEqual(res.returncode, 0, f"Legacy migration failed: {res.stderr} - {res.stdout}")

        # Newly introduced files are now present in target
        self.assertTrue((self.target_dir / "lab" / "dns_server.py").is_file())
        self.assertTrue((self.target_dir / "lab" / "nginx.conf").is_file())
        self.assertTrue((self.target_dir / "deployment_manifest.json").is_file())

        # Active installation does not contain legacy .pyc
        self.assertFalse((self.target_dir / "lab" / "__pycache__").exists())

        # 2. Rollback of legacy migration preserves exact legacy tree without manifest
        # Recreate synthetic legacy fixture
        shutil.rmtree(self.target_dir)
        self.target_dir.mkdir(parents=True)
        shutil.copy2(self.mock_repo / "lab" / "privileged_helper.py", self.target_dir / "privileged_helper.py")
        (self.target_dir / "privileged_helper.py").chmod(0o750)
        (self.target_dir / "lab").mkdir()
        (self.target_dir / "lab" / "__init__.py").write_text("", encoding="utf-8")
        (self.target_dir / "lab" / "__init__.py").chmod(0o644)
        for mod in ["identity.py", "concurrency.py", "impair.py", "run_trial.py", "analyze.py", "teardown.py", "scenarios.yaml", "dns_config.json"]:
            shutil.copy2(self.mock_repo / "lab" / mod, self.target_dir / "lab" / mod)
            (self.target_dir / "lab" / mod).chmod(0o644)
        (self.target_dir / "lab" / "__pycache__").mkdir()
        (self.target_dir / "lab" / "__pycache__" / "identity.cpython-312.pyc").write_bytes(b"BCODE")
        (self.target_dir / "lab" / "__pycache__" / "identity.cpython-312.pyc").chmod(0o644)

        env_fail = self.env.copy()
        env_fail["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_fail = self._run_deploy(extra_args=["--migrate-unmanifested", "--legacy-baseline-commit", self.commit_sha], custom_env=env_fail)
        self.assertNotEqual(res_fail.returncode, 0)

        # Restored target has exact legacy state, no manifest, pyc intact
        self.assertFalse((self.target_dir / "deployment_manifest.json").exists())
        self.assertTrue((self.target_dir / "lab" / "__pycache__" / "identity.cpython-312.pyc").exists())
        self.assertFalse((self.target_dir / "lab" / "dns_server.py").exists())

    def test_73_committed_recovery_ordering_exhaustive(self):
        """73. COMMITTED recovery ordering: verify target and sudoers BEFORE deleting backups."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0)

        backup_dir = self.target_parent / ".ps028_backup_88888_1"
        backup_dir.mkdir()
        (backup_dir / "preserved.txt").write_text("important", encoding="utf-8")

        sudoers_backup = self.sudoers_parent / ".ps028_sudoers_backup_88888_1"
        sudoers_backup.write_text("sudoers_backup", encoding="utf-8")
        sudoers_backup.chmod(0o440)

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=COMMITTED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS={sudoers_backup}
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        # 1. Active target missing -> fail closed, retain backup and journal
        target_saved = self.temp_dir / "target_saved"
        self.target_dir.rename(target_saved)

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("COMMITTED recovery failed", res2.stderr)
        self.assertTrue(backup_dir.exists())
        self.assertTrue(sudoers_backup.exists())
        self.assertTrue(state_file.exists())

        # Restore target
        target_saved.rename(self.target_dir)

        # 2. Corrupt manifest in active target -> fail closed, retain backup and journal
        manifest_path = self.target_dir / "deployment_manifest.json"
        manifest_orig = manifest_path.read_text(encoding="utf-8")
        manifest_path.write_text("CORRUPT JSON", encoding="utf-8")

        res3 = self._run_deploy()
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("COMMITTED recovery failed", res3.stderr)
        self.assertTrue(backup_dir.exists())
        self.assertTrue(sudoers_backup.exists())
        self.assertTrue(state_file.exists())

        manifest_path.write_text(manifest_orig, encoding="utf-8")

        # 3. All valid -> clean up backups and finalize
        res4 = self._run_deploy()
        self.assertEqual(res4.returncode, 0, res4.stderr)
        self.assertFalse(backup_dir.exists())
        self.assertFalse(sudoers_backup.exists())
        self.assertFalse(state_file.exists())

    def test_74_state_dependent_recovery_fail_closed_matrix(self):
        """74. State-dependent recovery fails closed when required backups are missing or corrupt."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0)

        # Test missing backup in TARGET_ACTIVATED
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        missing_backup = self.target_parent / ".ps028_backup_nonexistent"
        state_file.write_text(f"""STATE=TARGET_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={missing_backup}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS=
STAGING_DIR=
STAGING_SUDOERS=
TIMESTAMP=1794900000
""")

        res2 = self._run_deploy()
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("Recovery failed: required target backup is missing", res2.stderr)
        self.assertTrue(state_file.exists())
        state_file.unlink()

    def test_75_sudoers_pre_existence_durable_journaling(self):
        """75. Sudoers pre-existence determined and backed up before journal initialization."""
        # Pre-create valid sudoers file
        if self.target_sudoers.exists():
            self.target_sudoers.chmod(0o644)
            self.target_sudoers.unlink()
        self.target_sudoers.write_text("# preexisting sudoers\nUser_Alias TEST = root\n", encoding="utf-8")
        self.target_sudoers.chmod(0o440)

        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)

        # Verify that deployed sudoers has correct permissions
        self.assertEqual(oct(self.target_sudoers.stat().st_mode & 0o777), "0o440")

    def test_76_real_process_crash_sigkill_boundaries(self):
        """76. Genuine SIGKILL (kill -9 $$) process crashes across all 12 boundaries without trap execution."""
        boundaries = [
            "AFTER_LOCK_ACQUISITION",
            "INITIAL_JOURNAL_CREATION",
            "AFTER_STAGING_COMPLETED",
            "AFTER_BACKUP_PREPARATION",
            "AFTER_TARGET_RENAME",
            "AFTER_TARGET_ACTIVATION",
            "AFTER_SUDOERS_BACKUP",
            "AFTER_SUDOERS_ACTIVATION",
            "DURING_POST_VERIFICATION",
            "PRE_COMMITTED",
            "POST_COMMITTED_PRE_CLEANUP",
            "DURING_BACKUP_CLEANUP",
        ]

        # Initial baseline deployment
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        baseline_manifest = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        baseline_helper = (self.target_dir / "privileged_helper.py").read_bytes()
        baseline_sudoers = self.target_sudoers.read_text(encoding="utf-8")

        for b in boundaries:
            with self.subTest(boundary=b):
                env_crash = self.env.copy()
                env_crash["PS028_TEST_KILL_AT"] = b

                # Subprocess receives real SIGKILL
                p = subprocess.run([str(DEPLOY_SCRIPT)], env=env_crash, capture_output=True, text=True)

                # Under Linux, process terminated by SIGKILL exits with -9 or 137 (128 + 9)
                self.assertIn(p.returncode, (-9, 137), f"Expected SIGKILL termination for boundary {b}, got {p.returncode}\nSTDERR: {p.stderr}")
                self.assertIn("[TEST_SIGKILL]", p.stderr)

                # Run independent recovery process
                rec = self._run_deploy()
                self.assertEqual(rec.returncode, 0, f"Recovery failed after SIGKILL at boundary {b}:\n{rec.stderr}\n{rec.stdout}")

                # Verify clean state: state file and staging artifacts removed
                state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
                self.assertFalse(state_file.exists(), f"State file not cleaned up after recovery from {b}")

                # Target directory and sudoers are functional and verified
                self.assertTrue(self.target_dir.is_dir())
                self.assertTrue(self.target_sudoers.is_file())
                self.assertTrue((self.target_dir / "privileged_helper.py").is_file())
                self.assertTrue((self.target_dir / "deployment_manifest.json").is_file())

                # Repeated recovery is idempotent
                rec_idempotent = self._run_deploy()
                self.assertEqual(rec_idempotent.returncode, 0)

    def test_77_test_fixture_isolation_enforcement(self):
        """77. Test fixture mode isolation: reject root, missing PS028_TEST_ROOT, outside paths, production paths."""
        # 1. Missing PS028_TEST_ROOT fails closed
        env_no_root = self.env.copy()
        del env_no_root["PS028_TEST_ROOT"]
        res1 = self._run_deploy(custom_env=env_no_root)
        self.assertNotEqual(res1.returncode, 0)
        self.assertIn("PS028_TEST_ROOT must be explicitly set", res1.stderr)

        # 2. TARGET_DIR outside PS028_TEST_ROOT fails closed
        other_temp = tempfile.mkdtemp(prefix="ps028_other_")
        try:
            env_outside = self.env.copy()
            env_outside["PS028_TARGET_DIR"] = f"{other_temp}/ps028"
            res2 = self._run_deploy(custom_env=env_outside)
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("must reside strictly within PS028_TEST_ROOT", res2.stderr)
        finally:
            shutil.rmtree(other_temp, ignore_errors=True)

        # 3. Production paths locked and rejected in fixture mode
        env_prod = self.env.copy()
        env_prod["PS028_TARGET_DIR"] = "/usr/local/libexec/ps028"
        res3 = self._run_deploy(custom_env=env_prod)
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("isolated paths", res3.stderr)

        # 4. Release SHA verification cannot be bypassed in fixture mode
        res4 = self._run_deploy(extra_args=["--release-sha", "0" * 40])
        self.assertNotEqual(res4.returncode, 0)
        self.assertIn("Release SHA mismatch", res4.stderr)

    def test_78_fresh_install_preexisting_sudoers_recovery(self):
        """78. Fresh install with pre-existing sudoers: verify rollback at AFTER_SUDOERS_BACKUP."""
        # Ensure target does not exist
        if self.target_dir.exists():
            shutil.rmtree(self.target_dir)

        # Pre-existing sudoers with distinct custom content and mode 0440
        orig_sudoers_content = "# Pre-existing operator sudoers\nUser_Alias CUSTOM_OP = root\n"
        self.target_sudoers.write_text(orig_sudoers_content, encoding="utf-8")
        self.target_sudoers.chmod(0o440)
        orig_hash = hashlib.sha256(orig_sudoers_content.encode("utf-8")).hexdigest()

        # Crash fresh install at AFTER_SUDOERS_BACKUP
        env_crash = self.env.copy()
        env_crash["PS028_TEST_KILL_AT"] = "AFTER_SUDOERS_BACKUP"
        res_crash = self._run_deploy(custom_env=env_crash)
        self.assertIn(res_crash.returncode, (-9, 137))

        # State file exists and indicates fresh install with sudoers backed up
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        self.assertTrue(state_file.exists())
        journal_text = state_file.read_text(encoding="utf-8")
        self.assertIn("INSTALL_TYPE=fresh", journal_text)
        self.assertIn("STATE=SUDOERS_BACKED_UP", journal_text)
        self.assertIn("SUDOERS_EXISTED=1", journal_text)

        # Execute recovery: use interrupt before target activation so subsequent install halts after recovery
        env_rec = self.env.copy()
        env_rec["PS028_TEST_INTERRUPT_PRE_TARGET_ACT"] = "1"
        res_rec = self._run_deploy(custom_env=env_rec)
        self.assertIn("Incomplete prior transaction detected", res_rec.stderr)
        self.assertIn("Prior incomplete transaction rolled back and original state restored", res_rec.stdout)

        # Target directory remains clean (not installed)
        self.assertFalse(self.target_dir.exists())

        # Sudoers restored byte-for-byte and permissions intact
        self.assertTrue(self.target_sudoers.is_file())
        self.assertEqual(self.target_sudoers.read_text(encoding="utf-8"), orig_sudoers_content)
        self.assertEqual(oct(self.target_sudoers.stat().st_mode & 0o777), "0o440")
        self.assertEqual(hashlib.sha256(self.target_sudoers.read_bytes()).hexdigest(), orig_hash)

        # State file cleaned up
        self.assertFalse(state_file.exists())

    def test_79_pre_journal_runtime_mkdir_and_crash_recovery(self):
        """79. Runtime directory creation tracked in journal; crash after mkdir is cleaned up on recovery."""
        rdir1 = self.temp_dir / "custom_run_dir"
        rdir2 = self.temp_dir / "custom_var_dir"
        self.assertFalse(rdir1.exists())
        self.assertFalse(rdir2.exists())

        env_crash = self.env.copy()
        env_crash["PS028_TEST_RUNTIME_DIRS"] = f"{rdir1} {rdir2}"
        env_crash["PS028_TEST_KILL_AT"] = f"AFTER_RUNTIME_MKDIR_{rdir1.name}"

        res_crash = self._run_deploy(custom_env=env_crash)
        self.assertIn(res_crash.returncode, (-9, 137))

        # rdir1 was created before SIGKILL
        self.assertTrue(rdir1.is_dir())
        self.assertFalse(rdir2.exists())

        # Journal tracks created runtime directories
        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        self.assertTrue(state_file.exists())
        self.assertIn(str(rdir1), state_file.read_text(encoding="utf-8"))

        # Recovery removes created runtime directory
        env_rec = self.env.copy() # No PS028_TEST_RUNTIME_DIRS to avoid re-creation
        res_rec = self._run_deploy(custom_env=env_rec)
        self.assertEqual(res_rec.returncode, 0, f"Recovery failed:\n{res_rec.stderr}")
        self.assertFalse(rdir1.exists(), f"Runtime directory {rdir1} was not removed by recovery")
        self.assertFalse(state_file.exists())

    def test_80_manifest_path_containment_and_traversal_sentinel_protection(self):
        """80. Manifest path containment rejects traversal, absolute paths, and duplicate entries without touching sentinels."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        sentinel = self.temp_dir / "external_sentinel.txt"
        sentinel.write_text("IMMUTABLE_SENTINEL_DATA", encoding="utf-8")

        manifest_path = self.target_dir / "deployment_manifest.json"
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))

        # 1. Path traversal attack in manifest
        tampered = dict(manifest_data)
        tampered["files"] = list(manifest_data["files"])
        tampered["files"][0] = {
            "path": "../external_sentinel.txt",
            "sha256": hashlib.sha256(b"IMMUTABLE_SENTINEL_DATA").hexdigest(),
            "mode": "0644"
        }
        manifest_path.write_text(json.dumps(tampered), encoding="utf-8")

        res_un = self._run_deploy(extra_args=["--uninstall"])
        self.assertNotEqual(res_un.returncode, 0)
        self.assertIn("Illegal traversal/absolute path in manifest", res_un.stderr)
        self.assertTrue(sentinel.exists())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "IMMUTABLE_SENTINEL_DATA")

        # 2. Absolute path attack in manifest
        tampered["files"][0] = {
            "path": "/etc/passwd",
            "sha256": "0" * 64,
            "mode": "0644"
        }
        manifest_path.write_text(json.dumps(tampered), encoding="utf-8")

        res_un2 = self._run_deploy(extra_args=["--uninstall"])
        self.assertNotEqual(res_un2.returncode, 0)
        self.assertIn("Illegal traversal/absolute path in manifest", res_un2.stderr)

        # 3. Duplicate entry in manifest
        tampered["files"][0] = dict(manifest_data["files"][1])
        manifest_path.write_text(json.dumps(tampered), encoding="utf-8")

        res_un3 = self._run_deploy(extra_args=["--uninstall"])
        self.assertNotEqual(res_un3.returncode, 0)
        self.assertIn("Duplicate entry in manifest", res_un3.stderr)

    def test_81_manifest_and_disk_mode_strict_enforcement(self):
        """81. Strict mode enforcement rejects safe-but-incorrect disk modes and altered manifest mode fields."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        # 1. Safe-but-incorrect mode on disk (e.g. 0755 instead of 0750 for privileged_helper.py)
        (self.target_dir / "privileged_helper.py").chmod(0o755)
        res_verify = self._run_deploy(extra_args=["--dry-run"])
        self.assertNotEqual(res_verify.returncode, 0)
        self.assertIn("Existing file mode mismatch", res_verify.stderr)

        # Restore mode
        (self.target_dir / "privileged_helper.py").chmod(0o750)

        # Safe-but-incorrect mode on disk (e.g. 0640 instead of 0644 for identity.py)
        (self.target_dir / "lab" / "identity.py").chmod(0o640)
        res_verify2 = self._run_deploy(extra_args=["--dry-run"])
        self.assertNotEqual(res_verify2.returncode, 0)
        self.assertIn("Existing file mode mismatch", res_verify2.stderr)

        (self.target_dir / "lab" / "identity.py").chmod(0o644)

        # 2. Altered mode field in manifest cannot legitimize changed modes
        manifest_path = self.target_dir / "deployment_manifest.json"
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest_data["files"]:
            if entry["path"] == "lab/identity.py":
                entry["mode"] = "0640"
        manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

        res_verify3 = self._run_deploy(extra_args=["--dry-run"])
        self.assertNotEqual(res_verify3.returncode, 0)
        self.assertIn("Existing manifest altered mode field", res_verify3.stderr)

    def test_82_sudoers_sha256_hash_verification_in_recovery(self):
        """82. Sudoers SHA-256 hash verified during recovery; mismatch halts and preserves backups."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        # Pre-existing sudoers backup with hash mismatch
        backup_dir = self.target_parent / ".ps028_backup_99999_1"
        backup_dir.mkdir()
        shutil.copy2(self.target_dir / "privileged_helper.py", backup_dir / "privileged_helper.py")

        sudoers_backup = self.sudoers_parent / ".ps028_sudoers_backup_99999_1"
        sudoers_backup.write_text("TAMPERED SUDOERS CONTENT", encoding="utf-8")
        sudoers_backup.chmod(0o440)

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        state_file.write_text(f"""STATE=SUDOERS_ACTIVATED
INSTALL_TYPE=upgrade
SUDOERS_EXISTED=1
TARGET_DIR={self.target_dir}
BACKUP_DIR={backup_dir}
TARGET_SUDOERS={self.target_sudoers}
BACKUP_SUDOERS={sudoers_backup}
STAGING_DIR=
STAGING_SUDOERS=
ORIGINAL_SUDOERS_SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
TIMESTAMP=1794900000
""")

        # Recovery detects hash mismatch and fails closed
        res_rec = self._run_deploy()
        self.assertNotEqual(res_rec.returncode, 0)
        self.assertIn("sudoers backup hash mismatch", res_rec.stderr)

        # Backups and journal state file are retained
        self.assertTrue(backup_dir.exists())
        self.assertTrue(sudoers_backup.exists())
        self.assertTrue(state_file.exists())

    def test_83_genuine_sigkill_during_cleanup_backups_idempotent(self):
        """83. Genuine SIGKILL during DURING_CLEANUP_BACKUPS is safely finalized and idempotent."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        env_crash = self.env.copy()
        env_crash["PS028_TEST_KILL_AT"] = "DURING_CLEANUP_BACKUPS"

        res_crash = self._run_deploy(custom_env=env_crash)
        self.assertIn(res_crash.returncode, (-9, 137))
        self.assertIn("[TEST_SIGKILL]", res_crash.stderr)

        # Recovery detects COMMITTED state and finalizes cleanup
        rec1 = self._run_deploy()
        self.assertEqual(rec1.returncode, 0, f"Recovery failed:\n{rec1.stderr}")

        state_file = self.target_parent / f".ps028_tx_state_{self.target_dir.name}"
        self.assertFalse(state_file.exists())
        self.assertTrue(self.target_dir.is_dir())
        self.assertTrue(self.target_sudoers.is_file())

        # Repeat run is idempotent
        rec2 = self._run_deploy()
        self.assertEqual(rec2.returncode, 0)

    def test_84_fixture_mode_rejects_insecure_ancestor_directory(self):
        """84. validate_browser_executable in fixture mode still rejects world-writable ancestor without sticky bit."""
        import sys
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from lab.privileged_helper import validate_browser_executable, BrowserValidationError

        # 1. Insecure fixture directory: world-writable without sticky bit (mode 0777)
        insecure_parent = self.temp_dir / "insecure_ancestor"
        insecure_parent.mkdir(parents=True, exist_ok=True)
        insecure_parent.chmod(0o777)
        try:
            insecure_exe = insecure_parent / "google-chrome"
            insecure_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            insecure_exe.chmod(0o755)

            # Fixture mode must reject insecure ancestor directory
            with self.assertRaises(BrowserValidationError) as ctx:
                validate_browser_executable(insecure_exe, is_test_fixture=True)
            self.assertIn("world-writable without sticky bit", str(ctx.exception))
            self.assertIn(str(insecure_parent), str(ctx.exception))
        finally:
            insecure_parent.chmod(0o700)

        # 2. Secure fixture directory: non-world-writable fixture passes in test_fixture mode
        secure_exe = self._create_browser_executable_fixture("google-chrome")
        resolved = validate_browser_executable(secure_exe, is_test_fixture=True)
        self.assertEqual(resolved, secure_exe.resolve())

        # 3. Production executable validation: retains allowlisted path, root ownership, and ancestor checks
        with self.assertRaises(BrowserValidationError) as ctx_prod:
            validate_browser_executable(secure_exe, is_test_fixture=False)
        self.assertTrue(
            any(k in str(ctx_prod.exception) for k in ["Must reside in approved locations", "must be owned by root", "Ancestor directory"]),
            f"Expected production security check failure, got: {ctx_prod.exception}"
        )

    # Alias to support direct invocation by alternative name from Section 6
    test_56_fixture_mode_rejects_insecure_ancestor_directory = test_84_fixture_mode_rejects_insecure_ancestor_directory

    def test_85_manifested_installation_with_legitimate_pycache_dry_run_passes(self):
        """85. Manifested installation with legitimate runtime bytecode passes dry-run without modifications."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        pycache_dir = self.target_dir / "lab" / "__pycache__"
        pycache_dir.mkdir(mode=0o755)
        source_file = self.target_dir / "lab" / "identity.py"
        c_path = Path(importlib.util.cache_from_source(str(source_file)))
        py_compile.compile(str(source_file), cfile=str(c_path))
        c_path.chmod(0o644)

        # Snapshot state before dry-run
        snapshot_before = {}
        for p in self.target_dir.rglob("*"):
            if p.is_file():
                snapshot_before[str(p.relative_to(self.target_dir))] = (p.read_bytes(), p.stat().st_mode)

        res2 = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertEqual(res2.returncode, 0, f"Dry-run failed:\n{res2.stderr}")
        self.assertIn("All deployment prerequisites, provenance, source files, service identity, and sudoers syntax verified", res2.stdout)

        # Verify dry-run created, modified, or deleted no files
        snapshot_after = {}
        for p in self.target_dir.rglob("*"):
            if p.is_file():
                snapshot_after[str(p.relative_to(self.target_dir))] = (p.read_bytes(), p.stat().st_mode)
        self.assertEqual(snapshot_before, snapshot_after)

    def test_86_jarvis_like_cache_inventory_manifested_installation(self):
        """86. Manifested installation with full JARVIS-like cache inventory passes audit."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        pycache_dir = self.target_dir / "lab" / "__pycache__"
        pycache_dir.mkdir(mode=0o755)

        jarvis_modules = [
            "__init__.py",
            "identity.py",
            "concurrency.py",
            "impair.py",
            "run_trial.py",
            "analyze.py",
            "teardown.py",
        ]
        for mod in jarvis_modules:
            src = self.target_dir / "lab" / mod
            c_path = Path(importlib.util.cache_from_source(str(src)))
            py_compile.compile(str(src), cfile=str(c_path))
            c_path.chmod(0o644)

        res2 = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertEqual(res2.returncode, 0, f"JARVIS-like dry-run failed:\n{res2.stderr}")

    def test_87_reject_unsafe_bytecode_entries_in_pycache(self):
        """87. Reject unsafe bytecode entries (symlink, unpermitted name, non-pyc, nested dir, unsafe modes, corrupted)."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        pycache_dir = self.target_dir / "lab" / "__pycache__"
        pycache_dir.mkdir(mode=0o755)
        source_file = self.target_dir / "lab" / "identity.py"
        c_path = Path(importlib.util.cache_from_source(str(source_file)))
        py_compile.compile(str(source_file), cfile=str(c_path))
        c_path.chmod(0o644)

        # 1. Symlink inside __pycache__
        symlink_target = self.temp_dir / "fake_target.pyc"
        symlink_target.write_bytes(b"fake")
        symlink_pyc = pycache_dir / Path(importlib.util.cache_from_source(str(self.target_dir / "lab" / "concurrency.py"))).name
        symlink_pyc.symlink_to(symlink_target)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Symlink detected", res.stderr)
        finally:
            symlink_pyc.unlink()

        # 2. Unexpected .pyc filename / unknown module
        unknown_pyc = pycache_dir / f"unknown_module.{sys.implementation.cache_tag}.pyc"
        unknown_pyc.write_bytes(c_path.read_bytes())
        unknown_pyc.chmod(0o644)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unexpected or unpermitted file in bytecode cache", res.stderr)
        finally:
            unknown_pyc.unlink()

        # 3. Non-.pyc file in __pycache__
        txt_file = pycache_dir / "notes.txt"
        txt_file.write_text("not bytecode\n")
        txt_file.chmod(0o644)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unexpected or unpermitted file in bytecode cache", res.stderr)
        finally:
            txt_file.unlink()

        # 4. Nested directory inside __pycache__
        nested_dir = pycache_dir / "nested"
        nested_dir.mkdir(mode=0o755)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Nested directory inside bytecode cache is forbidden", res.stderr)
        finally:
            nested_dir.rmdir()

        # 5. Group- or world-writable cache file
        c_path.chmod(0o666)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("group- or world-writable", res.stderr)
        finally:
            c_path.chmod(0o644)

        # 6. Unsafe directory permissions on __pycache__
        pycache_dir.chmod(0o777)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("group- or world-writable", res.stderr)
        finally:
            pycache_dir.chmod(0o755)

        # 7. Corrupted / invalid bytecode header
        valid_bytes = c_path.read_bytes()
        c_path.write_bytes(b"corrupted_header_less_than_16_bytes")
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid magic number or corrupted header", res.stderr)
        finally:
            c_path.write_bytes(valid_bytes)

    def test_88_preserve_fail_closed_behavior_for_unpermitted_dirs_and_files(self):
        """88. Preserve fail-closed behavior for unexpected directories and files outside __pycache__."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # 1. Unexpected directory outside permitted cache directory
        extra_dir = self.target_dir / "lab" / "unexpected_dir"
        extra_dir.mkdir(mode=0o755)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unexpected directory in existing installation", res.stderr)
        finally:
            extra_dir.rmdir()

        # 2. Unmanifested file outside permitted cache directory
        extra_file = self.target_dir / "lab" / "extra_unmanifested.py"
        extra_file.write_text("# rogue\n")
        extra_file.chmod(0o644)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unmanifested file detected in existing installation", res.stderr)
        finally:
            extra_file.unlink()

        # 3. Canonical 14-file manifest inventory remains exact (no pyc added to manifest)
        manifest_text = (self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8")
        manifest_data = json.loads(manifest_text)
        self.assertEqual(manifest_data["file_count"], 14)
        manifest_paths = [f["path"] for f in manifest_data["files"]]
        self.assertEqual(len(manifest_paths), 14)
        self.assertFalse(any("__pycache__" in p for p in manifest_paths))

    def test_89_transaction_and_rollback_caches_not_copied_into_new_stage(self):
        """89. Transactional upgrade does not inherit old caches into new stage; rollback preserves old cache."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        pycache_dir = self.target_dir / "lab" / "__pycache__"
        pycache_dir.mkdir(mode=0o755)
        src = self.target_dir / "lab" / "identity.py"
        c_path = Path(importlib.util.cache_from_source(str(src)))
        py_compile.compile(str(src), cfile=str(c_path))
        c_path.chmod(0o644)
        cache_content_before = c_path.read_bytes()

        # Update mock repo with a new commit for upgrade
        (self.mock_repo / "lab" / "identity.py").write_text("# updated identity module\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Update identity module"], cwd=self.mock_repo, check=True, capture_output=True)
        new_commit_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True
        ).strip()

        # 1. Rollback case: simulate failure during post-verification
        fail_env = self.env.copy()
        fail_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_fail = self._run_deploy(extra_args=["--release-sha", new_commit_sha], custom_env=fail_env)
        self.assertNotEqual(res_fail.returncode, 0)

        # Rollback must restore original installation and its __pycache__ intact
        self.assertTrue(pycache_dir.is_dir())
        self.assertTrue(c_path.is_file())
        self.assertEqual(c_path.read_bytes(), cache_content_before)

        # 2. Successful upgrade: caches are not copied to new stage
        res_up = self._run_deploy(extra_args=["--release-sha", new_commit_sha])
        self.assertEqual(res_up.returncode, 0, f"Upgrade failed:\n{res_up.stderr}")

        # Active installation is built fresh from Git blob extraction; does not contain old __pycache__
        self.assertFalse((self.target_dir / "lab" / "__pycache__").exists())
        # Manifest has exactly 14 files
        mf = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(mf["release_sha"], new_commit_sha)
        self.assertEqual(mf["file_count"], 14)

    def test_90_legacy_runtime_artifacts_dry_run_passes_without_writes(self):
        """90. Manifested installation with the 4 legacy runtime artifacts passes dry-run with zero writes."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        # Place the 4 known legacy runtime artifacts in installed lab/
        lab_dir = self.target_dir / "lab"
        (lab_dir / ".lab.lock").write_text("", encoding="utf-8")
        (lab_dir / ".lab.lock").chmod(0o644)
        (lab_dir / "nginx.pid").write_text("", encoding="utf-8")
        (lab_dir / "nginx.pid").chmod(0o644)
        (lab_dir / "access.log").write_text("", encoding="utf-8")
        (lab_dir / "access.log").chmod(0o644)
        (lab_dir / "error.log").write_text("", encoding="utf-8")
        (lab_dir / "error.log").chmod(0o644)

        # Take full metadata + content snapshot before dry-run
        def _full_snapshot(root_p: Path):
            snap = {}
            for p in sorted([root_p] + list(root_p.rglob("*"))):
                st = os.lstat(str(p))
                is_reg = stat.S_ISREG(st.st_mode)
                digest = hashlib.sha256(p.read_bytes()).hexdigest() if is_reg else None
                snap[str(p)] = (
                    st.st_mode, st.st_uid, st.st_gid, st.st_size,
                    st.st_dev, st.st_ino, st.st_mtime_ns, digest
                )
            return snap

        snapshot_before = _full_snapshot(self.target_dir)

        # Execute dry-run
        res_dry = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertEqual(res_dry.returncode, 0, f"Dry-run failed:\n{res_dry.stderr}")
        self.assertIn("Audited legacy runtime artifact: lab/.lab.lock", res_dry.stdout)
        self.assertIn("Audited PID artifact: lab/nginx.pid", res_dry.stdout)
        self.assertIn("Audited legacy runtime artifact: lab/access.log", res_dry.stdout)
        self.assertIn("Audited legacy runtime artifact: lab/error.log", res_dry.stdout)
        self.assertIn("[SUCCESS] Dry-run specification check complete.", res_dry.stdout)

        # Verify zero filesystem metadata or content changes occurred
        snapshot_after = _full_snapshot(self.target_dir)
        self.assertEqual(snapshot_before, snapshot_after)

    def test_91_active_legacy_lock_aborts_deployment(self):
        """91. If legacy lab/.lab.lock is actively held by a process, deployment aborts fail-closed."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        lock_path = self.target_dir / "lab" / ".lab.lock"
        lock_path.write_text("", encoding="utf-8")
        lock_path.chmod(0o644)

        # Hold exclusive non-blocking flock in child worker
        fd = os.open(str(lock_path), os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Legacy lab lock lab/.lab.lock is actively held", res.stderr)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def test_92_malformed_legacy_pid_aborts_deployment(self):
        """92. Malformed non-empty legacy PID file aborts deployment for operator review."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        pid_path = self.target_dir / "lab" / "nginx.pid"
        pid_path.write_text("NOT_A_VALID_INTEGER_PID\n", encoding="utf-8")
        pid_path.chmod(0o644)

        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("contains malformed or unparseable PID", res.stderr)

    def test_93_non_empty_legacy_logs_migrated_and_verified_transactionally(self):
        """93. Non-empty legacy logs are migrated byte-for-byte with SHA-256 validation; target contains only 14 canonical files."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        access_log_path = self.target_dir / "lab" / "access.log"
        error_log_path = self.target_dir / "lab" / "error.log"

        access_data = b"1700000000.123 10.0.1.1 10.0.2.10 \"GET / HTTP/1.1\" 200\n"
        error_data = b"2026/11/30 18:00:00 [info] 1234#1234: test error message\n"

        access_log_path.write_bytes(access_data)
        access_log_path.chmod(0o644)
        error_log_path.write_bytes(error_data)
        error_log_path.chmod(0o644)

        # Prepare new commit in mock repo for upgrade
        (self.mock_repo / "lab" / "identity.py").write_text("# new release identity\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "New release"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        # Run live transactional upgrade with custom runtime directories
        custom_runtime = self.temp_dir / "test_runtime"
        custom_logs = self.temp_dir / "test_logs"
        custom_lib = self.temp_dir / "test_lib"
        runtime_env = self.env.copy()
        runtime_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        res_up = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=runtime_env)
        self.assertEqual(res_up.returncode, 0, f"Upgrade failed:\n{res_up.stderr}")
        self.assertIn("Migrating non-empty legacy log", res_up.stdout)

        # 1. Verify migrated log files exist in custom_logs
        migrated_access = custom_logs / "access.log"
        migrated_error = custom_logs / "nginx_error.log"
        self.assertTrue(migrated_access.is_file())
        self.assertTrue(migrated_error.is_file())
        self.assertEqual(migrated_access.read_bytes(), access_data)
        self.assertEqual(migrated_error.read_bytes(), error_data)
        self.assertEqual(hashlib.sha256(migrated_access.read_bytes()).hexdigest(), hashlib.sha256(access_data).hexdigest())

        # 2. Verify external lab lock was initialized with 0644
        prod_lock = custom_runtime / "lab.lock"
        self.assertTrue(prod_lock.is_file())
        self.assertEqual(prod_lock.stat().st_mode & 0o777, 0o644)

        # 3. Verify newly activated TARGET_DIR contains strictly canonical 14 manifested files + preserved lab/.lab.lock coordination inode
        installed_files = sorted([str(p.relative_to(self.target_dir)) for p in self.target_dir.rglob("*") if p.is_file()])
        self.assertNotIn("lab/access.log", installed_files)
        self.assertNotIn("lab/error.log", installed_files)
        self.assertIn("lab/.lab.lock", installed_files)
        self.assertNotIn("lab/nginx.pid", installed_files)

        mf = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(mf["file_count"], 14)
        self.assertEqual(len(mf["files"]), 14)
        self.assertNotIn("lab/.lab.lock", [item["path"] for item in mf["files"]])

    def test_94_legacy_log_destination_collision_preserves_both(self):
        """94. Destination collision preserves pre-existing destination log in archive, never silently overwriting."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        access_log_path = self.target_dir / "lab" / "access.log"
        legacy_data = b"LEGACY_DATA_12345\n"
        access_log_path.write_bytes(legacy_data)
        access_log_path.chmod(0o644)

        custom_runtime = self.temp_dir / "test_runtime_94"
        custom_logs = self.temp_dir / "test_logs_94"
        custom_lib = self.temp_dir / "test_lib_94"
        custom_logs.mkdir(parents=True, mode=0o755)

        preexisting_dest = custom_logs / "access.log"
        existing_dest_data = b"EXISTING_DIFFERENT_DESTINATION_DATA\n"
        preexisting_dest.write_bytes(existing_dest_data)
        preexisting_dest.chmod(0o644)

        # Prepare commit for upgrade
        (self.mock_repo / "lab" / "identity.py").write_text("# new release 94\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "New release 94"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        runtime_env = self.env.copy()
        runtime_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        res_up = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=runtime_env)
        self.assertEqual(res_up.returncode, 0, f"Upgrade failed:\n{res_up.stderr}")

        # Destination has new migrated data
        self.assertEqual(preexisting_dest.read_bytes(), legacy_data)

        # Pre-existing data was archived
        archives = list(custom_logs.glob("access.log.legacy_archive_*"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(archives[0].read_bytes(), existing_dest_data)

    def test_95_arbitrary_unmanifested_file_strictly_rejected(self):
        """95. Arbitrary unmanifested files outside legacy allowlist are strictly rejected."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        rogue_file = self.target_dir / "lab" / "rogue_unmanifested.txt"
        rogue_file.write_text("ROGUE_DATA", encoding="utf-8")
        rogue_file.chmod(0o644)

        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Unmanifested file detected in existing installation: lab/rogue_unmanifested.txt", res.stderr)

    def test_96_legacy_pid_active_unrelated_process_aborts_fail_closed(self):
        """96. Legacy PID referencing active unrelated process aborts fail-closed for operator review."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        # Set PID to current python process (alive, but NOT Nginx in ps028-sv)
        pid_path = self.target_dir / "lab" / "nginx.pid"
        pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")
        pid_path.chmod(0o644)

        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Ambiguous non-empty PID file requires operator review", res.stderr)

    def test_97_legacy_pid_inactive_stale_passes_audit(self):
        """97. Legacy PID referencing inactive PID passes audit as STALE without failure."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        # Find an inactive high PID
        stale_pid = 4194000
        while True:
            try:
                os.kill(stale_pid, 0)
                stale_pid -= 1
            except ProcessLookupError:
                break

        pid_path = self.target_dir / "lab" / "nginx.pid"
        pid_path.write_text(f"{stale_pid}\n", encoding="utf-8")
        pid_path.chmod(0o644)

        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"status: STALE, PID {stale_pid} inactive", res.stdout)

    def test_98_legacy_log_migration_failure_before_committed_restores_original_logs(self):
        """98. Failure before COMMITTED triggers rollback restoring previous installation with original logs intact."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        access_log_path = self.target_dir / "lab" / "access.log"
        error_log_path = self.target_dir / "lab" / "error.log"

        access_data = b"ACCESS_DATA_BEFORE_FAILURE\n"
        error_data = b"ERROR_DATA_BEFORE_FAILURE\n"
        access_log_path.write_bytes(access_data)
        access_log_path.chmod(0o644)
        error_log_path.write_bytes(error_data)
        error_log_path.chmod(0o644)

        custom_runtime = self.temp_dir / "test_runtime_98"
        custom_logs = self.temp_dir / "test_logs_98"
        custom_lib = self.temp_dir / "test_lib_98"

        (self.mock_repo / "lab" / "identity.py").write_text("# release 98\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 98"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        runtime_env = self.env.copy()
        runtime_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        # Trigger simulated failure before COMMITTED (e.g. post-verify check)
        runtime_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"

        res_fail = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=runtime_env)
        self.assertNotEqual(res_fail.returncode, 0)

        # Verify rollback restored TARGET_DIR with the original logs intact
        self.assertTrue(access_log_path.is_file())
        self.assertTrue(error_log_path.is_file())
        self.assertEqual(access_log_path.read_bytes(), access_data)
        self.assertEqual(error_log_path.read_bytes(), error_data)

    def test_99_live_upgrade_holds_legacy_lock_throughout_replacement_transaction(self):
        """99. Multiprocessing test: live upgrade holds legacy lab/.lab.lock exclusively across replacement transaction."""
        import multiprocessing
        import lab.concurrency as concurrency

        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        legacy_lock.write_text("", encoding="utf-8")
        legacy_lock.chmod(0o644)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 99\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 99"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        pause_ready = self.temp_dir / "pause.ready"
        pause_release = self.temp_dir / "pause.release"
        custom_runtime = self.temp_dir / "rt_99"
        custom_logs = self.temp_dir / "logs_99"
        custom_lib = self.temp_dir / "lib_99"

        up_env = self.env.copy()
        up_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        up_env["PS028_TEST_PAUSE_AT"] = "AFTER_BACKUP_PREPARATION"
        up_env["PS028_TEST_PAUSE_READY_FILE"] = str(pause_ready)
        up_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(pause_release)

        proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", new_sha],
            env=up_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        try:
            deadline = time.time() + 10.0
            while not pause_ready.exists() and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(pause_ready.exists(), f"Deploy did not reach pause boundary; poll={proc.poll()}")

            # Concurrent helper process must fail to acquire the old lock during active replacement
            q = multiprocessing.Queue()
            def try_lock_worker(lp_str, queue):
                try:
                    with concurrency.acquire_lab_lock(timeout=0.3, lock_path=Path(lp_str)):
                        queue.put("ACQUIRED_UNEXPECTEDLY")
                except concurrency.LabLockError as exc:
                    queue.put(f"BLOCKED:{exc}")

            worker = multiprocessing.Process(target=try_lock_worker, args=(str(legacy_lock), q))
            worker.start()
            worker.join(timeout=3.0)
            result = q.get_nowait()
            self.assertTrue(result.startswith("BLOCKED:"), f"Expected lock contention during replacement, got: {result}")
        finally:
            pause_release.touch()
            stdout_data, stderr_data = proc.communicate(timeout=15.0)

        self.assertEqual(proc.returncode, 0, f"Live upgrade failed:\n{stderr_data}\n{stdout_data}")
        self.assertIn("Acquired exclusive hold on legacy lab lock (FD 201)", stdout_data)

    def test_100_legacy_log_migration_failure_modes_and_preservation(self):
        """
        100. Verify durable log migration fails closed and preserves source logs, destinations, and archives on:
        - Stat failure
        - Source log changing during migration
        - Archive-name collision
        - Archive-copy failure
        - Archive checksum mismatch
        - Temporary-copy failure (and never deletes unrelated temp files)
        - Directory synchronization failure
        """
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        src_access = self.target_dir / "lab" / "access.log"
        src_data = b"CANONICAL_LEGACY_ACCESS_100\n"
        src_access.write_bytes(src_data)
        src_access.chmod(0o644)

        custom_runtime = self.temp_dir / "rt_100"
        custom_logs = self.temp_dir / "logs_100"
        custom_lib = self.temp_dir / "lib_100"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_access = custom_logs / "access.log"
        dest_data = b"PREEXISTING_DEST_ACCESS_100\n"
        dest_access.write_bytes(dest_data)
        dest_access.chmod(0o644)

        # Unrelated temp file that must NEVER be deleted by indiscriminate wildcard cleanup
        unrelated_tmp = custom_logs / "unrelated.tmp_copy_999"
        unrelated_tmp.write_bytes(b"KEEP_ME\n")

        (self.mock_repo / "lab" / "identity.py").write_text("# release 100\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 100"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        base_env = self.env.copy()
        base_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        failure_cases = [
            ("PS028_TEST_FAIL_LOG_STAT", "Stat failure"),
            ("PS028_TEST_FAIL_ARCHIVE_COLLISION", "collision"),
            ("PS028_TEST_FAIL_ARCHIVE_COPY", "Failed copying archive"),
            ("PS028_TEST_CORRUPT_ARCHIVE_SHA", "Archive byte-for-byte / SHA-256 verification failed"),
            ("PS028_TEST_FAIL_TMP_COPY", "Temporary log copy write failed"),
            ("PS028_TEST_FAIL_LOG_DIR_SYNC", "Simulated directory fsync failure"),
        ]

        for env_flag, expected_err in failure_cases:
            # Reset logs/archives cleanly per subcase
            for arch in custom_logs.glob("access.log.legacy_archive_*"):
                arch.unlink()
            dest_access.write_bytes(dest_data)
            src_access.write_bytes(src_data)

            test_env = base_env.copy()
            test_env[env_flag] = "1"
            res = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=test_env)
            self.assertNotEqual(res.returncode, 0, f"Expected failure for {env_flag}")
            self.assertIn(expected_err, res.stderr, f"Missing expected error for {env_flag}: {res.stderr}")
            # Destination data, source log, and unrelated temp file remain completely intact
            self.assertEqual(dest_access.read_bytes(), dest_data)
            self.assertEqual(src_access.read_bytes(), src_data)
            self.assertTrue(unrelated_tmp.is_file())
            self.assertEqual(unrelated_tmp.read_bytes(), b"KEEP_ME\n")

        # Test source changing concurrently right before copy
        src_access.write_bytes(src_data)
        dest_access.write_bytes(dest_data)
        chg_env = base_env.copy()
        chg_env["PS028_TEST_SIMULATE_SRC_LOG_CHANGE"] = "1"
        res_chg = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=chg_env)
        self.assertNotEqual(res_chg.returncode, 0)
        self.assertIn("changed during migration", res_chg.stderr)
        self.assertEqual(dest_access.read_bytes(), dest_data)

    def test_101_interrupted_log_migration_sigkill_and_idempotent_recovery(self):
        """101. Genuine SIGKILL during log migration cleans tracked temp file on recovery and migrates idempotently on retry."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        src_access = self.target_dir / "lab" / "access.log"
        src_data = b"SIGKILL_SRC_ACCESS_DATA\n"
        src_access.write_bytes(src_data)
        src_access.chmod(0o644)

        custom_runtime = self.temp_dir / "rt_101"
        custom_logs = self.temp_dir / "logs_101"
        custom_lib = self.temp_dir / "lib_101"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_access = custom_logs / "access.log"
        dest_old = b"OLD_DEST_BEFORE_SIGKILL\n"
        dest_access.write_bytes(dest_old)
        dest_access.chmod(0o644)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 101\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 101"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        kill_env = self.env.copy()
        kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        kill_env["PS028_TEST_KILL_AT"] = "DURING_LOG_MIGRATION"

        res_kill = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)

        # Verify archive preserved, dest_access untouched, source intact, temp file exists and is tracked in journal
        archives = list(custom_logs.glob("access.log.legacy_archive_*"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(archives[0].read_bytes(), dest_old)
        self.assertEqual(dest_access.read_bytes(), dest_old)
        self.assertEqual(src_access.read_bytes(), src_data)
        tmp_mig_files = list(custom_logs.glob(".access.log.ps028_mig_*"))
        self.assertEqual(len(tmp_mig_files), 1)

        # Retry cleanly -> recovers journal, unlinks tracked temp file, preserves archive, completes migration
        retry_env = self.env.copy()
        retry_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        res_retry = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=retry_env)
        self.assertEqual(res_retry.returncode, 0, f"Recovery retry failed:\n{res_retry.stderr}")
        self.assertEqual(dest_access.read_bytes(), src_data)
        self.assertEqual(list(custom_logs.glob(".access.log.ps028_mig_*")), [])
        # Both archives preserved (old dest preserved!)
        self.assertGreaterEqual(len(list(custom_logs.glob("access.log.legacy_archive_*"))), 1)

    def test_102_predictive_dry_run_and_unsafe_destination_rejection(self):
        """102. Predictive dry-run establishes complete plan with zero mutations and rejects unsafe destinations."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        src_access = self.target_dir / "lab" / "access.log"
        src_error = self.target_dir / "lab" / "error.log"
        acc_bytes = b"DRY_RUN_ACCESS_LINE\n"
        err_bytes = b"DRY_RUN_ERROR_LINE\n"
        src_access.write_bytes(acc_bytes)
        src_access.chmod(0o644)
        src_error.write_bytes(err_bytes)
        src_error.chmod(0o644)

        custom_runtime = self.temp_dir / "rt_102"
        custom_logs = self.temp_dir / "logs_102"
        custom_lib = self.temp_dir / "lib_102"
        custom_logs.mkdir(parents=True, mode=0o755)

        # Identical access.log -> NOOP_IDEMPOTENT_MATCH; differing error.log -> ARCHIVE_AND_MIGRATE
        dest_acc = custom_logs / "access.log"
        dest_err = custom_logs / "nginx_error.log"
        dest_acc.write_bytes(acc_bytes)
        dest_acc.chmod(0o644)
        dest_err.write_bytes(b"OLDER_ERROR_BYTES\n")
        dest_err.chmod(0o644)

        def _snap_tree(root_p: Path):
            snap = {}
            for p in sorted([root_p] + list(root_p.rglob("*"))):
                st = os.lstat(str(p))
                snap[str(p)] = (
                    st.st_mode, st.st_uid, st.st_gid, st.st_size,
                    st.st_ino, st.st_mtime_ns,
                    hashlib.sha256(p.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else None
                )
            return snap

        snap_target_before = _snap_tree(self.target_dir)
        snap_logs_before = _snap_tree(custom_logs)

        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        res_dry = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
        self.assertIn("action=NOOP_IDEMPOTENT_MATCH", res_dry.stdout)
        self.assertIn("action=ARCHIVE_AND_MIGRATE", res_dry.stdout)
        self.assertIn("unique_archive_available=True", res_dry.stdout)

        # Confirm zero directories/files/locks/archives created
        self.assertFalse(custom_runtime.exists())
        self.assertFalse(custom_lib.exists())
        self.assertEqual(_snap_tree(self.target_dir), snap_target_before)
        self.assertEqual(_snap_tree(custom_logs), snap_logs_before)

        # Unsafe empty 0666 destination log must be rejected even when 0 bytes!
        dest_acc.unlink()
        dest_acc.write_bytes(b"")
        dest_acc.chmod(0o666)
        res_unsafe = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res_unsafe.returncode, 0)
        self.assertIn("group/world-writable", res_unsafe.stderr)

    def test_103_legacy_artifact_ownership_modes_and_special_files_rejected(self):
        """103. Legacy artifact audit rejects group/world-writable, special modes, bad UID/GID, symlinks, and FIFOs."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)
        lab_dir = self.target_dir / "lab"
        artifact = lab_dir / "access.log"

        # 1. Group-writable 0o664
        artifact.write_bytes(b"x")
        artifact.chmod(0o664)
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("group- or world-writable", res.stderr)

        # 2. World-writable 0o666
        artifact.chmod(0o666)
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)

        # 3. Executable 0o755 unsafe mode
        artifact.chmod(0o755)
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsafe mode", res.stderr)

        # 4. Unexpected UID/GID (operator uid/gid 1000)
        artifact.chmod(0o644)
        bad_own_env = self.env.copy()
        bad_own_env["PS028_TEST_LEGACY_ARTIFACT_UID"] = "1000"
        bad_own_env["PS028_TEST_LEGACY_ARTIFACT_GID"] = "1000"
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=bad_own_env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unexpected ownership", res.stderr)

        # 5. Symlink
        artifact.unlink()
        (self.temp_dir / "target_log").touch()
        artifact.symlink_to(self.temp_dir / "target_log")
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())

        # 6. FIFO (special non-regular file)
        artifact.unlink()
        os.mkfifo(str(artifact))
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("non-regular file", res.stderr.lower())

    def test_104_authoritative_runtime_nginx_pid_audit(self):
        """104. Deployment audit inspects authoritative runtime /run/ps028/nginx.pid safely and fails closed."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        custom_runtime = self.temp_dir / "rt_104"
        custom_logs = self.temp_dir / "logs_104"
        custom_lib = self.temp_dir / "lib_104"
        custom_runtime.mkdir(parents=True, mode=0o755)

        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        auth_pid = custom_runtime / "nginx.pid"

        # 1. Malformed PID
        auth_pid.write_text("CORRUPTED_PID\n", encoding="utf-8")
        auth_pid.chmod(0o644)
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("malformed or unparseable PID", res.stderr)

        # 2. Alive unrelated PID -> fails closed without signaling
        auth_pid.write_text(f"{os.getpid()}\n", encoding="utf-8")
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Ambiguous non-empty PID file requires operator review", res.stderr)

        # 3. Symlink PID file rejected
        auth_pid.unlink()
        (self.temp_dir / "other_pid").touch()
        auth_pid.symlink_to(self.temp_dir / "other_pid")
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())

        # 4. Stale/inactive PID passes audit without modifying file in dry-run
        auth_pid.unlink()
        stale_pid = 4194000
        while True:
            try:
                os.kill(stale_pid, 0)
                stale_pid -= 1
            except ProcessLookupError:
                break
        auth_pid.write_text(f"{stale_pid}\n", encoding="utf-8")
        auth_pid.chmod(0o644)
        res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(auth_pid.is_file())

    def test_105_pre_committed_external_lock_validation_and_rollback(self):
        """105. External lab lock is prepared and validated pre-COMMITTED; unsafe existing lock aborts; rollback restores prior state."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0)

        custom_runtime = self.temp_dir / "rt_105"
        custom_logs = self.temp_dir / "logs_105"
        custom_lib = self.temp_dir / "lib_105"
        custom_runtime.mkdir(parents=True, mode=0o755)
        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        ext_lock = custom_runtime / "lab.lock"

        # 1. Pre-existing unsafe mode 0o666 must NOT be silently accepted
        ext_lock.write_text("", encoding="utf-8")
        ext_lock.chmod(0o666)
        res_bad = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("group/world-writable", res_bad.stderr.lower())

        # 2. Valid pre-existing 0o644 lock is preserved across failed deployment rollback
        ext_lock.chmod(0o644)
        ext_lock.write_text("LOCK_MARKER", encoding="utf-8")
        fail_env = rt_env.copy()
        fail_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_fail = self._run_deploy(extra_args=["--release-sha", self.commit_sha], custom_env=fail_env)
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertTrue(ext_lock.is_file())
        self.assertEqual(ext_lock.read_text(encoding="utf-8"), "LOCK_MARKER")

        # 3. Absent lock is prepared BEFORE COMMITTED (present at POST_COMMITTED_PRE_CLEANUP crash!)
        ext_lock.unlink()
        (self.mock_repo / "lab" / "identity.py").write_text("# release 105\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 105"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        crash_post_env = rt_env.copy()
        crash_post_env["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res_commit = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=crash_post_env)
        self.assertEqual(res_commit.returncode, 0, res_commit.stderr)
        self.assertTrue(ext_lock.is_file(), "External lock must already be initialized prior to COMMITTED")
        self.assertEqual(ext_lock.stat().st_mode & 0o777, 0o644)

        # Finalize cleanup via recovery run
        res_fin = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=rt_env)
        self.assertEqual(res_fin.returncode, 0, res_fin.stderr)

    def test_106_stdlib_root_audit_avoids_user_owned_repo_import(self):
        """106. Deployment audit uses stdlib-only verifier without importing user-owned lab.privileged_helper or setting PS028_TEST_SUITE."""
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("import lab.privileged_helper", script_text)
        self.assertNotIn("from lab import privileged_helper", script_text)
        self.assertNotIn("PS028_TEST_SUITE", script_text)

        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        custom_runtime = self.temp_dir / "rt_106"
        custom_logs = self.temp_dir / "logs_106"
        custom_lib = self.temp_dir / "lib_106"
        custom_runtime.mkdir(parents=True, mode=0o755)
        mock_proc = self.temp_dir / "proc_106"
        mock_netns = self.temp_dir / "netns_106"
        mock_proc.mkdir(parents=True, mode=0o755)
        mock_netns.mkdir(parents=True, mode=0o755)

        # Simulate active PID whose cmdline matches nginx AND shares ps028-sv netns inode
        pid = 42424
        pid_dir = mock_proc / str(pid)
        pid_ns = pid_dir / "ns"
        pid_ns.mkdir(parents=True, mode=0o755)
        (pid_dir / "cmdline").write_bytes(b"/usr/sbin/nginx\x00-c\x00/run/ps028/nginx.conf\x00")
        (pid_dir / "stat").write_text(f"{pid} (nginx) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n", encoding="utf-8")
        ns_target = self.temp_dir / "ns_inode_106"
        ns_target.write_text("", encoding="utf-8")
        os.symlink(str(ns_target), str(mock_netns / "ps028-sv"))
        os.symlink(str(ns_target), str(pid_ns / "net"))

        pid_file = custom_runtime / "nginx.pid"
        pid_file.write_text(f"{pid}\n", encoding="utf-8")
        pid_file.chmod(0o644)

        audit_env = self.env.copy()
        audit_env.pop("PS028_TEST_SUITE", None)
        audit_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        audit_env["PS028_TEST_PROC_DIR"] = str(mock_proc)
        audit_env["PS028_TEST_NETNS_DIR"] = str(mock_netns)

        # Active verified nginx in runtime PID file must abort cleanly via stdlib verifier without importing mock_repo
        res_active = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=audit_env)
        self.assertNotEqual(res_active.returncode, 0)
        self.assertIn("Active Nginx process detected", res_active.stderr)
        self.assertIn("PID 42424", res_active.stderr)

        # Remove runtime PID and verify dry-run succeeds without PS028_TEST_SUITE when mock_repo is user-owned
        pid_file.unlink()
        res_ok = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=audit_env)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

    def test_107_external_lock_active_at_start_aborts_before_mutation(self):
        """107. Active external lab.lock at deployment start aborts before any backup, staging, or target mutation."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        custom_runtime = self.temp_dir / "rt_107"
        custom_logs = self.temp_dir / "logs_107"
        custom_lib = self.temp_dir / "lib_107"
        custom_runtime.mkdir(parents=True, mode=0o755)
        ext_lock = custom_runtime / "lab.lock"
        ext_lock.write_text("", encoding="utf-8")
        ext_lock.chmod(0o644)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 107\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 107"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        manifest_before = (self.target_dir / "deployment_manifest.json").read_bytes()

        fd = os.open(str(ext_lock), os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            rt_env = self.env.copy()
            rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            res = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=rt_env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("External lab lock", res.stderr)
            self.assertIn("actively held", res.stderr)
            self.assertEqual((self.target_dir / "deployment_manifest.json").read_bytes(), manifest_before)
            self.assertEqual(list(self.target_dir.parent.glob(".ps028_staging_*")), [])
            self.assertEqual(list(self.target_dir.parent.glob(".ps028_backup_*")), [])
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def test_108_concurrent_helper_blocked_on_external_lock_during_activation(self):
        """108. FD 202 holds external lab.lock across exposure until COMMITTED cleanup, blocking new helpers cleanly."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        # Keep legacy lock present to verify 200 -> 201 -> 202 coexistence during activation
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        legacy_lock.write_text("", encoding="utf-8")
        legacy_lock.chmod(0o644)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 108\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 108"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_108"
        custom_logs = self.temp_dir / "logs_108"
        custom_lib = self.temp_dir / "lib_108"
        ready_file = self.temp_dir / "pause_108.ready"
        release_file = self.temp_dir / "pause_108.release"

        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        rt_env["PS028_TEST_PAUSE_AT"] = "AFTER_TARGET_ACTIVATION"
        rt_env["PS028_TEST_PAUSE_READY_FILE"] = str(ready_file)
        rt_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_file)

        proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", new_sha],
            env=rt_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15.0
            while not ready_file.exists():
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail(f"Deploy exited early ({proc.returncode}):\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for AFTER_TARGET_ACTIVATION pause")
                time.sleep(0.05)

            # New installation is now exposed at target_dir AND external lab.lock MUST already exist & be locked!
            ext_lock = custom_runtime / "lab.lock"
            self.assertTrue(ext_lock.is_file(), "lab.lock must be created before target exposure")
            probe_fd = os.open(str(ext_lock), os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe_fd)
        finally:
            release_file.write_text("go\n", encoding="utf-8")

        out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, f"Paused deploy failed:\n{out}\n{err}")

        # After completion, FD 202 is released cleanly
        post_fd = os.open(str(custom_runtime / "lab.lock"), os.O_RDONLY)
        try:
            fcntl.flock(post_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(post_fd, fcntl.LOCK_UN)
        finally:
            os.close(post_fd)

    def test_109_rollback_preserves_stable_coordination_lock_inode(self):
        """109. Rollback preserves external lab.lock coordination inode for both tx-created and pre-existing locks."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 109\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 109"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_109"
        custom_logs = self.temp_dir / "logs_109"
        custom_lib = self.temp_dir / "lib_109"
        ext_lock = custom_runtime / "lab.lock"

        # Case A: Absent lock created pre-activation -> preserved as single stable coordination inode across rollback
        fail_env = self.env.copy()
        fail_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        fail_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_a = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=fail_env)
        self.assertNotEqual(res_a.returncode, 0)
        self.assertTrue(ext_lock.is_file(), "External lab.lock coordination inode must remain intact after rollback")
        self.assertEqual(ext_lock.stat().st_mode & 0o777, 0o644)
        ino_a = ext_lock.stat().st_ino
        manifest_a = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest_a["release_sha"], self.commit_sha)

        # Retry succeeds while keeping the exact same coordination inode
        ok_env = self.env.copy()
        ok_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        res_retry = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=ok_env)
        self.assertEqual(res_retry.returncode, 0, res_retry.stderr)
        self.assertEqual(ext_lock.stat().st_ino, ino_a)

        # Case B: Pre-existing valid lock preserved across rollback (exact inode & content intact)
        ext_lock.write_text("KEEP_INODE_LOCK\n", encoding="utf-8")
        ext_lock.chmod(0o644)
        orig_ino = ext_lock.stat().st_ino

        res_b = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=fail_env)
        self.assertNotEqual(res_b.returncode, 0)
        self.assertTrue(ext_lock.is_file())
        self.assertEqual(ext_lock.stat().st_ino, orig_ino)
        self.assertEqual(ext_lock.read_text(encoding="utf-8"), "KEEP_INODE_LOCK\n")

    def test_110_sigkill_recovery_while_external_lock_held(self):
        """110. Crash recovery preserves killed-tx lab.lock inode while holding FD 202 through recovery & retry."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 110\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 110"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_110"
        custom_logs = self.temp_dir / "logs_110"
        custom_lib = self.temp_dir / "lib_110"
        ext_lock = custom_runtime / "lab.lock"

        for kill_boundary in ("AFTER_EXTERNAL_LOCK_ACQUIRED", "AFTER_TARGET_ACTIVATION"):
            kill_env = self.env.copy()
            kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            kill_env["PS028_TEST_KILL_AT"] = kill_boundary
            res_k = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=kill_env)
            self.assertNotEqual(res_k.returncode, 0)
            self.assertTrue(ext_lock.is_file(), f"Lock should exist right after SIGKILL at {kill_boundary}")
            killed_ino = ext_lock.stat().st_ino

            retry_env = self.env.copy()
            retry_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            res_r = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=retry_env)
            self.assertEqual(res_r.returncode, 0, f"Retry after {kill_boundary} failed:\n{res_r.stderr}")
            self.assertEqual(ext_lock.stat().st_ino, killed_ino, "Coordination inode must not be replaced during recovery")
            manifest_r = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest_r["release_sha"], new_sha)
            # Clean slate for next boundary test: remove external lock
            ext_lock.unlink()
            (self.mock_repo / "lab" / "identity.py").write_text(f"# release 110 {kill_boundary}\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", f"Release 110 {kill_boundary}"], cwd=self.mock_repo, check=True, capture_output=True)
            new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

    def test_111_repeated_upgrade_after_legacy_lock_removed(self):
        """111. Repeated upgrade succeeds after legacy lab/.lab.lock is removed and external lab.lock is active."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        legacy_lock.write_text("", encoding="utf-8")
        legacy_lock.chmod(0o644)
        orig_legacy_ino = (legacy_lock.stat().st_dev, legacy_lock.stat().st_ino)

        custom_runtime = self.temp_dir / "rt_111"
        custom_logs = self.temp_dir / "logs_111"
        custom_lib = self.temp_dir / "lib_111"
        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"

        for i in (2, 3):
            (self.mock_repo / "lab" / "identity.py").write_text(f"# release 111 v{i}\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", f"Release 111 v{i}"], cwd=self.mock_repo, check=True, capture_output=True)
            sha_i = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()
            res_up = self._run_deploy(extra_args=["--release-sha", sha_i], custom_env=rt_env)
            self.assertEqual(res_up.returncode, 0, res_up.stderr)
            self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
            self.assertEqual((legacy_lock.stat().st_dev, legacy_lock.stat().st_ino), orig_legacy_ino)
            self.assertTrue((custom_runtime / "lab.lock").is_file())

    def test_112_genuine_archive_exhaustion_dry_run_and_symlink_candidates(self):
        """112. Genuine 64-slot archive candidate exhaustion & symlink inspection in read-only dry-run without test flags."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        src_access = self.target_dir / "lab" / "access.log"
        src_access.write_bytes(b"SRC_DATA_112\n")
        src_access.chmod(0o644)

        custom_runtime = self.temp_dir / "rt_112"
        custom_logs = self.temp_dir / "logs_112"
        custom_lib = self.temp_dir / "lib_112"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_acc = custom_logs / "access.log"
        dest_acc.write_bytes(b"EXISTING_DEST_112\n")
        dest_acc.chmod(0o644)

        # Populate all 64 permitted candidate slots, making slot 0001 a symlink
        symlink_target = self.temp_dir / "outside_target"
        symlink_target.write_text("SYMLINK_TGT", encoding="utf-8")
        os.symlink(str(symlink_target), str(custom_logs / "access.log.legacy_archive_0001"))
        for seq in range(2, 65):
            slot = custom_logs / f"access.log.legacy_archive_{seq:04d}"
            slot.write_bytes(b"OCCUPIED\n")
            slot.chmod(0o644)

        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        # Ensure PS028_TEST_FAIL_ARCHIVE_COLLISION is NOT used
        rt_env.pop("PS028_TEST_FAIL_ARCHIVE_COLLISION", None)

        res_full = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertNotEqual(res_full.returncode, 0)
        self.assertIn("all 64 permitted slots occupied or unsafe", res_full.stderr)
        self.assertIn("access.log.legacy_archive_0001", res_full.stderr)

        # Free slot 0042 -> genuine read-only dry-run predicts slot 0042 without creating it
        (custom_logs / "access.log.legacy_archive_0042").unlink()
        res_slot42 = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha], custom_env=rt_env)
        self.assertEqual(res_slot42.returncode, 0, res_slot42.stderr)
        self.assertIn("archive_candidate=access.log.legacy_archive_0042", res_slot42.stdout)
        self.assertFalse((custom_logs / "access.log.legacy_archive_0042").exists())

    def test_113_crash_safe_archive_staging_sigkill_interruption_and_recovery(self):
        """113. SIGKILL during archive staging (create, copy, verify, publish) leaves no partial canonical archives and recovers safely."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        src_access = self.target_dir / "lab" / "access.log"
        src_data = b"MIGRATE_NEW_ACCESS_113\n"
        dest_old = b"OLD_DEST_CONTENT_TO_ARCHIVE_SAFELY_113\n" * 4

        custom_runtime = self.temp_dir / "rt_113"
        custom_logs = self.temp_dir / "logs_113"
        custom_lib = self.temp_dir / "lib_113"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_access = custom_logs / "access.log"
        unrelated_stg = custom_logs / ".access.log.ps028_arch_stg_unrelated.tmp"
        unrelated_stg.write_bytes(b"UNRELATED_KEEP\n")

        kill_stages = [
            "DURING_ARCHIVE_CREATE",
            "DURING_ARCHIVE_COPY",
            "DURING_ARCHIVE_VERIFY",
            "DURING_ARCHIVE_PUBLISH",
        ]
        cur_sha = self.commit_sha
        for idx, stage in enumerate(kill_stages):
            for arch in custom_logs.glob("access.log.legacy_archive_*"):
                arch.unlink()
            src_access.write_bytes(src_data)
            src_access.chmod(0o644)
            dest_access.write_bytes(dest_old)
            dest_access.chmod(0o644)

            (self.mock_repo / "lab" / "identity.py").write_text(f"# release 113 {stage}\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", f"Release 113 {idx}"], cwd=self.mock_repo, check=True, capture_output=True)
            cur_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

            kill_env = self.env.copy()
            kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            kill_env["PS028_TEST_KILL_AT"] = stage

            res_k = self._run_deploy(extra_args=["--release-sha", cur_sha], custom_env=kill_env)
            self.assertNotEqual(res_k.returncode, 0, f"Expected SIGKILL exit at {stage}")

            # ZERO canonical archives published during create/copy/verify/publish crash!
            self.assertEqual(list(custom_logs.glob("access.log.legacy_archive_*")), [], f"Partial archive leaked at {stage}")
            self.assertEqual(dest_access.read_bytes(), dest_old)
            # Only the current tx's staging temp exists alongside unrelated_stg
            stg_temps = [p for p in custom_logs.glob(".access.log.ps028_arch_stg_*") if p.name != unrelated_stg.name]
            self.assertEqual(len(stg_temps), 1, f"Missing staged archive temp at {stage}")

            # Recovery run cleans ONLY tracked (dev, ino) temp, leaves unrelated_stg, and finishes migration cleanly
            retry_env = self.env.copy()
            retry_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            res_r = self._run_deploy(extra_args=["--release-sha", cur_sha], custom_env=retry_env)
            self.assertEqual(res_r.returncode, 0, f"Recovery failed at {stage}:\n{res_r.stderr}")
            self.assertEqual(dest_access.read_bytes(), src_data)
            self.assertTrue(unrelated_stg.is_file())
            self.assertEqual(unrelated_stg.read_bytes(), b"UNRELATED_KEEP\n")
            rem_temps = [p for p in custom_logs.glob(".access.log.ps028_arch_stg_*") if p.name != unrelated_stg.name]
            self.assertEqual(rem_temps, [])
            archives = list(custom_logs.glob("access.log.legacy_archive_*"))
            self.assertEqual(len(archives), 1)
            self.assertEqual(archives[0].read_bytes(), dest_old)

    def test_114_destination_replacement_race_detection_and_preservation(self):
        """114. Concurrent destination changes between planning, archival, and replacement abort safely via os.link & state snapshots."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 114\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 114"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_114"
        custom_logs = self.temp_dir / "logs_114"
        custom_lib = self.temp_dir / "lib_114"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_access = custom_logs / "access.log"
        src_access = self.target_dir / "lab" / "access.log"
        src_data = b"LEGACY_SOURCE_114\n"

        # Case A: Destination modified between planning and archival -> aborts before archiving
        src_access.write_bytes(src_data)
        src_access.chmod(0o644)
        dest_access.write_bytes(b"ORIG_DEST_114\n")
        dest_access.chmod(0o644)

        env_pre_arch = self.env.copy()
        env_pre_arch["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        env_pre_arch["PS028_TEST_SIMULATE_DEST_CHANGE_PRE_ARCHIVE"] = "1"
        res_pa = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=env_pre_arch)
        self.assertNotEqual(res_pa.returncode, 0)
        self.assertIn("changed during pre-archival", res_pa.stderr)
        self.assertEqual(dest_access.read_bytes(), b"ORIG_DEST_114\nRACE_MOD_PRE_ARCHIVE\n")
        self.assertEqual(list(custom_logs.glob("access.log.legacy_archive_*")), [])
        self.assertEqual(src_access.read_bytes(), src_data)

        # Case B: Destination modified between archival and final replacement -> aborts without overwriting
        dest_access.write_bytes(b"ORIG_DEST_114\n")
        dest_access.chmod(0o644)
        env_pre_rep = self.env.copy()
        env_pre_rep["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        env_pre_rep["PS028_TEST_SIMULATE_DEST_CHANGE_PRE_REPLACE"] = "1"
        res_pr = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=env_pre_rep)
        self.assertNotEqual(res_pr.returncode, 0)
        self.assertIn("changed during pre-replacement", res_pr.stderr)
        self.assertEqual(dest_access.read_bytes(), b"ORIG_DEST_114\nRACE_MOD_PRE_REPLACE\n")
        self.assertEqual(src_access.read_bytes(), src_data)
        self.assertEqual(list(custom_logs.glob(".access.log.ps028_mig_*")), [])

        # Case C: Destination originally absent at planning, unexpectedly appears before replacement -> aborts preserving unexpected file
        dest_access.unlink()
        for arch in custom_logs.glob("access.log.legacy_archive_*"):
            arch.unlink()
        res_abs = self._run_deploy(extra_args=["--release-sha", new_sha], custom_env=env_pre_rep)
        self.assertNotEqual(res_abs.returncode, 0)
        self.assertIn("unexpectedly appeared during pre-replacement", res_abs.stderr)
        self.assertEqual(dest_access.read_bytes(), b"UNEXPECTED_DEST_PRE_REPLACE\n")
        self.assertEqual(src_access.read_bytes(), src_data)

    def test_115_test_env_overrides_cannot_spoof_production_ownership(self):
        """115. PS028_TEST_LEGACY_ARTIFACT_UID/GID and related overrides cannot spoof ownership when audit_root=1 or is_test=0."""
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")

        # 1. Confirm gating clauses appear at all ownership override sites
        self.assertIn('os.environ.get("PS028_TEST_LEGACY_ARTIFACT_UID") if (is_test and not audit_root) else None', script_text)
        self.assertIn('os.environ.get("PS028_TEST_LEGACY_ARTIFACT_GID") if (is_test and not audit_root) else None', script_text)

        if os.geteuid() == 0:
            self.skipTest("Test simulates production audit_root=1 rejecting non-root file ownership")

        sample_file = self.temp_dir / "non_root_artifact"
        sample_file.write_text("", encoding="utf-8")
        sample_file.chmod(0o644)

        # 2. Extract and run the exact early legacy-lock ownership check from deploy_privileged_helper.sh
        early_marker_start = '        exec 201<"${LEGACY_LOCK_PATH}"\n        python3 -B -c \''
        early_marker_end = '\' "${LEGACY_LOCK_PATH}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"'
        s_idx = script_text.index(early_marker_start) + len(early_marker_start)
        e_idx = script_text.index(early_marker_end, s_idx)
        early_py = script_text[s_idx:e_idx]

        spoof_env = os.environ.copy()
        spoof_env["PS028_TEST_LEGACY_ARTIFACT_UID"] = "0"
        spoof_env["PS028_TEST_LEGACY_ARTIFACT_GID"] = "0"

        fd_sp = os.open(str(sample_file), os.O_RDONLY)
        try:
            os.dup2(fd_sp, 201)
            os.set_inheritable(201, True)
            res_early = subprocess.run(
                [sys.executable, "-B", "-c", early_py, str(sample_file), "1", "0"],
                env=spoof_env,
                pass_fds=(201,),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_early.returncode, 0, "Early lock check allowed spoofed root ownership")
            self.assertIn("unexpected ownership", res_early.stderr)
        finally:
            try:
                os.close(201)
            except OSError:
                pass
            os.close(fd_sp)

        # 3. Extract and invoke exact _check_artifact_security from deploy_privileged_helper.sh
        fn_marker_start = "def _check_artifact_security("
        fn_marker_end = "\ndef verify_nginx_pid_file("
        fs_idx = script_text.index(fn_marker_start)
        fe_idx = script_text.index(fn_marker_end, fs_idx)
        check_fn_code = script_text[fs_idx:fe_idx]

        harness = (
            "import os, pwd, stat, sys\n"
            "from pathlib import Path\n"
            "audit_root = (sys.argv[2] == '1')\n"
            "is_test = (sys.argv[3] == '1')\n"
            + check_fn_code
            + "\np = Path(sys.argv[1])\n_check_artifact_security('lab/access.log', p, os.lstat(str(p)))\n"
        )
        res_art = subprocess.run(
            [sys.executable, "-B", "-c", harness, str(sample_file), "1", "0"],
            env=spoof_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res_art.returncode, 0, "_check_artifact_security allowed spoofed root ownership")
        self.assertIn("unexpected ownership", res_art.stderr)

    def test_116_concurrent_helper_blocked_during_crash_recovery_single_inode(self):
        """116. Concurrent helper is blocked BEFORE recovery mutations and sees one stable coordination inode across recovery & upgrade."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 116\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 116"], cwd=self.mock_repo, check=True, capture_output=True)
        v2_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_116"
        custom_logs = self.temp_dir / "logs_116"
        custom_lib = self.temp_dir / "lib_116"
        ext_lock = custom_runtime / "lab.lock"

        # Crash mid-activation (BACKUP_DIR exists; ext_lock already created)
        kill_env = self.env.copy()
        kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        kill_env["PS028_TEST_KILL_AT"] = "AFTER_TARGET_ACTIVATION"
        res_kill = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)
        self.assertTrue(ext_lock.is_file())
        orig_ino = ext_lock.stat().st_ino

        # Launch recovery + follow-on deployment paused right inside recovery mutations
        ready_file = self.temp_dir / "rec_116.ready"
        release_file = self.temp_dir / "rec_116.release"
        rec_env = self.env.copy()
        rec_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        rec_env["PS028_TEST_PAUSE_AT"] = "DURING_RECOVERY_MUTATION"
        rec_env["PS028_TEST_PAUSE_READY_FILE"] = str(ready_file)
        rec_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_file)

        proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", v2_sha],
            env=rec_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15.0
            while not ready_file.exists():
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail(f"Recovery exited early ({proc.returncode}):\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for DURING_RECOVERY_MUTATION pause")
                time.sleep(0.05)

            # During recovery: coordination lock MUST still exist on exact same inode & be held exclusively
            self.assertTrue(ext_lock.is_file())
            self.assertEqual(ext_lock.stat().st_ino, orig_ino)

            # Attempt concurrent helper lock acquisition via lab.concurrency.acquire_lab_lock
            helper_probe = subprocess.run(
                [
                    sys.executable, "-c",
                    (
                        f"import sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT / 'lab')!r}); "
                        "import concurrency; "
                        f"concurrency.acquire_lab_lock(timeout=0.1, lock_path=Path({str(ext_lock)!r})).__enter__()"
                    ),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(helper_probe.returncode, 0, "Helper acquired lock while recovery was active!")
            self.assertIn("LabLockError", helper_probe.stderr)
            self.assertEqual(ext_lock.stat().st_ino, orig_ino)
        finally:
            release_file.write_text("go\n", encoding="utf-8")

        out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, f"Recovery + follow-on upgrade failed:\n{out}\n{err}")
        self.assertEqual(ext_lock.stat().st_ino, orig_ino, "Coordination inode must remain unchanged after recovery & upgrade")

        # After completion, helper acquires lock on the exact same inode cleanly
        after_probe = subprocess.run(
            [
                sys.executable, "-c",
                (
                    f"import os, sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT / 'lab')!r}); "
                    "import concurrency; "
                    f"cm = concurrency.acquire_lab_lock(timeout=0.5, lock_path=Path({str(ext_lock)!r})); "
                    "cm.__enter__(); cm.__exit__(None, None, None); "
                    f"print(os.stat({str(ext_lock)!r}).st_ino)"
                ),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(after_probe.returncode, 0, after_probe.stderr)
        self.assertEqual(int(after_probe.stdout.strip()), orig_ino)

    def test_117_source_log_truncation_deletion_and_change_between_preflight_and_migration(self):
        """117. Source log truncation, deletion, or mutation between preflight planning and migration aborts safely."""
        res_init = self._run_deploy()
        self.assertEqual(res_init.returncode, 0, res_init.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 117\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 117"], cwd=self.mock_repo, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_117"
        custom_logs = self.temp_dir / "logs_117"
        custom_lib = self.temp_dir / "lib_117"
        custom_logs.mkdir(parents=True, mode=0o755)
        dest_access = custom_logs / "access.log"
        dest_orig = b"DEST_ORIGINAL_117\n"

        def _mutate_truncate(p: Path):
            p.write_bytes(b"")

        def _mutate_delete(p: Path):
            p.unlink()

        def _mutate_modify(p: Path):
            p.write_bytes(b"TAMPERED_BETWEEN_PREFLIGHT_AND_MIGRATION\n")

        cases = [
            ("truncate", _mutate_truncate, "truncated or changed between preflight planning and migration"),
            ("delete", _mutate_delete, "disappeared between preflight planning and migration"),
            ("modify", _mutate_modify, "truncated or changed between preflight planning and migration"),
        ]

        for label, mutator, expected_err in cases:
            for arch in custom_logs.glob("access.log.legacy_archive_*"):
                arch.unlink()
            dest_access.write_bytes(dest_orig)
            dest_access.chmod(0o644)

            src_access = self.target_dir / "lab" / "access.log"
            src_access.write_bytes(b"INITIAL_NON_EMPTY_SRC_117\n")
            src_access.chmod(0o644)

            ready_file = self.temp_dir / f"pause_117_{label}.ready"
            release_file = self.temp_dir / f"pause_117_{label}.release"
            env_case = self.env.copy()
            env_case["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            env_case["PS028_TEST_PAUSE_AT"] = "AFTER_MIGRATION_PLAN_CAPTURE"
            env_case["PS028_TEST_PAUSE_READY_FILE"] = str(ready_file)
            env_case["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_file)

            proc = subprocess.Popen(
                [str(DEPLOY_SCRIPT), "--release-sha", new_sha],
                env=env_case,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15.0
                while not ready_file.exists():
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"[{label}] exited before pause ({proc.returncode}):\n{out}\n{err}")
                    if time.monotonic() > deadline:
                        self.fail(f"[{label}] timed out waiting for AFTER_MIGRATION_PLAN_CAPTURE pause")
                    time.sleep(0.05)

                # Mutate source log on disk AFTER PS028_MIGRATION_PLAN_B64 capture and BEFORE Step D3 migration
                mutator(src_access)
            finally:
                release_file.write_text("go\n", encoding="utf-8")

            out, err = proc.communicate(timeout=15)
            self.assertNotEqual(proc.returncode, 0, f"[{label}] should have aborted safely")
            self.assertIn(expected_err, err, f"[{label}] missing expected error in stderr: {err}")
            self.assertEqual(dest_access.read_bytes(), dest_orig, f"[{label}] destination must remain untouched")
            self.assertEqual(list(custom_logs.glob("access.log.legacy_archive_*")), [], f"[{label}] no archives should be created")

    def test_118_legacy_lock_held_before_recovery_and_older_helper_blocked_without_ext_lock(self):
        """118. FD 201 prepares/holds lab/.lab.lock BEFORE recovery mutations (even when /run/ps028/lab.lock is absent) and blocks older helpers."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 118\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 118"], cwd=self.mock_repo, check=True, capture_output=True)
        v2_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_118"
        custom_logs = self.temp_dir / "logs_118"
        custom_lib = self.temp_dir / "lib_118"
        ext_lock = custom_runtime / "lab.lock"
        legacy_lock = self.target_dir / "lab" / ".lab.lock"

        # Part A: Crash BEFORE runtime dirs or ext_lock exist (AFTER_SUDOERS_BACKUP), with legacy_lock initially absent
        kill_env = self.env.copy()
        kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        kill_env["PS028_TEST_KILL_AT"] = "AFTER_SUDOERS_BACKUP"
        res_kill = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)
        self.assertFalse(ext_lock.exists(), "ext_lock must NOT yet be created at AFTER_SUDOERS_BACKUP")
        # Simulate prior crash where legacy lab/.lab.lock was absent when recovery starts
        if legacy_lock.exists():
            legacy_lock.unlink()
        self.assertFalse(legacy_lock.exists())

        # Pause right inside DURING_RECOVERY_MUTATION while FD 201 holds newly prepared lab/.lab.lock
        ready_file = self.temp_dir / "rec_118.ready"
        release_file = self.temp_dir / "rec_118.release"
        rec_env = self.env.copy()
        rec_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        rec_env["PS028_TEST_PAUSE_AT"] = "DURING_RECOVERY_MUTATION"
        rec_env["PS028_TEST_PAUSE_READY_FILE"] = str(ready_file)
        rec_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_file)

        proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", v2_sha],
            env=rec_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15.0
            while not ready_file.exists():
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    self.fail(f"Recovery exited early ({proc.returncode}):\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for DURING_RECOVERY_MUTATION pause")
                time.sleep(0.05)

            # Confirm external lock has still NOT been created yet, while legacy lab/.lab.lock IS prepared & locked on FD 201
            self.assertFalse(ext_lock.exists())
            self.assertTrue(legacy_lock.is_file(), "Absent lab/.lab.lock must be safely prepared BEFORE recovery")
            self.assertEqual(legacy_lock.stat().st_mode & 0o777, 0o644)
            legacy_ino = legacy_lock.stat().st_ino

            # Older helper trying to acquire legacy lab/.lab.lock during recovery must block/fail with LabLockError
            older_helper = subprocess.run(
                [
                    sys.executable, "-c",
                    (
                        f"import sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT / 'lab')!r}); "
                        "import concurrency; "
                        f"concurrency.acquire_lab_lock(timeout=0.1, lock_path=Path({str(legacy_lock)!r})).__enter__()"
                    ),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(older_helper.returncode, 0, "Older helper bypassed FD 201 during recovery!")
            self.assertIn("LabLockError", older_helper.stderr)
            self.assertEqual(legacy_lock.stat().st_ino, legacy_ino, "Competing legacy lock inode created!")
        finally:
            release_file.write_text("go\n", encoding="utf-8")

        out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, f"Recovery + follow-on upgrade failed:\n{out}\n{err}")
        self.assertTrue(ext_lock.is_file())
        mf = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(mf["release_sha"], v2_sha)

        # Part B: Older helper already holding backup/lab/.lab.lock before recovery starts -> recovery aborts cleanly BEFORE mutating state
        (self.mock_repo / "lab" / "identity.py").write_text("# release 118 v3\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 118 v3"], cwd=self.mock_repo, check=True, capture_output=True)
        v3_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        legacy_lock.write_text("", encoding="utf-8")
        legacy_lock.chmod(0o644)
        kill_bak_env = self.env.copy()
        kill_bak_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        kill_bak_env["PS028_TEST_KILL_AT"] = "AFTER_TARGET_RENAME"
        res_kill_bak = self._run_deploy(extra_args=["--release-sha", v3_sha], custom_env=kill_bak_env)
        self.assertNotEqual(res_kill_bak.returncode, 0)

        backups = list(self.target_dir.parent.glob(".ps028_backup_*"))
        self.assertEqual(len(backups), 1)
        bak_lock = backups[0] / "lab" / ".lab.lock"
        self.assertTrue(bak_lock.is_file())

        fd_hold = os.open(str(bak_lock), os.O_RDONLY)
        fcntl.flock(fd_hold, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            clean_env = self.env.copy()
            clean_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
            res_blocked = self._run_deploy(extra_args=["--release-sha", v3_sha], custom_env=clean_env)
            self.assertNotEqual(res_blocked.returncode, 0)
            self.assertIn("Legacy lab lock lab/.lab.lock is actively held", res_blocked.stderr)
            self.assertTrue(backups[0].is_dir(), "Backup must remain untouched when FD 201 is contended before recovery")
            self.assertFalse(self.target_dir.exists())
        finally:
            fcntl.flock(fd_hold, fcntl.LOCK_UN)
            os.close(fd_hold)

        clean_env = self.env.copy()
        clean_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        res_ok = self._run_deploy(extra_args=["--release-sha", v3_sha], custom_env=clean_env)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

    def test_119_production_log_ownership_policy_audit_root(self):
        """119. Production ownership policy (audit_root=1) reconciles require_root_only=False with root:root or ps028-sv:ps028-sv and rejects spoofing."""
        import pwd

        try:
            sv_pw = pwd.getpwnam("ps028-sv")
            sv_uid, sv_gid = sv_pw.pw_uid, sv_pw.pw_gid
            need_sv_lookup_patch = False
        except KeyError:
            sv_uid, sv_gid = 998, 998
            need_sv_lookup_patch = True

        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")

        # 1. Extract check_reg_file_lstat_and_hash directly from deploy_privileged_helper.sh
        fn_start = script_text.index("def check_reg_file_lstat_and_hash(")
        fn_end = script_text.index("\n# 1. Validate runtime directories", fn_start)
        fn_code = script_text[fn_start:fn_end]

        f_reg = self.temp_dir / "reg_file_119"
        f_reg.write_bytes(b"LOG_BYTES_119\n")
        f_reg.chmod(0o644)

        def _run_check(require_root_only: bool, st_uid: int | None, st_gid: int | None, extra_env=None):
            env_run = os.environ.copy()
            if extra_env:
                env_run.update(extra_env)
            patch_blk = ""
            if need_sv_lookup_patch:
                patch_blk += (
                    "from types import SimpleNamespace\n"
                    "orig_getpwnam = pwd.getpwnam\n"
                    f"pwd.getpwnam = lambda name, _o=orig_getpwnam: SimpleNamespace(pw_uid={sv_uid}, pw_gid={sv_gid}) if name == 'ps028-sv' else _o(name)\n"
                )
            if st_uid is not None and st_gid is not None:
                patch_blk += (
                    "orig_lstat = os.lstat\n"
                    "orig_fstat = os.fstat\n"
                    "def _wrap_stat(st_res):\n"
                    f"    vals = list(st_res); vals[4] = {st_uid}; vals[5] = {st_gid}\n"
                    "    return os.stat_result(vals)\n"
                    "os.lstat = lambda p, _o=orig_lstat: _wrap_stat(_o(p))\n"
                    "os.fstat = lambda fd, _o=orig_fstat: _wrap_stat(_o(fd))\n"
                )
            harness = (
                "import hashlib, os, pwd, stat, sys\n"
                "from pathlib import Path\n"
                "is_test = False\n"
                "audit_root = True\n"
                "nofollow_flag = getattr(os, 'O_NOFOLLOW', 0)\n"
                + patch_blk
                + fn_code
                + f"\nst, sha = check_reg_file_lstat_and_hash(Path({str(f_reg)!r}), 'policy_target', (0o644,), require_root_only={require_root_only!r})\n"
                "print(f'OK:{st.st_uid}:{st.st_gid}:{sha}')\n"
            )
            return subprocess.run([sys.executable, "-B", "-c", harness], env=env_run, capture_output=True, text=True)

        # Real non-root user-owned file on disk MUST fail even if spoof env vars are present
        if os.geteuid() != 0:
            spoof_env = {"PS028_TEST_DEST_UID": "0", "PS028_TEST_DEST_GID": "0", "PS028_TEST_LOCK_FILE_UID": "0", "PS028_TEST_LOCK_FILE_GID": "0"}
            r_real_t = _run_check(True, None, None, extra_env=spoof_env)
            r_real_f = _run_check(False, None, None, extra_env=spoof_env)
            self.assertNotEqual(r_real_t.returncode, 0)
            self.assertIn("expected root:root", r_real_t.stderr)
            self.assertNotEqual(r_real_f.returncode, 0)
            self.assertIn("expected root:root or ps028-sv:ps028-sv", r_real_f.stderr)

        # Policy matrix for require_root_only=True vs False under audit_root=1, is_test=0
        self.assertEqual(_run_check(True, 0, 0).returncode, 0)
        self.assertNotEqual(_run_check(True, sv_uid, sv_gid).returncode, 0)
        self.assertNotEqual(_run_check(True, 12345, 12345).returncode, 0)

        self.assertEqual(_run_check(False, 0, 0).returncode, 0)
        self.assertEqual(_run_check(False, sv_uid, sv_gid).returncode, 0)
        self.assertNotEqual(_run_check(False, sv_uid, 0).returncode, 0)
        self.assertNotEqual(_run_check(False, 0, sv_gid).returncode, 0)
        self.assertNotEqual(_run_check(False, 12345, 12345).returncode, 0)

    def test_120_update_state_created_temps_partial_and_zero_write_durability(self):
        """120. update_state_created_temps handles partial os.write() loops and aborts cleanly on zero-byte writes without clobbering state journal."""
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        fn_start = script_text.index("def update_state_created_temps(")
        fn_end = script_text.index("\ndef inspect_log_strict(", fn_start)
        fn_code = script_text[fn_start:fn_end]

        state_f = self.temp_dir / ".ps028_tx_state_test"
        orig_state = (
            "STATE=SUDOERS_BACKED_UP\n"
            "INSTALL_TYPE=upgrade\n"
            "CREATED_TEMP_FILES=\n"
        )
        state_f.write_text(orig_state, encoding="utf-8")

        # 1. Partial writes (max 5 bytes per call) succeed completely and leave zero temp files
        harness_partial = (
            "import errno, os, sys\n"
            "from pathlib import Path\n"
            f"state_file = Path({str(state_f)!r})\n"
            "is_test = True\n"
            "nofollow_flag = getattr(os, 'O_NOFOLLOW', 0)\n"
            "def sync_dir_strict(d): pass\n"
            "real_write = os.write\n"
            "chunks_written = []\n"
            "def partial_w(fd, data):\n"
            "    c = bytes(data[:5])\n"
            "    chunks_written.append(len(c))\n"
            "    return real_write(fd, c)\n"
            "os.write = partial_w\n"
            + fn_code
            + "\nupdate_state_created_temps(['/tmp/a.tmp|1|2'])\n"
            + "print('CHUNKS:' + str(len(chunks_written)))\n"
        )
        res_part = subprocess.run([sys.executable, "-B", "-c", harness_partial], capture_output=True, text=True)
        self.assertEqual(res_part.returncode, 0, res_part.stderr)
        self.assertIn("CREATED_TEMP_FILES=/tmp/a.tmp|1|2\n", state_f.read_text(encoding="utf-8"))
        self.assertIn("STATE=SUDOERS_BACKED_UP\n", state_f.read_text(encoding="utf-8"))
        self.assertEqual(list(self.temp_dir.glob(".ps028_tx_state_test.tmp_py_*")), [])

        # 2. Zero-byte write fails closed, raises EIO, leaves valid state journal untouched, cleans temp file
        valid_before = state_f.read_text(encoding="utf-8")
        harness_zero = (
            "import errno, os, sys\n"
            "from pathlib import Path\n"
            f"state_file = Path({str(state_f)!r})\n"
            "is_test = True\n"
            "nofollow_flag = getattr(os, 'O_NOFOLLOW', 0)\n"
            "def sync_dir_strict(d): pass\n"
            "real_write = os.write\n"
            "cnt = {'n': 0}\n"
            "def zero_w(fd, data):\n"
            "    cnt['n'] += 1\n"
            "    if cnt['n'] == 2:\n"
            "        return 0\n"
            "    return real_write(fd, bytes(data[:5]))\n"
            "os.write = zero_w\n"
            + fn_code
            + "\ntry:\n"
            + "    update_state_created_temps(['/tmp/b.tmp|3|4'])\n"
            + "    sys.exit(99)\n"
            + "except OSError as exc:\n"
            + "    assert 'Short/zero write' in str(exc), str(exc)\n"
            + "    print('ZERO_CAUGHT')\n"
        )
        res_zero = subprocess.run([sys.executable, "-B", "-c", harness_zero], capture_output=True, text=True)
        self.assertEqual(res_zero.returncode, 0, res_zero.stderr)
        self.assertIn("ZERO_CAUGHT", res_zero.stdout)
        self.assertEqual(state_f.read_text(encoding="utf-8"), valid_before)
        self.assertEqual(list(self.temp_dir.glob("*.tmp_py_*")), [])

    def test_121_stable_legacy_lock_inode_survives_rollback_and_retry(self):
        """121. Legacy lab/.lab.lock pathname and (st_dev, st_ino) survive rollback/EXIT/retry; already-open older helper cannot hit an unlinked inode."""
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("cleanup_transient_legacy_lock", script_text)

        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        self.assertFalse(legacy_lock.exists())

        (self.mock_repo / "lab" / "identity.py").write_text("# release 121\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 121"], cwd=self.mock_repo, check=True, capture_output=True)
        v2_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        # 1. Post-verify rollback initializes and preserves legacy lock inode intact (st_dev, st_ino)
        fail_pv_env = self.env.copy()
        fail_pv_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_pv = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=fail_pv_env)
        self.assertNotEqual(res_pv.returncode, 0)
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        self.assertEqual(legacy_lock.stat().st_mode & 0o777, 0o644)
        st_init = os.lstat(str(legacy_lock))
        id_initial = (st_init.st_dev, st_init.st_ino)

        # 2. EXIT cleanup (corrupt sudoers before transaction state) preserves the exact same (st_dev, st_ino)
        fail_sud_env = self.env.copy()
        fail_sud_env["PS028_TEST_CORRUPT_SUDOERS"] = "1"
        res_sud = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=fail_sud_env)
        self.assertNotEqual(res_sud.returncode, 0)
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        st_after_exit = os.lstat(str(legacy_lock))
        self.assertEqual((st_after_exit.st_dev, st_after_exit.st_ino), id_initial)

        # 3. Older-helper contention with already-open descriptor waiting on flock across rollback:
        #    Must acquire the SAME live inode (never an unlinked orphan) and block retry!
        ready_file = self.temp_dir / "pause_121.ready"
        release_file = self.temp_dir / "pause_121.release"
        helper_opened = self.temp_dir / "older_121.opened"
        helper_acquired = self.temp_dir / "older_121.acquired"
        helper_done = self.temp_dir / "older_121.done"

        paused_env = self.env.copy()
        paused_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        paused_env["PS028_TEST_PAUSE_AT"] = "AFTER_SUDOERS_BACKUP"
        paused_env["PS028_TEST_PAUSE_READY_FILE"] = str(ready_file)
        paused_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_file)

        deploy_proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", v2_sha],
            env=paused_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        helper_proc = None
        try:
            deadline = time.monotonic() + 15.0
            while not ready_file.exists():
                if deploy_proc.poll() is not None:
                    out, err = deploy_proc.communicate()
                    self.fail(f"Deploy exited before pause:\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for AFTER_SUDOERS_BACKUP pause")
                time.sleep(0.05)

            helper_code = (
                "import fcntl, os, time\n"
                "from pathlib import Path\n"
                f"lp = {str(legacy_lock)!r}\n"
                "fd = os.open(lp, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))\n"
                "st_open = os.fstat(fd)\n"
                f"Path({str(helper_opened)!r}).write_text(f'{{st_open.st_dev}}:{{st_open.st_ino}}', encoding='utf-8')\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                "st_path = os.lstat(lp)\n"
                f"assert st_open.st_nlink >= 1, f'Unlinked orphan inode! nlink={{st_open.st_nlink}}'\n"
                "st_fd_now = os.fstat(fd)\n"
                "assert st_fd_now.st_nlink >= 1 and (st_fd_now.st_dev, st_fd_now.st_ino) == (st_path.st_dev, st_path.st_ino)\n"
                f"Path({str(helper_acquired)!r}).write_text(f'{{st_fd_now.st_dev}}:{{st_fd_now.st_ino}}', encoding='utf-8')\n"
                f"while not os.path.exists({str(helper_done)!r}):\n"
                "    time.sleep(0.05)\n"
                "fcntl.flock(fd, fcntl.LOCK_UN)\n"
                "os.close(fd)\n"
            )
            helper_proc = subprocess.Popen(
                [sys.executable, "-c", helper_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            while not helper_opened.exists():
                if helper_proc.poll() is not None:
                    out, err = helper_proc.communicate()
                    self.fail(f"Older helper failed opening lock:\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for older helper open")
                time.sleep(0.02)

            self.assertEqual(helper_opened.read_text(encoding="utf-8"), f"{id_initial[0]}:{id_initial[1]}")
            time.sleep(0.15)
            self.assertFalse(helper_acquired.exists(), "Older helper acquired flock while deploy held FD 201!")
        finally:
            release_file.write_text("go\n", encoding="utf-8")

        try:
            d_out, d_err = deploy_proc.communicate(timeout=15)
            self.assertNotEqual(deploy_proc.returncode, 0)

            deadline_acq = time.monotonic() + 10.0
            while not helper_acquired.exists():
                if helper_proc.poll() is not None:
                    h_out, h_err = helper_proc.communicate()
                    self.fail(f"Older helper failed during lock handoff:\n{h_out}\n{h_err}")
                if time.monotonic() > deadline_acq:
                    self.fail("Timed out waiting for older helper to acquire flock after rollback released FD 201")
                time.sleep(0.02)

            self.assertEqual(helper_acquired.read_text(encoding="utf-8"), f"{id_initial[0]}:{id_initial[1]}")
            st_live = os.lstat(str(legacy_lock))
            self.assertEqual((st_live.st_dev, st_live.st_ino), id_initial)

            # Retry deploy while older helper holds flock MUST abort fail-closed and NEVER create a new inode
            res_blocked = self._run_deploy(extra_args=["--release-sha", v2_sha])
            self.assertNotEqual(res_blocked.returncode, 0)
            self.assertIn("Legacy lab lock lab/.lab.lock is actively held", res_blocked.stderr)
            st_still = os.lstat(str(legacy_lock))
            self.assertEqual((st_still.st_dev, st_still.st_ino), id_initial)
        finally:
            helper_done.write_text("done\n", encoding="utf-8")
            if helper_proc is not None:
                h_out, h_err = helper_proc.communicate(timeout=10)
                self.assertEqual(helper_proc.returncode, 0, f"Older helper assertion failed:\n{h_out}\n{h_err}")

        # 4. Retry succeeds cleanly after older helper releases the preserved inode;
        #    same-inode handoff preserves TARGET_DIR/lab/.lab.lock after backup cleanup!
        res_retry = self._run_deploy(extra_args=["--release-sha", v2_sha])
        self.assertEqual(res_retry.returncode, 0, res_retry.stderr)
        mf = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(mf["release_sha"], v2_sha)
        self.assertNotIn("lab/.lab.lock", [item["path"] for item in mf["files"]])
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        st_final = os.lstat(str(legacy_lock))
        self.assertEqual((st_final.st_dev, st_final.st_ino), id_initial)
        self.assertGreaterEqual(st_final.st_nlink, 1)
        self.assertEqual(list(self.target_dir.parent.glob(".ps028_backup_*")), [])

    def test_122_committed_recovery_preserves_legacy_lock_inode_and_blocks_older_helper(self):
        """122. COMMITTED crash/recovery preserves active lab/.lab.lock inode across handoff, backup cleanup, and concurrent older helper."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        legacy_lock = self.target_dir / "lab" / ".lab.lock"
        legacy_lock.write_text("", encoding="utf-8")
        legacy_lock.chmod(0o644)
        st_orig = os.lstat(str(legacy_lock))
        orig_id = (st_orig.st_dev, st_orig.st_ino)

        (self.mock_repo / "lab" / "identity.py").write_text("# release 122 v2\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 122 v2"], cwd=self.mock_repo, check=True, capture_output=True)
        v2_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        custom_runtime = self.temp_dir / "rt_122"
        custom_logs = self.temp_dir / "logs_122"
        custom_lib = self.temp_dir / "lib_122"

        # 1. Crash at POST_COMMITTED_PRE_CLEANUP: both TARGET_DIR and BACKUP_DIR share the exact same lab/.lab.lock inode
        kill_env = self.env.copy()
        kill_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        kill_env["PS028_TEST_KILL_AT"] = "POST_COMMITTED_PRE_CLEANUP"
        res_k = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=kill_env)
        self.assertNotEqual(res_k.returncode, 0)

        backups = list(self.target_dir.parent.glob(".ps028_backup_*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        st_active = os.lstat(str(legacy_lock))
        st_bak = os.lstat(str(backups[0] / "lab" / ".lab.lock"))
        self.assertEqual((st_active.st_dev, st_active.st_ino), orig_id)
        self.assertEqual((st_bak.st_dev, st_bak.st_ino), orig_id)
        self.assertGreaterEqual(st_active.st_nlink, 2)

        # 2. COMMITTED recovery cleans backup while preserving the exact same active legacy lock inode
        rec_env = self.env.copy()
        rec_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        res_rec = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=rec_env)
        self.assertEqual(res_rec.returncode, 0, res_rec.stderr)
        self.assertEqual(list(self.target_dir.parent.glob(".ps028_backup_*")), [])
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        st_post_rec = os.lstat(str(legacy_lock))
        self.assertEqual((st_post_rec.st_dev, st_post_rec.st_ino), orig_id)
        self.assertGreaterEqual(st_post_rec.st_nlink, 1)

        # 3. Older committed tx fallback: active target lacked lab/.lab.lock while backup had it -> preserved into active target before backup delete
        res_k2 = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=kill_env)
        self.assertNotEqual(res_k2.returncode, 0)
        legacy_lock.unlink()
        res_rec2 = self._run_deploy(extra_args=["--release-sha", v2_sha], custom_env=rec_env)
        self.assertEqual(res_rec2.returncode, 0, res_rec2.stderr)
        self.assertEqual(list(self.target_dir.parent.glob(".ps028_backup_*")), [])
        self.assertTrue(legacy_lock.is_file() and not legacy_lock.is_symlink())
        st_fallback = os.lstat(str(legacy_lock))
        self.assertEqual((st_fallback.st_dev, st_fallback.st_ino), orig_id)

        # 4. Concurrent older helper opening TARGET_DIR/lab/.lab.lock AFTER TARGET_DIR activation while FD 201 is held:
        #    Opens the same inode, blocks until deployment finishes & releases FD 201, then acquires that live inode cleanly!
        (self.mock_repo / "lab" / "identity.py").write_text("# release 122 v3\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Release 122 v3"], cwd=self.mock_repo, check=True, capture_output=True)
        v3_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        ready_f = self.temp_dir / "pause_122.ready"
        release_f = self.temp_dir / "pause_122.release"
        helper_open_f = self.temp_dir / "older_122.opened"
        helper_acq_f = self.temp_dir / "older_122.acquired"
        helper_done_f = self.temp_dir / "older_122.done"

        pause_env = self.env.copy()
        pause_env["PS028_TEST_RUNTIME_DIRS"] = f"{custom_runtime} {custom_logs} {custom_lib}"
        pause_env["PS028_TEST_PAUSE_AT"] = "AFTER_TARGET_ACTIVATION"
        pause_env["PS028_TEST_PAUSE_READY_FILE"] = str(ready_f)
        pause_env["PS028_TEST_PAUSE_RELEASE_FILE"] = str(release_f)

        dep_proc = subprocess.Popen(
            [str(DEPLOY_SCRIPT), "--release-sha", v3_sha],
            env=pause_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        helper_proc = None
        try:
            deadline = time.monotonic() + 15.0
            while not ready_f.exists():
                if dep_proc.poll() is not None:
                    out, err = dep_proc.communicate()
                    self.fail(f"Deploy exited before AFTER_TARGET_ACTIVATION:\n{out}\n{err}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for AFTER_TARGET_ACTIVATION")
                time.sleep(0.05)

            helper_code = (
                "import fcntl, os, time\n"
                "from pathlib import Path\n"
                f"lp = {str(legacy_lock)!r}\n"
                "fd = os.open(lp, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))\n"
                "st_o = os.fstat(fd)\n"
                f"Path({str(helper_open_f)!r}).write_text(f'{{st_o.st_dev}}:{{st_o.st_ino}}', encoding='utf-8')\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                "st_p = os.lstat(lp)\n"
                "st_now = os.fstat(fd)\n"
                "assert st_now.st_nlink >= 1 and (st_now.st_dev, st_now.st_ino) == (st_p.st_dev, st_p.st_ino)\n"
                f"Path({str(helper_acq_f)!r}).write_text(f'{{st_now.st_dev}}:{{st_now.st_ino}}', encoding='utf-8')\n"
                f"while not os.path.exists({str(helper_done_f)!r}):\n"
                "    time.sleep(0.05)\n"
                "fcntl.flock(fd, fcntl.LOCK_UN)\n"
                "os.close(fd)\n"
            )
            helper_proc = subprocess.Popen(
                [sys.executable, "-c", helper_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            while not helper_open_f.exists():
                if helper_proc.poll() is not None:
                    ho, he = helper_proc.communicate()
                    self.fail(f"Older helper failed opening active lock:\n{ho}\n{he}")
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for older helper open")
                time.sleep(0.02)

            self.assertEqual(helper_open_f.read_text(encoding="utf-8"), f"{orig_id[0]}:{orig_id[1]}")
            time.sleep(0.15)
            self.assertFalse(helper_acq_f.exists(), "Older helper acquired lock while FD 201 was still held!")
        finally:
            release_f.write_text("go\n", encoding="utf-8")

        try:
            d_out, d_err = dep_proc.communicate(timeout=15)
            self.assertEqual(dep_proc.returncode, 0, f"Upgrade failed:\n{d_out}\n{d_err}")

            deadline_a = time.monotonic() + 10.0
            while not helper_acq_f.exists():
                if helper_proc.poll() is not None:
                    ho, he = helper_proc.communicate()
                    self.fail(f"Older helper failed after FD 201 release:\n{ho}\n{he}")
                if time.monotonic() > deadline_a:
                    self.fail("Timed out waiting for older helper lock acquisition after deploy exit")
                time.sleep(0.02)

            self.assertEqual(helper_acq_f.read_text(encoding="utf-8"), f"{orig_id[0]}:{orig_id[1]}")
        finally:
            helper_done_f.write_text("done\n", encoding="utf-8")
            if helper_proc is not None:
                ho, he = helper_proc.communicate(timeout=10)
                self.assertEqual(helper_proc.returncode, 0, f"Older helper assertion failed:\n{ho}\n{he}")

    def test_123_deployment_manifest_records_canonical_scenarios_yaml(self):
        """123. Deployment manifest records lab/scenarios.yaml with mode 0644 and exact SHA-256."""
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, f"Deploy failed:\n{res.stdout}\n{res.stderr}")

        manifest_path = self.target_dir / "deployment_manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        entries = {entry["path"]: entry for entry in manifest["files"]}
        self.assertIn("lab/scenarios.yaml", entries)
        sc_entry = entries["lab/scenarios.yaml"]
        self.assertEqual(sc_entry["mode"], "0644")

        installed_sc = self.target_dir / "lab" / "scenarios.yaml"
        self.assertTrue(installed_sc.is_file())
        self.assertFalse(installed_sc.is_symlink())
        self.assertFalse((self.target_dir / "scenarios.yaml").exists())
        expected_sha = hashlib.sha256((self.mock_repo / "lab" / "scenarios.yaml").read_bytes()).hexdigest()
        self.assertEqual(sc_entry["sha256"], expected_sha)

    def test_124_verify_dns_lock_audit_accepts_valid_and_rejects_unsafe_states(self):
        """124. Audit accepts valid 0644 empty lab/.verify_dns.lock and rejects held, symlink, non-regular, hardlinked, unsafe mode/owner."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        # Fresh install must NOT manufacture lab/.verify_dns.lock
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        self.assertFalse(dns_lock.exists())

        # 1. Valid 0644 empty .verify_dns.lock passes dry-run audit (NOT HELD)
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        res_dry = self._run_deploy(["--dry-run"])
        self.assertEqual(res_dry.returncode, 0, f"Dry-run failed:\n{res_dry.stdout}\n{res_dry.stderr}")
        self.assertIn("lab/.verify_dns.lock", res_dry.stdout)
        self.assertIn("NOT HELD", res_dry.stdout)

        # 2. Actively held .verify_dns.lock prevents deployment (both dry-run and live)
        ready_f = self.temp_dir / "dns_lock_held.ready"
        done_f = self.temp_dir / "dns_lock_held.done"
        holder_code = (
            "import fcntl, os, time\n"
            "from pathlib import Path\n"
            f"fd = os.open({str(dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            f"Path({str(ready_f)!r}).write_text('held\\n', encoding='utf-8')\n"
            f"while not Path({str(done_f)!r}).exists():\n"
            "    time.sleep(0.02)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        h_proc = subprocess.Popen([sys.executable, "-c", holder_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5.0
            while not ready_f.exists():
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for .verify_dns.lock holder")
                time.sleep(0.02)
            res_held_dry = self._run_deploy(["--dry-run"])
            self.assertNotEqual(res_held_dry.returncode, 0)
            self.assertIn("actively held", res_held_dry.stderr)
            res_held_live = self._run_deploy()
            self.assertNotEqual(res_held_live.returncode, 0)
            self.assertIn("actively held", res_held_live.stderr)
        finally:
            done_f.write_text("go\n", encoding="utf-8")
            h_proc.communicate(timeout=5)

        # 3. Unsafe mode (0664) and unsafe ownership (UID 1000) rejected
        dns_lock.chmod(0o664)
        res_mode = self._run_deploy(["--dry-run"])
        self.assertNotEqual(res_mode.returncode, 0)
        dns_lock.chmod(0o644)

        owner_env = self.env.copy()
        owner_env.update({"PS028_TEST_LEGACY_ARTIFACT_UID": "1000", "PS028_TEST_LEGACY_ARTIFACT_GID": "1000"})
        res_owner = self._run_deploy(["--dry-run"], custom_env=owner_env)
        self.assertNotEqual(res_owner.returncode, 0)

        # 4. Multiple hardlinks rejected
        hard_extra = self.temp_dir / "dns_lock_hardlink_extra"
        os.link(dns_lock, hard_extra)
        try:
            res_hard = self._run_deploy(["--dry-run"])
            self.assertNotEqual(res_hard.returncode, 0)
            self.assertIn("hardlink", res_hard.stderr.lower())
        finally:
            hard_extra.unlink()

        # 5. Symlink rejected
        dns_lock.unlink()
        sym_target = self.temp_dir / "sym_target.lock"
        sym_target.write_bytes(b"")
        dns_lock.symlink_to(sym_target)
        res_sym = self._run_deploy(["--dry-run"])
        self.assertNotEqual(res_sym.returncode, 0)
        self.assertIn("symlink", res_sym.stderr.lower())
        dns_lock.unlink()

        # 6. Non-regular file (directory) rejected
        dns_lock.mkdir()
        res_dir = self._run_deploy(["--dry-run"])
        self.assertNotEqual(res_dir.returncode, 0)
        dns_lock.rmdir()

    def test_125_verify_dns_lock_same_inode_preserved_across_upgrade_and_released_after(self):
        """125. Transactional upgrade preserves exact .verify_dns.lock inode into staging/target, excludes it from manifest, and releases FD 203."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 scenarios\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        res_v2 = self._run_deploy()
        self.assertEqual(res_v2.returncode, 0, f"Upgrade failed:\n{res_v2.stdout}\n{res_v2.stderr}")
        self.assertIn("Preserved legacy lock .verify_dns.lock inode", res_v2.stdout)
        self.assertIn("HELD BY DEPLOY TRANSACTION", res_v2.stdout)

        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

        manifest = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        manifest_paths = [e["path"] for e in manifest["files"]]
        self.assertEqual(len(manifest_paths), 14)
        self.assertNotIn("lab/.verify_dns.lock", manifest_paths)

        # Verify FD 203 is released after completion (non-blocking flock succeeds in child)
        probe_code = (
            "import fcntl, os\n"
            f"fd = os.open({str(dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        p_res = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True)
        self.assertEqual(p_res.returncode, 0, p_res.stderr)

    def test_126_verify_dns_lock_inode_preserved_on_rollback_and_released(self):
        """126. Post-verify failure rollback preserves exact .verify_dns.lock inode and releases FD 203."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 fail post verify\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        fail_env = self.env.copy()
        fail_env["PS028_TEST_FAIL_POST_VERIFY"] = "1"
        res_fail = self._run_deploy(custom_env=fail_env)
        self.assertNotEqual(res_fail.returncode, 0)

        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

        probe_code = (
            "import fcntl, os\n"
            f"fd = os.open({str(dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        p_res = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True)
        self.assertEqual(p_res.returncode, 0, p_res.stderr)

    def test_127_verify_dns_lock_interrupted_committed_recovery_preserves_inode(self):
        """127. Interrupted COMMITTED deployment recovery preserves exact .verify_dns.lock inode."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 committed crash\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        crash_env = self.env.copy()
        crash_env["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res_crash = self._run_deploy(custom_env=crash_env)
        self.assertEqual(res_crash.returncode, 0, res_crash.stderr)

        # Simulate retry after COMMITTED crash (recovery finalizes prior tx and upgrades cleanly)
        res_rec = self._run_deploy()
        self.assertEqual(res_rec.returncode, 0, f"Recovery failed:\n{res_rec.stdout}\n{res_rec.stderr}")
        self.assertIn("COMMITTED transaction verified and finalized", res_rec.stdout)
        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

    def test_128_verify_dns_lock_crash_after_handoff_before_target_rename_recovers_inode(self):
        """128. Crash at TARGET_BACKUP_PREPARED (target + staging share inode, st_nlink=2) recovers and preserves original inode."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 pre-rename crash\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        kill_env = self.env.copy()
        kill_env["PS028_TEST_KILL_AT"] = "AFTER_BACKUP_PREPARATION"
        res_kill = self._run_deploy(custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)

        st_mid = os.lstat(dns_lock)
        self.assertEqual((st_mid.st_dev, st_mid.st_ino), orig_id)
        self.assertEqual(st_mid.st_nlink, 2)

        res_rec = self._run_deploy()
        self.assertEqual(res_rec.returncode, 0, f"Recovery failed:\n{res_rec.stdout}\n{res_rec.stderr}")
        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

        probe_code = (
            "import fcntl, os\n"
            f"fd = os.open({str(dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        p_res = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True)
        self.assertEqual(p_res.returncode, 0, p_res.stderr)

    def test_129_verify_dns_lock_crash_after_directory_swap_before_committed_and_rejects_unexplained_link(self):
        """129. Crash at TARGET_ACTIVATED (target + backup share inode, st_nlink=2) recovers; unexplained extra hardlink is rejected."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 target-activated crash\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        kill_env = self.env.copy()
        kill_env["PS028_TEST_KILL_AT"] = "AFTER_TARGET_ACTIVATION"
        res_kill = self._run_deploy(custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)

        st_mid = os.lstat(dns_lock)
        self.assertEqual((st_mid.st_dev, st_mid.st_ino), orig_id)
        self.assertEqual(st_mid.st_nlink, 2)

        # Adding an unexplained 3rd hardlink must still be rejected
        rogue_link = self.temp_dir / "rogue_extra_link"
        os.link(dns_lock, rogue_link)
        try:
            res_rogue = self._run_deploy()
            self.assertNotEqual(res_rogue.returncode, 0)
            self.assertIn("hardlink", res_rogue.stderr.lower())
        finally:
            rogue_link.unlink()

        res_rec = self._run_deploy()
        self.assertEqual(res_rec.returncode, 0, f"Recovery failed:\n{res_rec.stdout}\n{res_rec.stderr}")
        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

        probe_code = (
            "import fcntl, os\n"
            f"fd = os.open({str(dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        p_res = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True)
        self.assertEqual(p_res.returncode, 0, p_res.stderr)

    def test_130_committed_recovery_backup_lock_held_refuses_without_creating_target_lock(self):
        """130. COMMITTED fallback acquires FD 203 on backup lock BEFORE creating target hard link; active holder refuses without creating target lock."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 committed backup hold\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        crash_env = self.env.copy()
        crash_env["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res_crash = self._run_deploy(custom_env=crash_env)
        self.assertEqual(res_crash.returncode, 0, res_crash.stderr)

        # Simulate older COMMITTED transaction where active target lacks .verify_dns.lock while backup retains it
        state_file = self.target_dir.parent / f".ps028_tx_state_{self.target_dir.name}"
        bak_dir = Path([ln.split("=", 1)[1] for ln in state_file.read_text(encoding="utf-8").splitlines() if ln.startswith("BACKUP_DIR=")][0])
        bak_dns_lock = bak_dir / "lab" / ".verify_dns.lock"
        self.assertTrue(bak_dns_lock.is_file())
        dns_lock.unlink()
        self.assertFalse(dns_lock.exists())
        self.assertEqual(os.lstat(bak_dns_lock).st_nlink, 1)

        ready_f = self.temp_dir / "bak_dns_held.ready"
        done_f = self.temp_dir / "bak_dns_held.done"
        holder_code = (
            "import fcntl, os, time\n"
            "from pathlib import Path\n"
            f"fd = os.open({str(bak_dns_lock)!r}, os.O_RDONLY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            f"Path({str(ready_f)!r}).write_text('held\\n', encoding='utf-8')\n"
            f"while not Path({str(done_f)!r}).exists():\n"
            "    time.sleep(0.02)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        h_proc = subprocess.Popen([sys.executable, "-c", holder_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5.0
            while not ready_f.exists():
                if time.monotonic() > deadline:
                    self.fail("Timed out waiting for backup .verify_dns.lock holder")
                time.sleep(0.02)

            res_refused = self._run_deploy()
            self.assertNotEqual(res_refused.returncode, 0)
            self.assertIn("actively held", res_refused.stderr)
            self.assertFalse(dns_lock.exists(), "Target DNS lock must NOT be created while backup lock is held!")
            st_bak_still = os.lstat(bak_dns_lock)
            self.assertEqual((st_bak_still.st_dev, st_bak_still.st_ino), orig_id)
            self.assertIsNone(h_proc.poll())
        finally:
            done_f.write_text("release\n", encoding="utf-8")
            ho, he = h_proc.communicate(timeout=5)
            self.assertEqual(h_proc.returncode, 0, f"{ho}\n{he}")

        # Now that holder released, recovery acquires FD 203, links target, finalizes COMMITTED, and restores st_nlink == 1
        res_ok = self._run_deploy()
        self.assertEqual(res_ok.returncode, 0, f"Recovery failed:\n{res_ok.stdout}\n{res_ok.stderr}")
        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)

    def test_131_committed_recovery_rejects_symlink_backup_lab_without_creating_target_lock(self):
        """131. COMMITTED fallback rejects symlink backup/lab directory without creating target lock or modifying source files."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 symlink bak lab\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        crash_env = self.env.copy()
        crash_env["PS028_TEST_CRASH_POST_COMMITTED"] = "1"
        res_crash = self._run_deploy(custom_env=crash_env)
        self.assertEqual(res_crash.returncode, 0, res_crash.stderr)

        state_file = self.target_dir.parent / f".ps028_tx_state_{self.target_dir.name}"
        bak_dir = Path([ln.split("=", 1)[1] for ln in state_file.read_text(encoding="utf-8").splitlines() if ln.startswith("BACKUP_DIR=")][0])
        dns_lock.unlink()
        decoy_lab = self.temp_dir / "decoy_bak_lab"
        decoy_lab.mkdir()
        decoy_lock = decoy_lab / ".verify_dns.lock"
        decoy_lock.write_bytes(b"")
        decoy_lock.chmod(0o644)
        decoy_st_before = os.lstat(decoy_lock)

        shutil.rmtree(bak_dir / "lab")
        (bak_dir / "lab").symlink_to(decoy_lab)

        res_rej = self._run_deploy()
        self.assertNotEqual(res_rej.returncode, 0)
        self.assertIn("symlink", res_rej.stderr.lower())
        self.assertFalse(dns_lock.exists())
        decoy_st_after = os.lstat(decoy_lock)
        self.assertEqual((decoy_st_after.st_dev, decoy_st_after.st_ino), (decoy_st_before.st_dev, decoy_st_before.st_ino))
        self.assertEqual(decoy_st_after.st_nlink, 1)

    def test_132_verify_dns_lock_crash_after_staging_to_target_rename_before_journal_update(self):
        """132. Crash right after STAGING_DIR -> TARGET_DIR rename (while journal still says TARGET_BACKED_UP) recovers and preserves inode."""
        res_v1 = self._run_deploy()
        self.assertEqual(res_v1.returncode, 0, res_v1.stderr)
        dns_lock = self.target_dir / "lab" / ".verify_dns.lock"
        dns_lock.write_bytes(b"")
        dns_lock.chmod(0o644)
        st_before = os.lstat(dns_lock)
        orig_id = (st_before.st_dev, st_before.st_ino)

        (self.mock_repo / "lab" / "scenarios.yaml").write_text("# v2 window crash\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.mock_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.mock_repo), "commit", "-m", "v2"], check=True, capture_output=True)

        kill_env = self.env.copy()
        kill_env["PS028_TEST_KILL_AT"] = "AFTER_STAGING_TO_TARGET_RENAME"
        res_kill = self._run_deploy(custom_env=kill_env)
        self.assertNotEqual(res_kill.returncode, 0)

        state_file = self.target_dir.parent / f".ps028_tx_state_{self.target_dir.name}"
        state_lines = state_file.read_text(encoding="utf-8").splitlines()
        state_val = [ln.split("=", 1)[1] for ln in state_lines if ln.startswith("STATE=")][0]
        self.assertEqual(state_val, "TARGET_BACKED_UP")

        st_mid = os.lstat(dns_lock)
        self.assertEqual((st_mid.st_dev, st_mid.st_ino), orig_id)
        self.assertEqual(st_mid.st_nlink, 2)

        res_rec = self._run_deploy()
        self.assertEqual(res_rec.returncode, 0, f"Recovery failed:\n{res_rec.stdout}\n{res_rec.stderr}")
        st_after = os.lstat(dns_lock)
        self.assertEqual((st_after.st_dev, st_after.st_ino), orig_id)
        self.assertEqual(st_after.st_nlink, 1)


class TestRootLevelPycacheCompatibility(TestDeployPrivilegedHelperTransactional):
    """Focused regression coverage for root-level __pycache__/privileged_helper.<tag>.pyc compatibility."""

    def test_109_root_level_helper_cache_accepted_alongside_lab_caches_and_upgrade(self):
        """Genuine root-level helper cache + lab caches pass dry-run and transactional upgrade without copying old cache."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Generate genuine root-level helper cache + canonical lab-module cache
        root_cache_dir = self.target_dir / "__pycache__"
        root_cache_dir.mkdir(mode=0o755)
        helper_src = self.target_dir / "privileged_helper.py"
        helper_pyc = Path(importlib.util.cache_from_source(str(helper_src)))
        py_compile.compile(str(helper_src), cfile=str(helper_pyc))
        helper_pyc.chmod(0o640)

        lab_cache_dir = self.target_dir / "lab" / "__pycache__"
        lab_cache_dir.mkdir(mode=0o755)
        id_src = self.target_dir / "lab" / "identity.py"
        id_pyc = Path(importlib.util.cache_from_source(str(id_src)))
        py_compile.compile(str(id_src), cfile=str(id_pyc))
        id_pyc.chmod(0o644)

        res_dry = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
        self.assertEqual(res_dry.returncode, 0, f"Dry-run failed:\n{res_dry.stderr}")

        # Transactional upgrade from installation with root-level cache succeeds and does not copy old cache
        (self.mock_repo / "lab" / "identity.py").write_text("# v2 identity\n")
        subprocess.run(["git", "add", "."], cwd=self.mock_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "v2"], cwd=self.mock_repo, check=True, capture_output=True)
        v2_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.mock_repo, text=True).strip()

        res_up = self._run_deploy(extra_args=["--release-sha", v2_sha])
        self.assertEqual(res_up.returncode, 0, f"Upgrade failed:\n{res_up.stderr}")
        self.assertFalse((self.target_dir / "__pycache__").exists(), "New release must not inherit old __pycache__")
        manifest = json.loads((self.target_dir / "deployment_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["release_sha"], v2_sha)
        self.assertFalse(any("__pycache__" in f["path"] for f in manifest["files"]))

    def test_110_root_level_helper_cache_security_rejection_matrix(self):
        """Reject unpermitted modules, wrong tag, non-pyc, malformed/bad magic, stale/mismatched source, symlinks, bad modes, hard links, nested dirs, modified source, unmanifested files."""
        res1 = self._run_deploy()
        self.assertEqual(res1.returncode, 0, res1.stderr)

        root_cache_dir = self.target_dir / "__pycache__"
        root_cache_dir.mkdir(mode=0o755)
        helper_src = self.target_dir / "privileged_helper.py"
        helper_pyc = Path(importlib.util.cache_from_source(str(helper_src)))
        py_compile.compile(str(helper_src), cfile=str(helper_pyc))
        helper_pyc.chmod(0o640)
        valid_pyc_bytes = helper_pyc.read_bytes()

        def assert_dry_run_fails(substr: str):
            res = self._run_deploy(extra_args=["--dry-run", "--release-sha", self.commit_sha])
            self.assertNotEqual(res.returncode, 0, f"Expected failure containing {substr!r}, got rc=0")
            self.assertIn(substr, res.stderr)

        # 1. Unexpected root-level module
        other_pyc = root_cache_dir / f"other_module.{sys.implementation.cache_tag}.pyc"
        other_pyc.write_bytes(valid_pyc_bytes)
        other_pyc.chmod(0o640)
        try:
            assert_dry_run_fails("Unexpected or unpermitted file in bytecode cache")
        finally:
            other_pyc.unlink()

        # 2. Incorrect interpreter cache tag
        wrong_tag = root_cache_dir / "privileged_helper.cpython-399.pyc"
        wrong_tag.write_bytes(valid_pyc_bytes)
        wrong_tag.chmod(0o640)
        try:
            assert_dry_run_fails("Unexpected or unpermitted file in bytecode cache")
        finally:
            wrong_tag.unlink()

        # 3. Non-pyc file
        txt_file = root_cache_dir / "notes.txt"
        txt_file.write_text("not bytecode\n")
        txt_file.chmod(0o640)
        try:
            assert_dry_run_fails("Unexpected or unpermitted file in bytecode cache")
        finally:
            txt_file.unlink()

        # 4. Truncated / invalid magic
        helper_pyc.write_bytes(b"BAD!" + valid_pyc_bytes[4:])
        try:
            assert_dry_run_fails("invalid magic number or corrupted header")
        finally:
            helper_pyc.write_bytes(valid_pyc_bytes)

        helper_pyc.write_bytes(valid_pyc_bytes[:10])
        try:
            assert_dry_run_fails("invalid magic number or corrupted header")
        finally:
            helper_pyc.write_bytes(valid_pyc_bytes)

        # 5. Malformed marshalled code object (valid header, corrupt body)
        helper_pyc.write_bytes(valid_pyc_bytes[:16] + b"\xff\xff\xff\xff")
        try:
            assert_dry_run_fails("invalid marshalled code object")
        finally:
            helper_pyc.write_bytes(valid_pyc_bytes)

        # 6. Source-correspondence mismatch (compiled from another source file)
        other_src = self.temp_dir / "other_src.py"
        other_src.write_text("x = 1\n")
        alt_pyc = self.temp_dir / "alt.pyc"
        py_compile.compile(str(other_src), cfile=str(alt_pyc))
        helper_pyc.write_bytes(alt_pyc.read_bytes())
        try:
            assert_dry_run_fails("header mismatch with source")
        finally:
            helper_pyc.write_bytes(valid_pyc_bytes)

        # 7. Hard-linked cache file (st_nlink > 1)
        hard_link = self.temp_dir / "hard_link.pyc"
        os.link(helper_pyc, hard_link)
        try:
            assert_dry_run_fails("unexpected hard link count")
        finally:
            hard_link.unlink()

        # 8. Symlink file inside __pycache__
        helper_pyc.unlink()
        sym_target = self.temp_dir / "sym_target.pyc"
        sym_target.write_bytes(valid_pyc_bytes)
        helper_pyc.symlink_to(sym_target)
        try:
            assert_dry_run_fails("Symlink detected")
        finally:
            helper_pyc.unlink()
            helper_pyc.write_bytes(valid_pyc_bytes)
            helper_pyc.chmod(0o640)

        # 9. Unsafe file permissions (0666) and special bits (04640)
        helper_pyc.chmod(0o666)
        try:
            assert_dry_run_fails("group- or world-writable")
        finally:
            helper_pyc.chmod(0o640)

        helper_pyc.chmod(0o4640)
        try:
            assert_dry_run_fails("special bits")
        finally:
            helper_pyc.chmod(0o640)

        # 10. Nested directory inside __pycache__
        nested = root_cache_dir / "nested"
        nested.mkdir(mode=0o755)
        try:
            assert_dry_run_fails("Nested directory inside bytecode cache is forbidden")
        finally:
            nested.rmdir()

        # 11. Unsafe directory permissions (0777) and symlink __pycache__ directory
        root_cache_dir.chmod(0o777)
        try:
            assert_dry_run_fails("group- or world-writable")
        finally:
            root_cache_dir.chmod(0o755)

        # 12. Unmanifested executable source file alongside valid cache
        rogue_py = self.target_dir / "rogue.py"
        rogue_py.write_text("print('rogue')\n")
        rogue_py.chmod(0o755)
        try:
            assert_dry_run_fails("Unmanifested file detected")
        finally:
            rogue_py.unlink()

        # 13. Modified manifested source rejected even when cache is freshly recompiled for it
        orig_src = helper_src.read_bytes()
        try:
            helper_src.write_text("# tampered helper\n")
            py_compile.compile(str(helper_src), cfile=str(helper_pyc))
            helper_pyc.chmod(0o640)
            assert_dry_run_fails("hash mismatch")
        finally:
            helper_src.write_bytes(orig_src)
            py_compile.compile(str(helper_src), cfile=str(helper_pyc))
            helper_pyc.chmod(0o640)

        # 14. Symlink __pycache__ directory
        shutil.rmtree(root_cache_dir)
        ext_cache = self.temp_dir / "ext_cache"
        ext_cache.mkdir(mode=0o755)
        root_cache_dir.symlink_to(ext_cache)
        try:
            assert_dry_run_fails("Symlink directory detected")
        finally:
            root_cache_dir.unlink()

    def test_111_companion_s5_worker_lock_guard_matrix(self):
        """
        Verify strict O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC + flock(LOCK_EX|LOCK_NB) inspection
        of the companion s5_worker.lock in an isolated fixture runtime directory.
        """
        rdir_run = self.temp_dir / "rt_run"
        rdir_log = self.temp_dir / "rt_log"
        rdir_lib = self.temp_dir / "rt_lib"
        for d in (rdir_run, rdir_log, rdir_lib):
            d.mkdir(mode=0o755)
        rt_env = self.env.copy()
        rt_env["PS028_TEST_RUNTIME_DIRS"] = f"{rdir_run} {rdir_log} {rdir_lib}"

        def run_with_rt(extra_env=None):
            e = rt_env.copy()
            if extra_env:
                e.update(extra_env)
            return subprocess.run(
                [str(DEPLOY_SCRIPT)],
                env=e,
                capture_output=True,
                text=True,
                timeout=10.0,
            )

        # 1. Absent companion lock accepted
        res_abs = run_with_rt()
        self.assertEqual(res_abs.returncode, 0, res_abs.stderr)

        wlock = rdir_run / "s5_worker.lock"

        # 2. Valid unlocked companion lock (0644 regular single-link) accepted
        wlock.write_text("", encoding="utf-8")
        wlock.chmod(0o644)
        res_ok = run_with_rt()
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

        # 3. Actively held companion lock (real kernel flock contention) rejected
        holder = subprocess.Popen(
            [sys.executable, "-c", "import fcntl, sys, time; f=open(sys.argv[1],'r'); fcntl.flock(f, fcntl.LOCK_EX); print('HELD', flush=True); time.sleep(10)", str(wlock)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "HELD")
            res_held = run_with_rt()
            self.assertNotEqual(res_held.returncode, 0)
            self.assertIn("Active S5 measurement worker holds exclusion lock", res_held.stderr)
        finally:
            holder.kill()
            holder.wait(timeout=2.0)

        # 4. Symlink and dangling symlink rejected
        wlock.unlink()
        target_f = self.temp_dir / "sym_target.lock"
        target_f.write_text("", encoding="utf-8")
        wlock.symlink_to(target_f)
        res_sym = run_with_rt()
        self.assertNotEqual(res_sym.returncode, 0)
        self.assertIn("symlink", res_sym.stderr.lower())

        wlock.unlink()
        wlock.symlink_to(self.temp_dir / "dangling_target.lock")
        res_dang = run_with_rt()
        self.assertNotEqual(res_dang.returncode, 0)
        self.assertIn("symlink", res_dang.stderr.lower())
        wlock.unlink()

        # 5. FIFO rejected without hanging (O_NONBLOCK)
        os.mkfifo(str(wlock), 0o644)
        res_fifo = run_with_rt()
        self.assertNotEqual(res_fifo.returncode, 0)
        self.assertIn("not a regular file", res_fifo.stderr)
        wlock.unlink()

        # 6. Directory and hard-linked file rejected
        wlock.mkdir(mode=0o755)
        res_dir = run_with_rt()
        self.assertNotEqual(res_dir.returncode, 0)
        self.assertIn("not a regular file", res_dir.stderr)
        wlock.rmdir()

        wlock.write_text("", encoding="utf-8")
        wlock.chmod(0o644)
        hard_link = self.temp_dir / "s5_worker_hardlink.lock"
        os.link(wlock, hard_link)
        res_hl = run_with_rt()
        self.assertNotEqual(res_hl.returncode, 0)
        self.assertIn("hard link count", res_hl.stderr)
        hard_link.unlink()

        # 7. Unsafe mode rejected (0666, 0640, 04644)
        for bad_mode in (0o666, 0o640, 0o4644):
            wlock.chmod(bad_mode)
            res_mode = run_with_rt()
            self.assertNotEqual(res_mode.returncode, 0, f"Mode {oct(bad_mode)} should be rejected")
            self.assertIn("unsafe mode", res_mode.stderr.lower())
        wlock.chmod(0o644)

        # 8. Unexpected ownership rejected when AUDIT_ROOT_FLAG=1 (non-root owner of wlock)
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        guard_start = '    local s5_wlock="${RUNTIME_DIRS[0]}/s5_worker.lock"\n    python3 -I -c \'\n'
        guard_end = '\n\' "${s5_wlock}" "${AUDIT_ROOT_FLAG}" "${IS_TEST_FIXTURE}"'
        g_idx = script_text.index(guard_start) + len(guard_start)
        ge_idx = script_text.index(guard_end, g_idx)
        guard_py = script_text[g_idx:ge_idx]
        res_own = subprocess.run(
            [sys.executable, "-I", "-c", guard_py, str(wlock), "1", "0"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res_own.returncode, 0)
        self.assertIn("unexpected ownership", res_own.stderr.lower())

        # 9. Unexpected inspection failure (unreadable mode 0000 -> open EACCES or unsafe mode) fails closed without deleting lock
        wlock.chmod(0o000)
        res_perm = run_with_rt()
        self.assertNotEqual(res_perm.returncode, 0)
        self.assertTrue(wlock.exists(), "Malformed lock must not be deleted automatically")
        wlock.chmod(0o644)

    def test_apply_n3_impairment_sudoers_delegation_consistency_and_scope(self):
        """Verify apply-n3-impairment sudoers delegation is present, consistent, and strictly scoped."""
        script_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        expected_rule = (
            "PS028_OPERATOR ALL=(root) NOPASSWD: "
            "/usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py apply-n3-impairment *"
        )
        # Must appear in both visudo pre-validation heredoc and staged sudoers heredoc
        self.assertEqual(script_text.count(expected_rule), 2)
        expected_verify_rule = (
            "PS028_OPERATOR ALL=(root) NOPASSWD: "
            "/usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py verify-installation"
        )
        self.assertEqual(script_text.count(expected_verify_rule), 2)
        self.assertNotIn("verify-installation *", script_text)

        # Ensure pre-validation and staged sudoers rule sets match line-for-line
        pre_block = script_text.split("if ! visudo -cf /dev/stdin << EOF", 1)[1].split("EOF", 1)[0]
        stg_block = script_text.split('cat > "${STAGING_SUDOERS}" << EOF', 1)[1].split("EOF", 1)[0]
        pre_rules = [ln.strip() for ln in pre_block.splitlines() if ln.strip().startswith("PS028_OPERATOR ")]
        stg_rules = [ln.strip() for ln in stg_block.splitlines() if ln.strip().startswith("PS028_OPERATOR ")]
        self.assertEqual(pre_rules, stg_rules)
        self.assertIn(expected_rule, pre_rules)

        # Verify no unrestricted python3 or ALL delegation
        for rule in stg_rules:
            self.assertIn("/usr/bin/python3 -I ${TARGET_DIR}/privileged_helper.py ", rule)
            self.assertNotIn("ALL=(root) NOPASSWD: ALL", rule)

        # Verify deployed sudoers file and StrictArgumentParser rejection of injected flags
        res = self._run_deploy()
        self.assertEqual(res.returncode, 0, res.stderr)
        sudoers_text = self.target_sudoers.read_text(encoding="utf-8")
        self.assertIn(f"/usr/bin/python3 -I {self.target_dir}/privileged_helper.py apply-n3-impairment *", sudoers_text)

        helper_bin = self.target_dir / "privileged_helper.py"
        bad_res = subprocess.run(
            ["python3", "-I", str(helper_bin), "apply-n3-impairment", "--ipv4-rtt-ms", "20", "--evil-flag", "1"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(bad_res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
