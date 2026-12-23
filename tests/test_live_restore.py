"""Live restore tests for dashboard BackupManager."""
from __future__ import annotations

import io
import json
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

from helpers import fresh_config_dir
from bootstrap import build_context
import maintenance


class LiveRestoreTests(unittest.TestCase):
    def setUp(self):
        self.cfg = Path(fresh_config_dir())
        self.ctx = build_context(start_managers=True)
        self.bm = maintenance.BackupManager(self.ctx)

    def _make_backup(self, profile="development", display_name="OrigNode"):
        self.ctx.config.save({"display_name": display_name})
        self.ctx.policy.save({"profile": profile})
        return self.bm.create(reason="test")

    def _evil_tar(self, name, members):
        bd = self.cfg / "backups"
        bd.mkdir(exist_ok=True)
        p = bd / f"{name}.tar.gz"
        with tarfile.open(p, "w:gz") as tar:
            for mname, mdata, mtype, linkname in members:
                info = tarfile.TarInfo(name=mname)
                info.size = len(mdata)
                info.type = mtype
                if linkname:
                    info.linkname = linkname
                tar.addfile(info, io.BytesIO(mdata))
        return name

    def test_restore_updates_disk_and_memory(self):
        result = self._make_backup(profile="development", display_name="OrigNode")
        bname = result["name"]
        self.ctx.config.save({"display_name": "ChangedNode"})
        self.ctx.policy.save({"profile": "read-only"})
        with self.assertRaises(ValueError):
            self.bm.restore(bname, confirm=False)
        self.bm.restore(bname, confirm=True)
        policy_data = json.loads((self.cfg / "policy.json").read_text())
        self.assertEqual(policy_data.get("profile"), "development")
        self.assertEqual(self.ctx.config.data["display_name"], "OrigNode")
        self.assertEqual(self.ctx.policy.data["profile"], "development")
        cfg_data = json.loads((self.cfg / "config.json").read_text())
        self.assertEqual(cfg_data.get("display_name"), "OrigNode")
        self.assertGreaterEqual(len(self.bm.list()), 2)

    def test_restore_does_not_overwrite_unrelated_files(self):
        result = self._make_backup()
        unrelated = self.cfg / "unrelated.txt"
        unrelated.write_text("keep me")
        token_before = b"fixture replacement"
        (self.cfg / "token").write_bytes(token_before)
        auth_db = self.cfg / "auth.db"
        auth_inode = auth_db.stat().st_ino
        self.bm.restore(result["name"], confirm=True)
        self.assertTrue(unrelated.exists())
        self.assertEqual(unrelated.read_text(), "keep me")
        self.assertEqual(auth_db.stat().st_ino, auth_inode)
        self.assertEqual((self.cfg / "token").read_bytes(), token_before)

    def test_malicious_traversal_rejected(self):
        n = self._evil_tar("trav", [("../escaped.txt", b"evil", tarfile.REGTYPE, "")])
        with self.assertRaises(ValueError):
            self.bm.restore(n, confirm=True)
        self.assertFalse((self.cfg.parent / "escaped.txt").exists())

    def test_duplicate_config_member_rejected(self):
        bd = self.cfg / "backups"
        bd.mkdir(exist_ok=True)
        p = bd / "dup.tar.gz"
        with tarfile.open(p, "w:gz") as tar:
            for i in range(2):
                data = json.dumps({"display_name": f"dup{i}"}).encode()
                info = tarfile.TarInfo(name="config.json")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        with self.assertRaises(ValueError):
            self.bm.restore("dup", confirm=True)

    def test_symlink_member_rejected(self):
        n = self._evil_tar("sym", [("config.json", b"", tarfile.SYMTYPE, "/etc/passwd")])
        with self.assertRaises(ValueError):
            self.bm.restore(n, confirm=True)
        cfg_file = self.cfg / "config.json"
        if cfg_file.exists():
            self.assertFalse(cfg_file.is_symlink())

    def test_directory_member_cannot_overwrite_config(self):
        n = self._evil_tar("dirm", [("config.json", b"", tarfile.DIRTYPE, "")])
        with self.assertRaises(ValueError):
            self.bm.restore(n, confirm=True)
        cfg_file = self.cfg / "config.json"
        if cfg_file.exists():
            self.assertFalse(cfg_file.is_dir())

    def test_protected_policy_settings_preserved(self):
        self.ctx.policy.save({"sandbox_required": True})
        result = self.bm.create(reason="protected")
        self.ctx.policy.save({"sandbox_required": False})
        with self.assertRaisesRegex(ValueError, "sandbox_required"):
            self.bm.restore(result["name"], confirm=True)
        self.assertFalse(self.ctx.policy.data["sandbox_required"])

    def test_reject_tunnel_changes_before_restore(self):
        result = self._make_backup()
        self.ctx.config.save({"ingress": {"cloudflare": {"hostname": "new.example.test"}}})
        before = (self.cfg / "config.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "ingress"):
            self.bm.restore(result["name"], confirm=True)
        self.assertEqual((self.cfg / "config.json").read_bytes(), before)

    def test_second_file_write_failure_recovers_originals(self):
        result = self._make_backup(profile="development", display_name="RecoverMe")
        bname = result["name"]
        self.ctx.policy.save({"profile": "read-only"})
        self.ctx.config.save({"display_name": "Preserved"})
        original = (self.cfg / "config.json").read_bytes()
        orig_policy = (self.cfg / "policy.json").read_bytes()
        call_count = [0]
        real_aw = maintenance._atomic_write_bytes

        def failing_aw(path, data, mode=0o600):
            if path.parent == self.cfg:
                call_count[0] += 1
            if call_count[0] == 2 and path.parent == self.cfg:
                raise OSError("simulated write failure on second file")
            return real_aw(path, data, mode)

        with patch.object(maintenance, "_atomic_write_bytes", failing_aw):
            with self.assertRaisesRegex(ValueError, "previous files recovered"):
                self.bm.restore(bname, confirm=True)
        self.assertEqual((self.cfg / "policy.json").read_bytes(), orig_policy)
        self.assertEqual((self.cfg / "config.json").read_bytes(), original)
        self.assertEqual(self.ctx.config.data["display_name"], "Preserved")
        self.assertEqual(self.ctx.policy.data["profile"], "read-only")
