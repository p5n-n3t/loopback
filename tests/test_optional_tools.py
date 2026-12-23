"""Offline verification of optional package selection and atomic installation."""
from __future__ import annotations

import base64
import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from helpers import RUNTIME  # noqa: F401
from optional_tools import browser_platform, install_one, provision_browser

MEMBER = "package/bin/agent-browser"


def integrity(blob):
    return "sha512-" + base64.b64encode(hashlib.sha512(blob).digest()).decode("ascii")


def archive(*entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            if info.isreg():
                info.size = len(b"verified")
                tf.addfile(info, io.BytesIO(b"verified"))
            else:
                info.linkname = "other"
                tf.addfile(info)
    return buf.getvalue()


class OptionalToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dest = Path(self.tmp.name) / "tool"
        self.dest.write_bytes(b"original")
        self.payload = archive((MEMBER, tarfile.REGTYPE))

    def test_verified_member_and_prior_file_preservation(self):
        cases = [b"corrupt", archive(), archive(("other", tarfile.REGTYPE)),
                 archive((MEMBER, tarfile.REGTYPE), (MEMBER, tarfile.REGTYPE))]
        cases += [archive((MEMBER, kind)) for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE)]
        for blob in cases:
            with self.assertRaises(ValueError):
                install_one(blob, integrity(blob), MEMBER, self.dest)
            self.assertEqual(self.dest.read_bytes(), b"original")
        with self.assertRaises(ValueError):
            install_one(self.payload, integrity(b"wrong package"), MEMBER, self.dest)
        self.assertEqual(self.dest.read_bytes(), b"original")
        with patch("optional_tools.os.replace", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                install_one(self.payload, integrity(self.payload), MEMBER, self.dest)
        self.assertEqual(self.dest.read_bytes(), b"original")
        self.assertEqual(list(self.dest.parent.iterdir()), [self.dest])
        self.assertEqual(install_one(self.payload, integrity(self.payload), MEMBER, self.dest), self.dest)
        self.assertEqual(self.dest.read_bytes(), b"verified")
        if os.name == "posix":
            self.assertEqual(self.dest.stat().st_mode & 0o777, 0o700)

    def test_symlink_destination_is_preserved(self):
        link = self.dest.with_name("linked")
        link.symlink_to(self.dest)
        with self.assertRaises(ValueError):
            install_one(self.payload, integrity(self.payload), MEMBER, link)
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.dest.read_bytes(), b"original")

    def test_architectures_and_detection_do_not_download(self):
        with patch("optional_tools.urllib.request.urlopen") as get, \
             patch("optional_tools.platform.system", return_value="Linux"), \
             patch("optional_tools.platform.libc_ver", return_value=("glibc", "2.39")), \
             patch("optional_tools.platform.machine", return_value="aarch64") as cpu:
            self.assertEqual(browser_platform(), "linux-arm64-gnu")
            cpu.return_value = "x86_64"
            self.assertEqual(browser_platform(), "linux-x64-gnu")
            cpu.return_value = "unrecognized"
            with self.assertRaises(ValueError):
                provision_browser()
            get.assert_not_called()

    def test_existing_cli_is_never_replaced(self):
        with patch("optional_tools.urllib.request.urlopen") as get, \
             patch("optional_tools.browser_platform", return_value="linux-x64-gnu"), \
             patch("optional_tools.find_browser", return_value=str(self.dest)):
            with self.assertRaisesRegex(ValueError, "existing"):
                provision_browser()
            get.assert_not_called()
        self.assertEqual(self.dest.read_bytes(), b"original")
