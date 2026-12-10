#!/usr/bin/env python
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""Behavior tests for the activate-action barbican pKEK rewrap plugin."""

import atexit
import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock
from unittest.mock import MagicMock

# Mock external modules not available in the test environment.
for mod_name in [
    "cgtsclient", "cgtsclient.client",
    "sysinv", "sysinv.common", "sysinv.common.kubernetes",
    "sysinv.common.retrying",
]:
    if mod_name not in sys.modules:
        sys.modules[mod_name] = MagicMock()

UPGRADE_SCRIPTS_DIR = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "..", "upgrade-scripts"
))

# plugin_runner.py is installed into upgrade-scripts/ at build time; in the
# source tree symlink it so _loader.py can resolve it.
_plugin_runner_link = os.path.join(UPGRADE_SCRIPTS_DIR, "plugin_runner.py")
_plugin_runner_src = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "utilities", "plugin_runner.py"
))
_created_plugin_runner_link = False
if not os.path.exists(_plugin_runner_link):
    os.symlink(_plugin_runner_src, _plugin_runner_link)
    _created_plugin_runner_link = True


def _remove_plugin_runner_link():
    # Remove only the link created here; another test process may have
    # removed it already
    if _created_plugin_runner_link:
        try:
            os.unlink(_plugin_runner_link)
        except FileNotFoundError:
            pass


atexit.register(_remove_plugin_runner_link)

if UPGRADE_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, UPGRADE_SCRIPTS_DIR)


def _load_script(filename, subdir=""):
    """Load a numbered upgrade script by filename via importlib."""
    mod_name = filename[:-3].replace("-", "_")
    script_path = os.path.join(UPGRADE_SCRIPTS_DIR, subdir, filename)
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_plugin_mod = _load_script("32-barbican-rewrap-pkek.py")

GENERATED = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTI="
PLACEHOLDER = _plugin_mod.PLACEHOLDER_KEK


class TestBarbicanRewrapPkek(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._conf = os.path.join(self._tmp, "barbican.conf")
        self._orig_conf = _plugin_mod.BARBICAN_CONF
        _plugin_mod.BARBICAN_CONF = self._conf
        patcher = mock.patch.object(_plugin_mod, "get_nodetype",
                                    return_value="controller")
        self.nodetype = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(_plugin_mod, "configure_logging")
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(_plugin_mod.subprocess, "run")
        self.run = patcher.start()
        self.addCleanup(patcher.stop)
        self.run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        self.plugin = _plugin_mod.BarbicanRewrapPkek()

    def tearDown(self):
        _plugin_mod.BARBICAN_CONF = self._orig_conf

    def _write(self, keks):
        lines = ["[DEFAULT]", "kek = not-this-one", "[simple_crypto_plugin]",
                 "#kek = commented"]
        lines += ["kek = %s" % k for k in keks]
        lines += ["[secrets]", "kek = nor-this-one"]
        with open(self._conf, "w") as f:
            f.write("\n".join(lines) + "\n")

    def _activate(self):
        return self.plugin.run("26.10.100", "27.03.0", "activate")

    def test_reads_repeated_kek_in_order(self):
        self._write([GENERATED, PLACEHOLDER])
        self.assertEqual([GENERATED, PLACEHOLDER],
                         _plugin_mod.read_keks(self._conf))

    def test_rewraps_when_generated_key_is_first(self):
        self._write([GENERATED, PLACEHOLDER])
        self.assertEqual("barbican-rewrap-pkek-completed", self._activate())
        cmd = self.run.call_args[0][0]
        self.assertEqual(["barbican-manage", "simple_crypto", "rewrap_pkek"],
                         cmd[-3:])
        self.assertNotIn("--dry-run", cmd)

    def test_skips_when_placeholder_only(self):
        self._write([PLACEHOLDER])
        self.assertEqual("barbican-rewrap-pkek-completed", self._activate())
        self.run.assert_not_called()

    def test_skips_when_placeholder_first(self):
        self._write([PLACEHOLDER, GENERATED])
        self._activate()
        self.run.assert_not_called()

    def test_skips_on_non_controller(self):
        self.nodetype.return_value = "worker"
        self._write([GENERATED, PLACEHOLDER])
        self.assertEqual("barbican-rewrap-pkek-completed", self._activate())
        self.run.assert_not_called()

    def test_rewrap_failure_fails_activate(self):
        self._write([GENERATED, PLACEHOLDER])
        self.run.return_value = MagicMock(returncode=1, stdout="",
                                          stderr="db error")
        self.assertEqual("barbican-rewrap-pkek-failed", self._activate())

    def test_rewrap_error_with_rc_zero_fails_activate(self):
        # barbican-manage prints per-KEK errors and still exits 0.
        self._write([GENERATED, PLACEHOLDER])
        self.run.return_value = MagicMock(
            returncode=0, stderr="TypeError: token must be bytes",
            stdout="Error occurred! SQLAlchemy automatically rolled-back "
                   "the transaction")
        self.assertEqual("barbican-rewrap-pkek-failed", self._activate())

    def test_rewrap_timeout_fails_activate(self):
        self._write([GENERATED, PLACEHOLDER])
        self.run.side_effect = _plugin_mod.subprocess.TimeoutExpired("x", 1)
        self.assertEqual("barbican-rewrap-pkek-failed", self._activate())

    def test_registered_for_activate_only(self):
        self.assertEqual(["activate"], self.plugin._matching_action)


if __name__ == "__main__":
    unittest.main()
