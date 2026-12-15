#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#
import logging
import os
import shutil
import stat
import tempfile
from unittest import mock
from unittest import TestCase

# Patch basicConfig before importing agent_hooks to prevent it from
# trying to open /var/log/software.log at module load time.
with mock.patch.object(logging, 'basicConfig'):
    from software.agent_hooks import BaseHook
    from software.agent_hooks import HookManager
    from software.agent_hooks import RemoveBarbicanKekRollbackHook

GENERATED = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTI="
PLACEHOLDER = "dGhpcnR5X3R3b19ieXRlX2tleWJsYWhibGFoYmxhaGg="

CONF = """[DEFAULT]
kek = not-in-the-section
[simple_crypto_plugin]
# kek = commented
kek = %s
kek = %s
plugin_name = Software Only Crypto
[secretstore]
kek = also-not-in-the-section
""" % (GENERATED, PLACEHOLDER)

MANIFEST_NEW = """class openstack::barbican {
  barbican_config {
    'simple_crypto_plugin/kek': value => $simple_crypto_keks, secret => true;
  }
}
"""
MANIFEST_OLD = """class openstack::barbican {
  barbican_config {
    'service_credentials/interface': value => 'internalURL'
  }
}
"""


class TestRemoveBarbicanKekRollbackHook(TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        p = mock.patch.object(BaseHook, "TO_RELEASE_OSTREE_DIR", self.root)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(BaseHook, "get_platform_conf",
                              return_value="controller")
        self.nodetype = p.start()
        self.addCleanup(p.stop)
        self.conf = os.path.join(self.root, "etc/barbican/barbican.conf")
        self.manifest = os.path.join(
            self.root, "usr/share/puppet/modules/openstack/manifests/"
            "barbican.pp")
        self.hook = RemoveBarbicanKekRollbackHook(
            {"from_release": "27.03.0", "to_release": "26.10.100",
             "hook_action": HookManager.MAJOR_RELEASE_ROLLBACK})

    def _write(self, conf=CONF, manifest=MANIFEST_OLD):
        if conf is not None:
            os.makedirs(os.path.dirname(self.conf), exist_ok=True)
            with open(self.conf, "w") as f:
                f.write(conf)
            os.chmod(self.conf, 0o600)
        if manifest is not None:
            os.makedirs(os.path.dirname(self.manifest), exist_ok=True)
            with open(self.manifest, "w") as f:
                f.write(manifest)

    def _read(self):
        with open(self.conf) as f:
            return f.read()

    def test_registered_for_rollback_only(self):
        hooks = HookManager.AGENT_HOOKS
        self.assertIn(RemoveBarbicanKekRollbackHook,
                      hooks[HookManager.MAJOR_RELEASE_ROLLBACK])
        self.assertNotIn(RemoveBarbicanKekRollbackHook,
                         hooks[HookManager.MAJOR_RELEASE_UPGRADE])

    def test_removes_kek_lines_when_to_release_puppet_does_not_manage(self):
        self._write()
        self.hook.run()
        out = self._read()
        self.assertNotIn(GENERATED, out)
        self.assertNotIn("kek = %s" % PLACEHOLDER, out)
        # only [simple_crypto_plugin] kek lines go; the rest is kept
        self.assertIn("[simple_crypto_plugin]\n# kek = commented\n"
                      "plugin_name = Software Only Crypto\n", out)
        self.assertIn("kek = not-in-the-section", out)
        self.assertIn("kek = also-not-in-the-section", out)

    def test_keeps_mode(self):
        self._write()
        self.hook.run()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.conf).st_mode))

    def test_leaves_conf_when_to_release_puppet_manages_kek(self):
        self._write(manifest=MANIFEST_NEW)
        self.hook.run()
        self.assertEqual(CONF, self._read())

    def test_leaves_conf_when_manifest_is_missing(self):
        self._write(manifest=None)
        self.hook.run()
        self.assertEqual(CONF, self._read())

    def test_no_conf_is_not_an_error(self):
        self._write(conf=None)
        self.hook.run()
        self.assertFalse(os.path.exists(self.conf))

    def test_no_kek_lines_leaves_file_unchanged(self):
        conf = "[simple_crypto_plugin]\nplugin_name = x\n"
        self._write(conf=conf)
        before = os.stat(self.conf).st_mtime_ns
        self.hook.run()
        self.assertEqual(conf, self._read())
        self.assertEqual(before, os.stat(self.conf).st_mtime_ns)

    def test_skips_non_controller(self):
        self.nodetype.return_value = "worker"
        self._write()
        self.hook.run()
        self.assertEqual(CONF, self._read())

    def test_strip_kek_lines_counts(self):
        lines, removed = RemoveBarbicanKekRollbackHook.strip_kek_lines(
            CONF.splitlines(True), "simple_crypto_plugin")
        self.assertEqual(2, removed)
        self.assertEqual(len(CONF.splitlines()) - 2, len(lines))
