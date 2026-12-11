#!/usr/bin/env python
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""Tests for 205-simplex-etcd-keyspace-migration."""

import atexit
import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = "205-simplex-etcd-keyspace-migration.py"
SCRIPTS_ROOT = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "..", "upgrade-scripts"))
PLUGIN_RUNNER = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "utilities", "plugin_runner.py"))

_created_links = []


def _remove_links():
    for link in _created_links:
        try:
            os.unlink(link)
        except FileNotFoundError:
            pass


atexit.register(_remove_links)


def _load(subdir):
    """Load the script from upgrade-scripts/<subdir> under a unique name."""
    scripts_dir = os.path.join(SCRIPTS_ROOT, subdir)
    # plugin_runner.py is installed next to the scripts at build time; in the
    # source tree link it so _loader.py can resolve it.
    link = os.path.join(scripts_dir, "plugin_runner.py")
    if not os.path.exists(link):
        os.symlink(PLUGIN_RUNNER, link)
        _created_links.append(link)
    sys.path.insert(0, scripts_dir)
    try:
        for name in ("_etcd_common", "_loader"):
            sys.modules.pop(name, None)
        mod_name = "simplex_etcd_keyspace_migration_" + (subdir or "main")
        mod_name = mod_name.replace("-", "_")
        spec = importlib.util.spec_from_file_location(
            mod_name, os.path.join(scripts_dir, SCRIPT))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(scripts_dir)


class _RestoreError(Exception):
    """Raised by the mocked restore so the test can expect it precisely."""


def _recorder(order, name):
    """Return a side effect that records the call name and arguments."""
    def record(*args, **_kwargs):
        order.append((name, args))
    return record


IPV4 = '192.168.206.1'
IPV6 = 'aefd:205::1'


def _addrinfo(address):
    """getaddrinfo() result naming one address of the matching family."""
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    sockaddr = (address, 0, 0, 0) if ':' in address else (address, 0)
    return [(family, socket.SOCK_STREAM, 6, '', sockaddr)]


class _CommonMixin(object):
    """Tests that apply to both copies of the script."""

    mod = None

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _result(self, returncode=0, stdout='', stderr=''):
        return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)

    def _resolve(self, address):
        return mock.patch.object(self.mod.socket, 'getaddrinfo',
                                 return_value=_addrinfo(address))

    # get_fixed_0_ip() / get_fixed_0_address()

    def test_fixed_0_ip_ipv4(self):
        with self._resolve(IPV4):
            self.assertEqual(self.mod.get_fixed_0_ip(), IPV4)
            self.assertEqual(self.mod.get_fixed_0_address(), IPV4)

    def test_fixed_0_ip_ipv6_is_bare(self):
        with self._resolve(IPV6):
            self.assertEqual(self.mod.get_fixed_0_ip(), IPV6)
            self.assertEqual(self.mod.get_fixed_0_address(), '[%s]' % IPV6)

    def test_fixed_0_urls_bracket_ipv6(self):
        with self._resolve(IPV6):
            self.assertEqual(self.mod.get_fixed_0_peer_url(),
                             'https://[%s]:2380' % IPV6)
            self.assertEqual(self.mod.get_fixed_0_client_url(),
                             'https://[%s]:2379' % IPV6)

    def test_fixed_0_ip_unresolved(self):
        with mock.patch.object(self.mod.socket, 'getaddrinfo',
                               side_effect=socket.gaierror('no name')):
            self.assertRaisesRegex(Exception, 'Failed to resolve',
                                   self.mod.get_fixed_0_ip)

    # issue_member_pair()

    def _issue(self, address):
        """Run issue_member_pair() and return the extension file it wrote."""
        ca_key = os.path.join(self.tmp, 'ca.key')
        open(ca_key, 'w').close()
        written = {}

        def execute(command, _timeout, **_kwargs):
            if '-extfile' in command:
                with open(command[command.index('-extfile') + 1]) as ext:
                    written['ext'] = ext.read()

        with mock.patch.object(self.mod, 'ETCD_CA_KEY', ca_key), \
                mock.patch.object(self.mod, 'ETCD_MEMBER_CERT',
                                  os.path.join(self.tmp, 'member.crt')), \
                mock.patch.object(self.mod, 'ETCD_MEMBER_KEY',
                                  os.path.join(self.tmp, 'member.key')), \
                mock.patch.object(self.mod, '_execute', side_effect=execute), \
                mock.patch.object(self.mod.os, 'chmod'):
            self.assertTrue(self.mod.issue_member_pair(address))
        return written['ext']

    def test_issue_member_pair_ipv6_san(self):
        ext = self._issue(IPV6)
        self.assertIn('subjectAltName=IP:%s,IP:127.0.0.1,IP:::1' % IPV6, ext)
        self.assertNotIn('[', ext)

    def test_issue_member_pair_ipv4_san(self):
        ext = self._issue(IPV4)
        self.assertIn('subjectAltName=IP:%s,IP:127.0.0.1,IP:::1' % IPV4, ext)

    # ensure_fixed_env_file()

    def _write_env(self, address):
        env = os.path.join(self.tmp, 'etcd-fixed')
        with self._resolve(address), \
                mock.patch.object(self.mod, 'ETCD_FIXED_ENV_FILE', env), \
                mock.patch.object(self.mod, 'issue_member_pair') as issue, \
                mock.patch.object(self.mod, 'get_member_tls_pair',
                                  return_value=('/etc/etcd/m.crt',
                                                '/etc/etcd/m.key')):
            self.mod.ensure_fixed_env_file()
        with open(env) as handle:
            return issue, handle.read()

    def test_env_file_ipv6_cert_bare_urls_bracketed(self):
        issue, content = self._write_env(IPV6)
        issue.assert_called_once_with(IPV6)
        self.assertIn('ETCD_ADVERTISE_CLIENT_URLS="https://[%s]:2379"' % IPV6,
                      content)
        self.assertIn('ETCD_INITIAL_ADVERTISE_PEER_URLS="https://[%s]:2380"'
                      % IPV6, content)

    def test_env_file_ipv4(self):
        issue, content = self._write_env(IPV4)
        issue.assert_called_once_with(IPV4)
        self.assertIn('ETCD_ADVERTISE_CLIENT_URLS="https://%s:2379"' % IPV4,
                      content)

    # is_mounted()

    def test_is_mounted_resolves_symlink(self):
        real = os.path.join(self.tmp, 'real', 'etcd')
        os.makedirs(real)
        os.symlink(os.path.join(self.tmp, 'real'),
                   os.path.join(self.tmp, 'opt'))
        path = os.path.join(self.tmp, 'opt', 'etcd')
        mounts = "/dev/drbd7 %s ext4 rw 0 0\n" % os.path.realpath(real)
        with mock.patch('builtins.open', mock.mock_open(read_data=mounts)):
            self.assertTrue(self.mod.is_mounted(path))

    def test_is_mounted_false_when_not_listed(self):
        mounts = "/dev/sda1 /boot ext4 rw 0 0\n"
        with mock.patch('builtins.open', mock.mock_open(read_data=mounts)):
            self.assertFalse(self.mod.is_mounted(self.tmp))

    # get_fixed_0_revision()

    def test_fixed_0_revision_parsed(self):
        status = [{"Status": {"header": {"revision": 1000014883}}}]
        with mock.patch.object(self.mod, 'get_fixed_0_client_url',
                               return_value='https://192.168.206.1:2379'), \
                mock.patch.object(self.mod.subprocess, 'run',
                                  return_value=self._result(
                                      stdout=json.dumps(status))):
            self.assertEqual(self.mod.get_fixed_0_revision(), 1000014883)

    def test_fixed_0_revision_none_on_error(self):
        with mock.patch.object(self.mod, 'get_fixed_0_client_url',
                               return_value='https://192.168.206.1:2379'), \
                mock.patch.object(self.mod.subprocess, 'run',
                                  return_value=self._result(
                                      returncode=1, stderr='refused')):
            self.assertIsNone(self.mod.get_fixed_0_revision())

    def test_fixed_0_revision_none_on_bad_output(self):
        with mock.patch.object(self.mod, 'get_fixed_0_client_url',
                               return_value='https://192.168.206.1:2379'), \
                mock.patch.object(self.mod.subprocess, 'run',
                                  return_value=self._result(stdout='[]')):
            self.assertIsNone(self.mod.get_fixed_0_revision())

    # get_floating_peer_url()

    def test_floating_peer_url_default(self):
        conf = os.path.join(self.tmp, 'etcd.conf')
        with open(conf, 'w') as f:
            f.write('ETCD_NAME="controller"\n')
        with mock.patch.object(self.mod, 'FLOATING_ETCD_CONF', conf):
            self.assertEqual(self.mod.get_floating_peer_url(),
                             self.mod.FLOATING_DEFAULT_PEER_URL)

    def test_floating_peer_url_from_conf(self):
        conf = os.path.join(self.tmp, 'etcd.conf')
        with open(conf, 'w') as f:
            f.write('ETCD_INITIAL_ADVERTISE_PEER_URLS='
                    '"https://192.168.206.1:2380"\n')
        with mock.patch.object(self.mod, 'FLOATING_ETCD_CONF', conf):
            self.assertEqual(self.mod.get_floating_peer_url(),
                             'https://192.168.206.1:2380')

    # rebuild_floating_keyspace()

    def _setup_floating(self):
        data_dir = os.path.join(self.tmp, 'controller.etcd')
        os.makedirs(os.path.join(data_dir, 'member', 'snap'))
        with open(os.path.join(data_dir, 'member', 'snap', 'db'), 'w') as f:
            f.write('db')
        patches = [
            mock.patch.object(self.mod, 'FLOATING_DATA_DIR', data_dir),
            mock.patch.object(self.mod, 'get_etcd_version',
                              return_value='3.6.9'),
            mock.patch.object(self.mod, 'get_floating_peer_url',
                              return_value='http://localhost:2380'),
            mock.patch.object(self.mod, 'is_service_active',
                              return_value=False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return data_dir

    def _fake_restore(self, command, *_args, **_kwargs):
        os.makedirs(command[command.index('--data-dir') + 1])

    def test_rebuild_bumps_above_fixed_revision(self):
        data_dir = self._setup_floating()
        with mock.patch.object(self.mod, '_execute',
                               side_effect=self._fake_restore) as execute:
            self.mod.rebuild_floating_keyspace(1000014883)
        command = execute.call_args[0][0]
        self.assertEqual(command[:3], ['etcdutl', 'snapshot', 'restore'])
        self.assertIn('--mark-compacted', command)
        bump = int(command[command.index('--bump-revision') + 1])
        self.assertEqual(bump,
                         1000014883 + self.mod.ROLLBACK_REVISION_MARGIN)
        self.assertEqual(command[command.index('--name') + 1], 'controller')
        self.assertTrue(os.path.isdir(data_dir))
        self.assertTrue(os.path.isdir(data_dir + '.pre-rollback'))

    def test_rebuild_uses_fallback_without_revision(self):
        self._setup_floating()
        with mock.patch.object(self.mod, '_execute',
                               side_effect=self._fake_restore) as execute:
            self.mod.rebuild_floating_keyspace(None)
        command = execute.call_args[0][0]
        self.assertEqual(int(command[command.index('--bump-revision') + 1]),
                         self.mod.ROLLBACK_FALLBACK_REVISION)

    def test_rebuild_skipped_without_etcdutl(self):
        data_dir = self._setup_floating()
        with mock.patch.object(self.mod, 'use_etcdutl', return_value=False), \
                mock.patch.object(self.mod, '_execute') as execute:
            self.mod.rebuild_floating_keyspace(1000014883)
        execute.assert_not_called()
        self.assertFalse(os.path.exists(data_dir + '.pre-rollback'))

    def test_rebuild_failure_keeps_data_dir(self):
        data_dir = self._setup_floating()
        with mock.patch.object(self.mod, '_execute',
                               side_effect=_RestoreError('restore failed')):
            self.assertRaises(_RestoreError,
                              self.mod.rebuild_floating_keyspace, 1)
        self.assertTrue(os.path.isfile(
            os.path.join(data_dir, 'member', 'snap', 'db')))

    def test_rebuild_skipped_when_floating_running(self):
        # A retried activate-rollback: the floating member is serving again,
        # so its live data directory must not be copied or replaced.
        data_dir = self._setup_floating()
        with mock.patch.object(self.mod, 'is_service_active',
                               return_value=True), \
                mock.patch.object(self.mod, '_execute') as execute:
            self.mod.rebuild_floating_keyspace(1000014883)
        execute.assert_not_called()
        self.assertFalse(os.path.exists(data_dir + '.pre-rollback'))
        self.assertTrue(os.path.isfile(
            os.path.join(data_dir, 'member', 'snap', 'db')))

    def test_rebuild_swap_failure_restores_data_dir(self):
        data_dir = self._setup_floating()
        real_rename = os.rename
        calls = []

        def rename(src, dst):
            calls.append((src, dst))
            if len(calls) == 2:
                raise OSError('rename failed')
            real_rename(src, dst)

        with mock.patch.object(self.mod, '_execute',
                               side_effect=self._fake_restore), \
                mock.patch.object(self.mod.os, 'rename', side_effect=rename):
            self.assertRaises(OSError, self.mod.rebuild_floating_keyspace, 1)
        self.assertTrue(os.path.isfile(
            os.path.join(data_dir, 'member', 'snap', 'db')))
        self.assertFalse(os.path.exists(data_dir + '.pre-rollback'))

    # restart_control_plane()

    def test_restart_control_plane_order(self):
        calls = []
        with mock.patch.object(self.mod, '_restart_static_pod',
                               side_effect=calls.append), \
                mock.patch.object(self.mod, 'wait_for_apiserver_ready',
                                  side_effect=lambda: calls.append('ready')):
            self.mod.restart_control_plane()
        self.assertEqual(calls[:2], ['kube-apiserver', 'ready'])
        self.assertEqual(sorted(calls[2:-1]),
                         sorted(self.mod.CONTROL_PLANE_CLIENTS))
        self.assertEqual(calls[-1], 'ready')

    # pmon registration

    def _pmon_paths(self):
        conf = os.path.join(self.tmp, 'pmon.d', 'etcd-fixed.conf')
        staged = os.path.join(self.tmp, 'etcd-fixed-pmond.conf')
        os.makedirs(os.path.dirname(conf))
        for name, path in (('ETCD_FIXED_PMON_CONF', conf),
                           ('ETCD_FIXED_PMON_STAGED', staged)):
            p = mock.patch.object(self.mod, name, path)
            p.start()
            self.addCleanup(p.stop)
        return conf, staged

    def test_register_copies_staged_conf(self):
        conf, staged = self._pmon_paths()
        with open(staged, 'w') as f:
            f.write('[process]\n')
        self.mod.register_etcd_fixed_with_pmon()
        with open(conf) as f:
            self.assertEqual(f.read(), '[process]\n')

    def test_register_without_staged_conf(self):
        conf, _ = self._pmon_paths()
        self.mod.register_etcd_fixed_with_pmon()
        self.assertFalse(os.path.exists(conf))

    def test_unregister_removes_conf(self):
        conf, _ = self._pmon_paths()
        with open(conf, 'w') as f:
            f.write('[process]\n')
        self.mod.unregister_etcd_fixed_from_pmon()
        self.assertFalse(os.path.exists(conf))
        # A second call is a no-op.
        self.mod.unregister_etcd_fixed_from_pmon()

    def test_start_etcd_fixed_registers_with_pmon(self):
        with mock.patch.object(self.mod, '_execute'), \
                mock.patch.object(self.mod, 'wait_for_fixed_0_healthy'), \
                mock.patch.object(self.mod,
                                  'register_etcd_fixed_with_pmon') as reg:
            self.mod.start_etcd_fixed()
        reg.assert_called_once_with()

    # rollback_migration()

    def _rollback_mocks(self, simplex=True, fixed_active=True):
        order = []
        names = ('get_fixed_0_revision', 'stop_etcd_fixed',
                 'unregister_etcd_fixed_from_pmon',
                 'restore_floating_etcd', 'restart_control_plane')
        patches = {name: mock.patch.object(self.mod, name) for name in names}
        mocks = {}
        for name, p in patches.items():
            m = p.start()
            self.addCleanup(p.stop)
            m.side_effect = _recorder(order, name)
            mocks[name] = m
        mocks['get_fixed_0_revision'].side_effect = (
            lambda: order.append(('get_fixed_0_revision', ())) or 1234)
        for name, value in (('is_simplex', simplex),
                            ('get_system_mode', 'duplex')):
            p = mock.patch.object(self.mod, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(self.mod.subprocess, 'run',
                              return_value=self._result())
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(
            self.mod, 'is_service_active',
            side_effect=lambda service: (
                fixed_active and service == self.mod.ETCD_FIXED_SERVICE))
        p.start()
        self.addCleanup(p.stop)
        for name in ('FIXED_DATA_DIR', 'MIGRATION_MARKER'):
            p = mock.patch.object(self.mod, name,
                                  os.path.join(self.tmp, name))
            p.start()
            self.addCleanup(p.stop)
        return order

    def test_rollback_order(self):
        order = self._rollback_mocks()
        self.mod.rollback_migration()
        names = [n for n, _ in order]
        self.assertEqual(names.index('get_fixed_0_revision'), 0)
        self.assertLess(names.index('stop_etcd_fixed'),
                        names.index('unregister_etcd_fixed_from_pmon'))
        self.assertLess(names.index('unregister_etcd_fixed_from_pmon'),
                        names.index('restore_floating_etcd'))
        self.assertEqual(names[-1], 'restart_control_plane')
        self.assertIn(('restore_floating_etcd', (1234,)), order)

    def test_rollback_rerun_skips_revision_read(self):
        # etcd-fixed already stopped by an earlier attempt: its URL would
        # reach the floating member, so the revision is not read.
        order = self._rollback_mocks(fixed_active=False)
        self.mod.rollback_migration()
        names = [n for n, _ in order]
        self.assertNotIn('get_fixed_0_revision', names)
        self.assertIn(('restore_floating_etcd', (None,)), order)
        self.assertEqual(names[-1], 'restart_control_plane')

    def test_rollback_skipped_on_duplex(self):
        order = self._rollback_mocks(simplex=False)
        self.mod.rollback_migration()
        self.assertEqual(order, [])


class TestMainScript(_CommonMixin, unittest.TestCase):
    mod = _load("")

    def test_stop_etcd_fixed_always_stops(self):
        with mock.patch.object(self.mod, '_execute') as execute:
            self.mod.stop_etcd_fixed()
        commands = [c[0][0] for c in execute.call_args_list]
        self.assertEqual(commands[0][0], '/usr/local/sbin/pmon-stop')
        self.assertIn(['systemctl', 'stop', self.mod.ETCD_FIXED_SERVICE],
                      commands)


class TestN1Script(_CommonMixin, unittest.TestCase):
    mod = _load("n-1")


if __name__ == "__main__":
    unittest.main()
