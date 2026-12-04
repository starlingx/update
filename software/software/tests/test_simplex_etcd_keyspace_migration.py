#!/usr/bin/env python
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""Tests for 205-simplex-etcd-keyspace-migration."""

import atexit
import importlib.util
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


class TestMainScript(_CommonMixin, unittest.TestCase):
    mod = _load("")


class TestN1Script(_CommonMixin, unittest.TestCase):
    mod = _load("n-1")


if __name__ == "__main__":
    unittest.main()
