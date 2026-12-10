#!/usr/bin/env python
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Re-wrap barbican project KEKs with the per-system SimpleCrypto KEK.
#
# Releases before the per-system KEK wrapped every project KEK with the
# placeholder that barbican publishes in its own source. The upgrade
# generates a per-system key (sysinv-puppet create-system-config at deploy
# start) and puppet writes it to barbican.conf ahead of the placeholder,
# so barbican wraps new project KEKs with it but the existing ones,
# including those of the projects holding the BMC credentials, stay
# wrapped with the placeholder. "barbican-manage simple_crypto rewrap_pkek"
# re-encrypts them with the first configured key.
#
# This runs at activate, on the active controller, once every controller
# runs the new release with the same barbican.conf. It changes only the
# new release's database: a rollback returns to the old release's own
# database, which this never touches. Re-running it is harmless, because
# rewrapping an already re-wrapped project KEK only encrypts it again with
# the same key.

import configparser
import logging
import subprocess
import sys

from _loader import CPlugin
from software.utilities.utils import configure_logging

LOG = logging.getLogger("main_logger")

BARBICAN_CONF = "/etc/barbican/barbican.conf"
PLACEHOLDER_KEK = "dGhpcnR5X3R3b19ieXRlX2tleWJsYWhibGFoYmxhaGg="
BARBICAN_MANAGE = ["runuser", "-u", "barbican", "--",
                   "barbican-manage", "simple_crypto", "rewrap_pkek"]
REWRAP_TIMEOUT = 600


def get_nodetype():
    try:
        ini_str = "[DEFAULT]\n" + open("/etc/platform/platform.conf", "r").read()
        cp = configparser.RawConfigParser()
        cp.read_string(ini_str)
        if cp.has_option("DEFAULT", "nodetype"):
            return cp.get("DEFAULT", "nodetype")
    except Exception as e:
        LOG.warning("Could not read nodetype from platform.conf: %s", e)
    return None


def read_keks(conf_file=None):
    """Return the simple_crypto_plugin/kek values in file order.

    kek is a MultiStrOpt, so the option repeats; configparser would
    reject the duplicates, hence the line scan.
    """
    keks = []
    section = None
    with open(conf_file or BARBICAN_CONF, "r") as f:
        for line in f:
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue
            if section != "simple_crypto_plugin" or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if sep and key.strip() == "kek":
                keks.append(value.strip())
    return keks


def do_rewrap():
    if get_nodetype() != "controller":
        LOG.info("Not a controller; nothing to re-wrap.")
        return

    keks = read_keks()
    if not keks or keks[0] == PLACEHOLDER_KEK:
        # Without a generated key first there is nothing to re-wrap to;
        # rewrapping would only encrypt again with the placeholder.
        LOG.warning("barbican.conf has no per-system KEK ahead of the "
                    "placeholder (%d kek values); project KEKs are not "
                    "re-wrapped.", len(keks))
        return

    LOG.info("Re-wrapping barbican project KEKs with the per-system KEK")
    try:
        result = subprocess.run(BARBICAN_MANAGE, capture_output=True,
                                text=True, timeout=REWRAP_TIMEOUT,
                                check=False)
    except subprocess.TimeoutExpired:
        raise Exception("barbican-manage simple_crypto rewrap_pkek did not "
                        "finish in %d s" % REWRAP_TIMEOUT)
    if result.returncode != 0:
        # Fail the activate so it is retried: stored secrets stay
        # readable, because the placeholder is still configured.
        raise Exception("barbican-manage simple_crypto rewrap_pkek failed "
                        "(rc=%d): %s" % (result.returncode,
                                         result.stderr.strip()))
    # rewrap_pkek catches the error for each project KEK, prints it and
    # still exits 0, so check its output as well as its return code.
    if "Error occurred" in result.stdout:
        raise Exception("barbican-manage simple_crypto rewrap_pkek did not "
                        "re-wrap every project KEK: %s"
                        % (result.stdout + result.stderr).strip())
    LOG.info("Re-wrapped barbican project KEKs: %s", result.stdout.strip())


class BarbicanRewrapPkek(CPlugin):
    def __init__(self):
        super().__init__(
            matching_action='activate',
            required_state=None,
            plugin_name='barbican-rewrap-pkek',
            completed_state='barbican-rewrap-pkek-completed'
        )

    def _run(self, from_release, to_release, action, port):
        configure_logging()
        LOG.info("%s invoked from_release = %s to_release = %s action = %s"
                 % (self.name, from_release, to_release, action))
        do_rewrap()


if __name__ == "__main__":
    from_release = None
    to_release = None
    action = None
    port = None
    arg = 1

    while arg < len(sys.argv):
        if arg == 1:
            from_release = sys.argv[arg]
        elif arg == 2:
            to_release = sys.argv[arg]
        elif arg == 3:
            action = sys.argv[arg]
        elif arg == 4:
            port = sys.argv[arg]
        else:
            print("Invalid option %s." % sys.argv[arg])
            sys.exit(1)
        arg += 1

    plugin = BarbicanRewrapPkek()
    result = plugin.run(from_release, to_release, action, port)
    if result and 'failed' in result:
        sys.exit(1)
