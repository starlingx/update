#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests: record the single-release behavior of
# MetapackageDeploymentSet before multi-release deploy changes

import unittest
from unittest import mock

import software.tests.base  # noqa: F401 pylint: disable=unused-import
from software.exceptions import ReleaseInvalidData
from software.release_data import MetapackageDeploymentSet


def make_mp(rel_id, sw_release="26.03.0", sw_version="26.03", product="starlingx",
            state="deployed", reboot_required=False, base_commit_id=None):
    return mock.Mock(id=rel_id, sw_release=sw_release, sw_version=sw_version,
                     product=product, state=state, reboot_required=reboot_required,
                     base_commit_id=base_commit_id, is_pre_upgrade_deploy_release=False)


class TestMetapackageDeploymentSet(unittest.TestCase):

    def test_single_release_properties(self):
        mps = [make_mp("a-1.0", base_commit_id="c1"), make_mp("b-1.0", base_commit_id="c2")]
        mds = MetapackageDeploymentSet(mps)

        self.assertEqual("26.03.0", mds.sw_release)
        self.assertEqual("26.03", mds.sw_version)
        self.assertEqual("starlingx", mds.product)
        self.assertEqual("deployed", mds.state)
        self.assertFalse(mds.is_pre_upgrade_deploy)
        self.assertEqual({"c1", "c2"}, mds.base_commit_id)
        self.assertIs(mps, mds.metapackages)

    def test_base_commit_id_ignores_none(self):
        mds = MetapackageDeploymentSet([make_mp("a-1.0"), make_mp("b-1.0", base_commit_id="c2")])
        self.assertEqual({"c2"}, mds.base_commit_id)

    def test_metapackage_ids_iteration_order_and_str(self):
        mps = [make_mp("c-1.0"), make_mp("a-1.0"), make_mp("b-1.0")]
        mds = MetapackageDeploymentSet(mps)

        self.assertEqual(["c-1.0", "a-1.0", "b-1.0"], mds.metapackage_ids)
        self.assertEqual(mps, list(mds))
        self.assertEqual("c-1.0, a-1.0, b-1.0", str(mds))

    def test_reboot_required_false_when_none_require_it(self):
        mds = MetapackageDeploymentSet([make_mp("a-1.0"), make_mp("b-1.0")])
        self.assertFalse(mds.reboot_required)

    def test_reboot_required_true_when_any_requires_it(self):
        mds = MetapackageDeploymentSet([make_mp("a-1.0"),
                                        make_mp("b-1.0", reboot_required=True)])
        self.assertTrue(mds.reboot_required)

    def test_product_and_sw_version_come_from_first_metapackage(self):
        mds = MetapackageDeploymentSet([make_mp("a-1.0", product="p1", sw_version="26.03"),
                                        make_mp("b-1.0", product="p2", sw_version="26.04")])
        self.assertEqual("p1", mds.product)
        self.assertEqual("26.03", mds.sw_version)

    def test_empty_list_raises(self):
        with self.assertRaises(ReleaseInvalidData) as ctx:
            MetapackageDeploymentSet([])
        self.assertIn("empty list of metapackages", str(ctx.exception))

    def test_multiple_sw_releases_raises(self):
        mps = [make_mp("a-1.0", sw_release="26.03.0"), make_mp("b-1.0", sw_release="26.10.0")]
        with self.assertRaises(ReleaseInvalidData) as ctx:
            MetapackageDeploymentSet(mps)
        self.assertIn("Cannot deploy multiple releases", str(ctx.exception))

    def test_mixed_states_raises(self):
        mps = [make_mp("a-1.0", state="deployed"), make_mp("b-1.0", state="available")]
        with self.assertRaises(ReleaseInvalidData) as ctx:
            MetapackageDeploymentSet(mps)
        self.assertIn("Cannot deploy metapackages in different states", str(ctx.exception))
