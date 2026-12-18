#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests: record the single-release behavior of
# PatchController._validate_releases_for_select before multi-release deploy
# changes

import unittest
from unittest import mock

from packaging import version

import software.tests.base  # noqa: F401 pylint: disable=unused-import
from software.exceptions import ReleaseInvalidRequest
from software.software_controller import PatchController
from software import states


class _FakeMp:
    """Minimal metapackage release"""

    def __init__(self, component, sw_release, state, deployable=True):
        self.id = f"{component}_{sw_release}"
        self.component = component
        self.sw_release = sw_release
        self.state = state
        self.deployable = deployable
        self.reboot_required = False


class _FakeProduct:
    """Minimal product release, deps is its full requires closure"""

    def __init__(self, sw_release, mps, deps, state):
        self.id = f"starlingx-{sw_release}"
        self.sw_release = sw_release
        self.metapackages = {mp.id: mp for mp in mps}
        self._deps = deps
        self.state = state
        self.version_obj = version.parse(sw_release)

    def get_all_dependencies(self):
        return list(self._deps)

    def __lt__(self, other):
        return self.version_obj < other.version_obj


class _FakeCollection:
    def __init__(self, products, highest_release):
        self._products = {p.id: p for p in products}
        self._mps = {}
        for p in products:
            self._mps.update(p.metapackages)
        self.highest_release = highest_release

    def get_product_release_by_id(self, rel_id):
        return self._products.get(rel_id)

    def get_release_by_id(self, rel_id):
        return self._products.get(rel_id) or self._mps.get(rel_id)

    def get_metapackage_release_by_id(self, mp_id):
        return self._mps.get(mp_id)

    def get_metapackages_id_by_product_id(self, product_id):
        product = self._products.get(product_id)
        return None if product is None else list(product.metapackages)

    def get_release_id_by_sw_release(self, sw_release):
        for rel_id in sorted(self._products):
            if self._products[rel_id].sw_release == sw_release:
                return rel_id
        return None


def _build(spec):
    # spec: lowest-first list of (sw_release, product_state, mp_state,
    # {component: deployable})
    products = []
    for sw_release, prod_state, mp_state, comps in spec:
        mps = [_FakeMp(c, sw_release, mp_state, d) for c, d in comps.items()]
        products.append(_FakeProduct(sw_release, mps, list(products), prod_state))
    return products


class TestValidateReleasesForSelect(unittest.TestCase):

    def _validate(self, products, highest, releases):
        collection = _FakeCollection(products, highest)
        with mock.patch.object(PatchController, "__init__", return_value=None), \
                mock.patch.object(PatchController, "release_collection",
                                  new_callable=mock.PropertyMock,
                                  return_value=collection):
            return PatchController()._validate_releases_for_select(releases)

    def _error(self, products, highest, releases):
        with self.assertRaises(ReleaseInvalidRequest) as ctx:
            self._validate(products, highest, releases)
        return str(ctx.exception)

    def _apply_chain(self):
        # 26.03.0 deployed, 26.03.1/26.03.2 available ("b" not deployable)
        products = _build([
            ("26.03.0", states.DEPLOYED, states.DEPLOYED, {"a": True, "b": True}),
            ("26.03.1", states.AVAILABLE, states.AVAILABLE, {"a": True, "b": False}),
            ("26.03.2", states.AVAILABLE, states.AVAILABLE, {"a": True, "b": True}),
        ])
        return products, products[0]

    # (a) single product release request

    def test_full_release_is_accepted_for_apply(self):
        products, highest = self._apply_chain()
        result = self._validate(products, highest, ["starlingx-26.03.1"])
        self.assertEqual((["a_26.03.1", "b_26.03.1"], True, "starlingx-26.03.1"),
                         (sorted(result[0]), result[1], result[2]))

    def test_all_metapackages_listed_count_as_full_release(self):
        # a full set is full even if one of them is not deployable
        products, highest = self._apply_chain()
        result = self._validate(products, highest, ["a_26.03.1", "b_26.03.1"])
        self.assertEqual((["a_26.03.1", "b_26.03.1"], True, "starlingx-26.03.1"),
                         (sorted(result[0]), result[1], result[2]))

    def test_partial_selection_of_deployable_metapackage(self):
        products, highest = self._apply_chain()
        result = self._validate(products, highest, ["a_26.03.2"])
        self.assertEqual((["a_26.03.2"], True, "starlingx-26.03.2"), result)

    def test_partial_selection_with_undeployable_is_rejected(self):
        products, highest = self._apply_chain()
        msg = self._error(products, highest, ["b_26.03.1"])
        self.assertEqual("Metapackages b_26.03.1 can be deployed only by "
                         "selecting its product release", msg)

    def test_duplicates_are_removed(self):
        products, highest = self._apply_chain()
        result = self._validate(products, highest, ["a_26.03.2", "a_26.03.2"])
        self.assertEqual((["a_26.03.2"], True, "starlingx-26.03.2"), result)

    def test_current_running_release_is_rejected(self):
        products, highest = self._apply_chain()
        msg = self._error(products, highest, ["starlingx-26.03.0"])
        self.assertEqual("Cannot deploy the current running release: "
                         "starlingx-26.03.0", msg)

    def test_empty_list_is_rejected(self):
        products, highest = self._apply_chain()
        self.assertEqual("Release list must not be empty",
                         self._error(products, highest, []))

    def test_unknown_release_is_rejected(self):
        products, highest = self._apply_chain()
        self.assertEqual("Releases not found: nope",
                         self._error(products, highest, ["nope"]))

    def test_uploading_release_is_rejected(self):
        products, highest = self._apply_chain()
        products[1].state = states.UPLOADING
        msg = self._error(products, highest, ["starlingx-26.03.1"])
        self.assertEqual("Software release starlingx-26.03.1 is being uploaded, "
                         "please wait for it to be available before deploying.", msg)

    # (b) several sw_release values in a patch

    def test_metapackages_from_several_patch_releases_are_rejected(self):
        products, highest = self._apply_chain()
        msg = self._error(products, highest, ["a_26.03.1", "a_26.03.2"])
        self.assertEqual(
            "A subset of metapackages can only be selected for a single "
            "product release; required releases are deployed automatically. "
            "Found metapackages from versions: 26.03.1, 26.03.2", msg)

    def test_several_patch_product_releases_are_rejected(self):
        products, highest = self._apply_chain()
        msg = self._error(products, highest,
                          ["starlingx-26.03.1", "starlingx-26.03.2"])
        self.assertEqual(
            "A subset of metapackages can only be selected for a single "
            "product release; required releases are deployed automatically. "
            "Found metapackages from versions: 26.03.1, 26.03.2", msg)

    # (c) several sw_release values of one target Sw_Version (upgrade guard)

    def test_several_releases_of_other_sw_version_are_rejected(self):
        products = _build([
            ("26.03.0", states.DEPLOYED, states.DEPLOYED, {"a": True}),
            ("26.10.0", states.AVAILABLE, states.AVAILABLE, {"a": True}),
            ("26.10.1", states.AVAILABLE, states.AVAILABLE, {"a": True}),
        ])
        msg = self._error(products, products[0], ["a_26.10.0", "a_26.10.1"])
        self.assertEqual(
            "A subset of metapackages can only be selected for a single "
            "product release; required releases are deployed automatically. "
            "Found metapackages from versions: 26.10.0, 26.10.1", msg)

    def test_single_release_of_other_sw_version_is_accepted(self):
        products = _build([
            ("26.03.0", states.DEPLOYED, states.DEPLOYED, {"a": True}),
            ("26.10.0", states.AVAILABLE, states.AVAILABLE, {"a": True}),
            ("26.10.1", states.AVAILABLE, states.AVAILABLE, {"a": True}),
        ])
        result = self._validate(products, products[0], ["starlingx-26.10.1"])
        self.assertEqual((["a_26.10.1"], True, "starlingx-26.10.1"), result)

    # (d) remove branch

    def _remove_chain(self):
        # 26.03.0 .. 26.03.2 all deployed, 26.03.2 is the highest
        products = _build([
            ("26.03.0", states.DEPLOYED, states.DEPLOYED, {"a": True, "b": True}),
            ("26.03.1", states.DEPLOYED, states.DEPLOYED, {"a": True, "b": True}),
            ("26.03.2", states.DEPLOYED, states.DEPLOYED, {"a": True, "b": True}),
        ])
        return products, products[2]

    def test_remove_full_release_below_highest(self):
        products, highest = self._remove_chain()
        result = self._validate(products, highest, ["starlingx-26.03.1"])
        self.assertEqual((["a_26.03.2", "b_26.03.2"], False, "starlingx-26.03.1"),
                         (sorted(result[0]), result[1], result[2]))

    def test_remove_individual_metapackage_is_rejected(self):
        products, highest = self._remove_chain()
        msg = self._error(products, highest, ["a_26.03.1"])
        self.assertEqual(
            "Cannot remove metapackages a_26.03.1 individually, removing a "
            "release is only supported by selecting a previous product "
            "release in deployed state", msg)


if __name__ == "__main__":
    unittest.main()
