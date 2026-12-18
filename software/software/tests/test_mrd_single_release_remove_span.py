#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests of single-release behavior: record the current results of
# PatchController._get_metapackages_to_remove and _collect_span_metapackage_ids
# on linear <requires> chains, before multi-release deploy changes them

import unittest
from unittest import mock

from packaging import version

from software.tests import base  # pylint: disable=unused-import # noqa: F401
from software import states
from software.software_controller import PatchController

COMPONENTS = ("distcloud", "infra", "k8s-common")


class FakeMetapackage:
    """Minimal metapackage release stand-in"""

    def __init__(self, component, sw_release, state, product):
        self.id = f"{component}_{sw_release}"
        self.component = component
        self.sw_release = sw_release
        self.state = state
        self.product = product
        self.reboot_required = False


class FakeProductRelease:
    """Minimal product release stand-in; deps is the full requires closure"""

    def __init__(self, rel_id, sw_release, metapackages, deps):
        self.id = rel_id
        self.sw_release = sw_release
        self.metapackages = {mp.id: mp for mp in metapackages}
        self._deps = deps
        self.version_obj = version.parse(sw_release)

    @property
    def state(self):
        mp_states = {mp.state for mp in self.metapackages.values()}
        if mp_states == {states.DEPLOYED}:
            return states.DEPLOYED
        if states.DEPLOYED in mp_states:
            return states.DEPLOYED_PARTIAL
        return states.AVAILABLE

    def get_all_dependencies(self):
        return list(self._deps)


class FakeCollection:
    """Fake SWReleaseCollection exposing what the two functions use"""

    def __init__(self, product_releases, highest_release=None):
        self._products = {r.id: r for r in product_releases}
        self._metapackages = {}
        for r in product_releases:
            self._metapackages.update(r.metapackages)
        self.highest_release = highest_release

    def get_product_release_by_id(self, rel_id):
        return self._products.get(rel_id)

    def get_release_by_id(self, rel_id):
        return self._products.get(rel_id) or self._metapackages.get(rel_id)

    def get_metapackage_release_by_id(self, mp_id):
        return self._metapackages.get(mp_id)

    def get_metapackages_id_by_product_id(self, product_id):
        product = self._products.get(product_id)
        if product is None:
            return None
        return list(product.metapackages)


def all_in(state):
    return {c: state for c in COMPONENTS}


def build_chain(spec):
    """Build a linear chain from [(sw_release, {component: state}), ...],
    lowest first. Each release requires every lower one.
    Returns (collection, {sw_release: product}); highest_release is the last.
    """
    products = []
    by_version = {}
    for sw_release, comp_states in spec:
        rel_id = f"starlingx-{sw_release}"
        mps = [FakeMetapackage(c, sw_release, st, rel_id)
               for c, st in comp_states.items()]
        product = FakeProductRelease(rel_id, sw_release, mps, list(products))
        products.append(product)
        by_version[sw_release] = product
    return FakeCollection(products, highest_release=products[-1]), by_version


class SingleReleaseBase(unittest.TestCase):

    def run_with_chain(self, spec, method, target):
        collection, _ = build_chain(spec)
        with mock.patch.object(PatchController, "__init__", return_value=None):
            controller = PatchController()
        with mock.patch.object(PatchController, "release_collection",
                               new_callable=mock.PropertyMock,
                               return_value=collection):
            return getattr(controller, method)(target)


class TestGetMetapackagesToRemove(SingleReleaseBase):

    def remove(self, spec, target):
        return self.run_with_chain(spec, "_get_metapackages_to_remove", target)

    def test_fully_deployed_chain_removes_releases_above_target(self):
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.DEPLOYED)),
            ("13.0.2", all_in(states.DEPLOYED)),
            ("13.0.3", all_in(states.DEPLOYED)),
        ], "starlingx-13.0.1")

        # order: lowest removed release first, running release last
        self.assertEqual(
            ["distcloud_13.0.2", "infra_13.0.2", "k8s-common_13.0.2",
             "distcloud_13.0.3", "infra_13.0.3", "k8s-common_13.0.3"],
            removed)

    def test_target_is_running_release_removes_nothing(self):
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.DEPLOYED)),
        ], "starlingx-13.0.1")
        self.assertEqual([], removed)

    def test_deployed_partial_release_above_target_removes_only_deployed(self):
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.DEPLOYED)),
            ("13.0.2", {"distcloud": states.DEPLOYED,
                        "infra": states.AVAILABLE,
                        "k8s-common": states.DEPLOYED}),
        ], "starlingx-13.0.1")
        self.assertEqual(["distcloud_13.0.2", "k8s-common_13.0.2"], removed)

    def test_deployed_partial_highest_does_not_cut_traversal(self):
        # the partial highest release must not hide the deployed .1 below it
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.DEPLOYED)),
            ("13.0.2", {"distcloud": states.DEPLOYED,
                        "infra": states.AVAILABLE,
                        "k8s-common": states.AVAILABLE}),
        ], "starlingx-13.0.0")
        self.assertEqual(
            ["distcloud_13.0.1", "infra_13.0.1", "k8s-common_13.0.1",
             "distcloud_13.0.2"],
            removed)

    def test_available_lower_release_is_never_removed(self):
        # .1 is AVAILABLE (skipped in the chain); only deployed mps removed
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.AVAILABLE)),
            ("13.0.2", all_in(states.DEPLOYED)),
        ], "starlingx-13.0.0")
        self.assertEqual(
            ["distcloud_13.0.2", "infra_13.0.2", "k8s-common_13.0.2"], removed)

    def test_remove_selected_metapackages_are_included(self):
        removed = self.remove([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", {"distcloud": states.REMOVE_SELECTED,
                        "infra": states.DEPLOYING,
                        "k8s-common": states.DEPLOYED}),
        ], "starlingx-13.0.0")
        self.assertEqual(["distcloud_13.0.1", "k8s-common_13.0.1"], removed)

    def test_unknown_target_removes_whole_deployed_chain(self):
        removed = self.remove([
            ("13.0.0", {"distcloud": states.DEPLOYED}),
            ("13.0.1", {"distcloud": states.DEPLOYED}),
        ], "starlingx-does-not-exist")
        self.assertEqual(["distcloud_13.0.0", "distcloud_13.0.1"], removed)


class TestCollectSpanMetapackageIds(SingleReleaseBase):

    def span(self, spec, target):
        return self.run_with_chain(spec, "_collect_span_metapackage_ids", target)

    def test_fully_deployed_lower_chain_gives_empty_span(self):
        span = self.span([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.DEPLOYED)),
            ("13.0.2", all_in(states.AVAILABLE)),
        ], "starlingx-13.0.2")
        self.assertEqual([], span)

    def test_available_lower_releases_are_collected_lowest_first(self):
        span = self.span([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.AVAILABLE)),
            ("13.0.2", all_in(states.AVAILABLE)),
            ("13.0.3", all_in(states.AVAILABLE)),
        ], "starlingx-13.0.3")

        # target's own metapackages (13.0.3) are excluded
        self.assertEqual(
            ["distcloud_13.0.1", "infra_13.0.1", "k8s-common_13.0.1",
             "distcloud_13.0.2", "infra_13.0.2", "k8s-common_13.0.2"],
            span)

    def test_deployed_partial_lower_release_skips_deployed_metapackages(self):
        span = self.span([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", {"distcloud": states.AVAILABLE,
                        "infra": states.DEPLOYED,
                        "k8s-common": states.AVAILABLE}),
            ("13.0.2", all_in(states.AVAILABLE)),
        ], "starlingx-13.0.2")
        self.assertEqual(["distcloud_13.0.1", "k8s-common_13.0.1"], span)

    def test_deployed_partial_release_above_target_is_not_in_span(self):
        span = self.span([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", all_in(states.AVAILABLE)),
            ("13.0.2", {"distcloud": states.DEPLOYED,
                        "infra": states.AVAILABLE,
                        "k8s-common": states.AVAILABLE}),
        ], "starlingx-13.0.1")
        self.assertEqual([], span)

    def test_non_deployed_non_available_states_are_collected(self):
        span = self.span([
            ("13.0.0", all_in(states.DEPLOYED)),
            ("13.0.1", {"distcloud": states.DEPLOYING,
                        "infra": states.DEPLOYED,
                        "k8s-common": states.REMOVE_SELECTED}),
            ("13.0.2", all_in(states.AVAILABLE)),
        ], "starlingx-13.0.2")
        self.assertEqual(["distcloud_13.0.1", "k8s-common_13.0.1"], span)

    def test_first_release_has_empty_span(self):
        span = self.span([
            ("13.0.0", all_in(states.AVAILABLE)),
            ("13.0.1", all_in(states.AVAILABLE)),
        ], "starlingx-13.0.0")
        self.assertEqual([], span)

    def test_unknown_target_gives_empty_span(self):
        span = self.span([
            ("13.0.0", all_in(states.AVAILABLE)),
        ], "starlingx-does-not-exist")
        self.assertEqual([], span)
