#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests: record the single-release behavior of
# PatchController.install_releases / install_releases_thread for a single
# product release before multi-release deploy changes

from pathlib import Path
import unittest
from unittest import mock

from software.tests import base  # noqa: F401 pylint: disable=unused-import
from software.exceptions import BranchNotFound
from software.software_controller import PatchController
from software import constants
from software import release_data
from software import states
from software import utils
from software.tests.test_software_controller import _FakeInstallMp
from software.tests.test_software_controller import _FakeProductRelease

SW_RELEASE = "26.10.2"
SW_VERSION = "26.10"
PRODUCT_ID = "starlingx-26.10.2"
REQUIRED_ID = "starlingx-26.10.1"
FEED_REPO = "/var/www/pages/feed/rel-26.10/ostree_repo"
BASE_COMMIT = "base-commit"
NEW_COMMIT = "new-commit"
# the base branch is the required product release
BASE_COMMIT_KEY = REQUIRED_ID


class InstallScenario:
    """Wire the mocks install_releases needs and keep handles to them.

    The product has three metapackages: infra (AVAILABLE), swmgmt (DEPLOYED)
    and k8s (AVAILABLE). The deploy set is [infra] (or [infra, k8s] for the
    full-product scenarios).
    """

    def __init__(self, testcase, deploy=("infra",), requires=(REQUIRED_ID,),
                 equivalent=False, existing_commit=None, branch_commits=None,
                 real_check=False, all_available=False):
        # all_available: the whole product is being deployed from scratch
        self.mps = {
            "infra": _FakeInstallMp("infra", SW_RELEASE, SW_VERSION, PRODUCT_ID, states.AVAILABLE),
            "swmgmt": _FakeInstallMp(
                "swmgmt", SW_RELEASE, SW_VERSION, PRODUCT_ID,
                states.AVAILABLE if all_available else states.DEPLOYED),
            "k8s": _FakeInstallMp("k8s", SW_RELEASE, SW_VERSION, PRODUCT_ID, states.AVAILABLE),
        }
        mp_list = list(self.mps.values())
        self.product = _FakeProductRelease(PRODUCT_ID, SW_RELEASE, mp_list, deps=[])
        self.product.requires_release_ids = list(requires)

        self.deploy_set = release_data.MetapackageDeploymentSet(
            [self.mps[name] for name in deploy])

        self.collection = mock.MagicMock()
        by_id = {PRODUCT_ID: self.product}
        by_id.update({mp.id: mp for mp in mp_list})
        self.collection.get_release_by_id.side_effect = by_id.get
        self.collection.get_ordered_metapackages.return_value = [self.mps["swmgmt"]]
        self.collection.find_commit_for_metapackages.return_value = existing_commit

        # branch tips known to the feed; any other branch raises BranchNotFound
        self.branch_commits = {BASE_COMMIT_KEY: BASE_COMMIT}
        self.branch_commits.update(branch_commits or {})
        self.sim = mock.MagicMock()
        self.sim.get_branch_commit.side_effect = self._get_branch_commit
        self.sim.create_branch.side_effect = self._create_branch

        self.check_equivalent = mock.MagicMock(return_value=equivalent)

        patches = [
            mock.patch.object(PatchController, "release_collection", self.collection),
            mock.patch.object(PatchController, "check_product_release_deployable_branch",
                              self.check_equivalent if not real_check
                              else PatchController.check_product_release_deployable_branch),
            mock.patch("software.software_controller.SoftwareInventoryManager",
                       return_value=self.sim),
            mock.patch("software.software_controller.get_SWReleaseCollection",
                       return_value=self.collection),
            mock.patch("software.release_data.get_SWReleaseCollection",
                       return_value=self.collection),
            mock.patch("software.software_controller.utils.get_highest_required_release",
                       return_value=REQUIRED_ID if requires else None),
            mock.patch("software.software_controller.apt_utils"),
            mock.patch("software.software_controller.ostree_utils"),
            mock.patch("software.software_controller.plugin_runner"),
            mock.patch("software.software_controller.reload_release_data"),
            mock.patch("software.software_controller.audit_log_info"),
            mock.patch("software.software_controller.utils.record_custom_branch"),
        ]
        started = [p.start() for p in patches]
        testcase.addCleanup(mock.patch.stopall)
        (_, _, _, _, _, self.get_highest, self.apt_utils, self.ostree_utils,
         self.plugin_runner, _, _, self.record_branch) = started

        self.controller = PatchController.__new__(PatchController)
        self.controller.pre_bootstrap = False
        self.controller.append_commit_to_metadata = mock.MagicMock()
        self.controller._ensure_release_branch = mock.MagicMock()  # pylint: disable=protected-access

    def _get_branch_commit(self, branch):
        if branch not in self.branch_commits:
            raise BranchNotFound(branch)
        return self.branch_commits[branch]

    def _create_branch(self, commit, branch):
        # the branch exists (at the base commit) once created
        self.branch_commits[branch] = commit

    def run(self):
        self.controller.install_releases(self.deploy_set, FEED_REPO)

    @property
    def branch_name(self):
        return utils.get_partial_branch_name(
            PRODUCT_ID, ["infra_26.10.2", "swmgmt_26.10.2"])


class TestInstallReleasesPartialBuild(unittest.TestCase):

    def test_base_comes_from_highest_required_release(self):
        sc = InstallScenario(self)
        sc.run()

        sc.get_highest.assert_called_once_with([REQUIRED_ID])
        # base branch is rebuilt if missing, and the new branch starts on its commit
        sc.controller._ensure_release_branch.assert_called_once_with(  # pylint: disable=protected-access
            REQUIRED_ID, sc.sim)
        sc.sim.create_branch.assert_called_once_with(BASE_COMMIT, sc.branch_name)

    def test_base_falls_back_to_deploy_ref_without_requires(self):
        sc = InstallScenario(self, requires=(),
                             branch_commits={constants.OSTREE_REF: BASE_COMMIT})
        sc.run()

        # the deploy ref always exists, so it is not ensured
        sc.controller._ensure_release_branch.assert_not_called()  # pylint: disable=protected-access
        sc.sim.create_branch.assert_called_once_with(BASE_COMMIT, sc.branch_name)

    def test_branch_name_has_product_id_prefix(self):
        sc = InstallScenario(self)
        sc.run()

        branch = sc.apt_utils.run_install.call_args.kwargs["branch"]
        self.assertEqual(sc.branch_name, branch)
        self.assertTrue(branch.startswith(f"{PRODUCT_ID}-"))

    def test_run_install_arguments(self):
        sc = InstallScenario(self)
        sc.run()

        sc.apt_utils.run_install.assert_called_once()
        args = sc.apt_utils.run_install.call_args
        self.assertEqual(FEED_REPO, args.args[0])
        self.assertEqual(SW_VERSION, args.args[1])
        self.assertEqual(PRODUCT_ID, args.args[2])
        self.assertCountEqual(["meta-infra", "meta-swmgmt"], args.args[3])
        self.assertFalse(args.args[4])
        self.assertEqual({"branch": sc.branch_name}, args.kwargs)

    def test_old_branch_deleted_then_built_deployed_and_recorded(self):
        sc = InstallScenario(self)
        sc.run()

        sc.sim.delete_ref.assert_called_once_with(sc.branch_name)
        sc.sim.deploy.assert_called_once_with(sc.branch_name)
        sc.record_branch.assert_called_once_with(
            sc.branch_name, PRODUCT_ID, ["infra_26.10.2", "swmgmt_26.10.2"])
        sc.check_equivalent.assert_called_once_with(sc.deploy_set)

    def test_exact_set_lookup_uses_total_set_ids(self):
        sc = InstallScenario(self)
        sc.run()

        sc.collection.find_commit_for_metapackages.assert_called_once()
        looked_up = sc.collection.find_commit_for_metapackages.call_args.args[0]
        self.assertCountEqual(["infra_26.10.2", "swmgmt_26.10.2"], looked_up)

    def test_append_commit_scope_is_total_set(self):
        sc = InstallScenario(self)

        # run_install creates the commit on the custom branch
        def fake_install(*_args, **kwargs):
            sc.branch_commits[kwargs["branch"]] = NEW_COMMIT
        sc.apt_utils.run_install.side_effect = fake_install
        sc.run()

        calls = sc.controller.append_commit_to_metadata.call_args_list
        appended = {c.args[0]: c.args[1] for c in calls}
        # deployed (swmgmt) and deploying (infra) members get the commit;
        # k8s, outside the total set, does not
        expected = {
            str(Path(states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[states.AVAILABLE]) /
                sc.mps["infra"].metadata_filename): NEW_COMMIT,
            str(Path(states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[states.DEPLOYED]) /
                sc.mps["swmgmt"].metadata_filename): NEW_COMMIT,
        }
        self.assertEqual(2, len(calls))
        self.assertEqual(expected, appended)

    def test_post_install_updates_feed_summary(self):
        sc = InstallScenario(self)
        sc.run()

        sc.ostree_utils.add_tombstone_commit_if_prepatched.assert_called_once_with(
            constants.OSTREE_REF, FEED_REPO)
        sc.ostree_utils.update_repo_summary_file.assert_called_once_with(FEED_REPO)


class TestInstallReleasesReuse(unittest.TestCase):

    def test_matching_branch_commit_is_reused(self):
        sc = InstallScenario(self, existing_commit="existing")
        # the branch name is only known once the set is hashed
        sc.branch_commits[sc.branch_name] = "existing"
        sc.run()

        sc.sim.deploy.assert_called_once_with(sc.branch_name)
        sc.apt_utils.run_install.assert_not_called()
        sc.sim.create_branch.assert_not_called()
        sc.sim.delete_ref.assert_not_called()
        sc.controller.append_commit_to_metadata.assert_not_called()
        sc.record_branch.assert_not_called()

    def test_commit_mismatch_rebuilds(self):
        sc = InstallScenario(self, existing_commit="existing")
        sc.branch_commits[sc.branch_name] = "other"
        sc.run()

        sc.apt_utils.run_install.assert_called_once()
        sc.sim.delete_ref.assert_called_once_with(sc.branch_name)

    def test_known_commit_but_missing_branch_rebuilds(self):
        sc = InstallScenario(self, existing_commit="existing")
        sc.run()

        sc.apt_utils.run_install.assert_called_once()


class TestInstallReleasesFullRelease(unittest.TestCase):

    def test_equivalent_branch_uses_apply_deployable_branch(self):
        sc = InstallScenario(self, equivalent=True)
        with mock.patch.object(PatchController, "apply_deployable_branch") as apply_mock:
            sc.run()

        sc.check_equivalent.assert_called_once_with(sc.deploy_set)
        apply_mock.assert_called_once_with(sc.deploy_set)
        sc.apt_utils.run_install.assert_not_called()
        sc.sim.create_branch.assert_not_called()
        sc.controller.append_commit_to_metadata.assert_not_called()

    def test_equivalent_branch_deploys_product_branch(self):
        # real apply_deployable_branch: ensure the product branch, then deploy it
        sc = InstallScenario(self, equivalent=True)
        sc.run()

        sc.controller._ensure_release_branch.assert_called_once_with(  # pylint: disable=protected-access
            PRODUCT_ID, sc.sim)
        sc.sim.deploy.assert_called_once_with(PRODUCT_ID)
        sc.apt_utils.run_install.assert_not_called()

    def test_real_equivalence_check_matches_product_branch_tip(self):
        sc = InstallScenario(self, deploy=("infra", "swmgmt", "k8s"), real_check=True,
                             all_available=True, existing_commit="tip", branch_commits={PRODUCT_ID: "tip"})
        sc.run()

        sc.sim.deploy.assert_called_once_with(PRODUCT_ID)
        sc.apt_utils.run_install.assert_not_called()
        sc.sim.create_branch.assert_not_called()

    def test_total_set_equal_to_product_uses_product_branch(self):
        # no equivalence, but deployed + new members cover the whole product
        sc = InstallScenario(self, deploy=("infra", "k8s"))
        sc.run()

        sc.controller._ensure_release_branch.assert_called_once_with(  # pylint: disable=protected-access
            PRODUCT_ID, sc.sim)
        sc.sim.deploy.assert_called_once_with(PRODUCT_ID)
        sc.apt_utils.run_install.assert_not_called()
        sc.sim.create_branch.assert_not_called()
        sc.controller.append_commit_to_metadata.assert_not_called()


class TestInstallReleasesThread(unittest.TestCase):

    def _run_thread(self, upgrade, set_commit="set-commit", **kwargs):
        controller = PatchController.__new__(PatchController)
        controller.install_releases = mock.MagicMock()
        controller.send_latest_feed_commit_to_agent = mock.MagicMock()
        controller.software_sync = mock.MagicMock()
        controller._deploy_upgrade_start = mock.MagicMock(return_value=True)  # pylint: disable=protected-access
        controller.db_api_instance = mock.MagicMock()

        collection = mock.MagicMock()
        collection.find_commit_for_metapackages.return_value = set_commit
        infra = _FakeInstallMp("infra", SW_RELEASE, SW_VERSION, PRODUCT_ID, states.AVAILABLE)
        swmgmt = _FakeInstallMp("swmgmt", SW_RELEASE, SW_VERSION, PRODUCT_ID, states.AVAILABLE)
        mp_set = release_data.MetapackageDeploymentSet([infra, swmgmt])

        class SyncThread:
            def __init__(self, target):
                self.target = target

            def start(self):
                self.target()

        with mock.patch("software.software_controller.threading.Thread", SyncThread), \
                mock.patch("software.release_data.get_SWReleaseCollection",
                           return_value=collection), \
                mock.patch("software.software_controller.ostree_utils") as ostree, \
                mock.patch("software.software_controller.DeployState") as deploy_state_cls, \
                mock.patch("software.software_controller.audit_log_info"):
            ostree.get_feed_latest_commit.return_value = "feed-commit"
            controller.install_releases_thread(mp_set, FEED_REPO, upgrade=upgrade, **kwargs)
        return controller, collection, deploy_state_cls.get_instance.return_value

    def test_upgrade_branch_looks_up_exact_set_commit(self):
        controller, collection, deploy_state = self._run_thread(True, extra="x")

        controller.install_releases.assert_called_once()
        collection.find_commit_for_metapackages.assert_called_once_with(
            ["infra_26.10.2", "swmgmt_26.10.2"])
        controller.db_api_instance.update_deploy.assert_called_once_with(
            commit_id="set-commit")
        controller._deploy_upgrade_start.assert_called_once_with(  # pylint: disable=protected-access
            SW_RELEASE, "set-commit", extra="x")
        deploy_state.start_done.assert_not_called()
        deploy_state.start_failed.assert_not_called()

    def test_upgrade_without_set_commit_fails_deploy_start(self):
        controller, _, deploy_state = self._run_thread(True, set_commit=None)

        controller.db_api_instance.update_deploy.assert_not_called()
        controller._deploy_upgrade_start.assert_not_called()  # pylint: disable=protected-access
        deploy_state.start_failed.assert_called_once_with()
        deploy_state.start_done.assert_not_called()

    def test_non_upgrade_moves_to_start_done_with_feed_commit(self):
        controller, collection, deploy_state = self._run_thread(False)

        deploy_state.start_done.assert_called_once_with("feed-commit")
        collection.find_commit_for_metapackages.assert_not_called()
        controller._deploy_upgrade_start.assert_not_called()  # pylint: disable=protected-access
        controller.db_api_instance.update_deploy.assert_not_called()
