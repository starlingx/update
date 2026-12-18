#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests: record the single-release behavior of
# PatchController.software_deploy_start_api before multi-release deploy changes

import unittest
from unittest import mock

import software.tests.base  # noqa: F401 pylint: disable=unused-import
from software import constants
from software import states
from software.exceptions import SoftwareServiceError
from software.software_controller import PatchController

CTRL = "software.software_controller"
FEED_26_03 = f"{constants.FEED_OSTREE_BASE_DIR}/rel-26.03/ostree_repo"
FEED_26_10 = f"{constants.FEED_OSTREE_BASE_DIR}/rel-26.10/ostree_repo"


def make_mp(rel_id, product, sw_release, sw_version, reboot_required=False):
    return mock.Mock(id=rel_id, sw_release=sw_release, sw_version=sw_version,
                     product=product, state=states.DEPLOY_SELECTED,
                     reboot_required=reboot_required, base_commit_id=None,
                     is_pre_upgrade_deploy_release=False)


@mock.patch(f"{CTRL}.PatchController.__init__", return_value=None)
class TestStartApi(unittest.TestCase):

    def setUp(self):
        patchers = {
            "deploy_state_cls": mock.patch(f"{CTRL}.DeployState"),
            "release_state_cls": mock.patch(f"{CTRL}.ReleaseState"),
            "sim_cls": mock.patch(f"{CTRL}.SoftwareInventoryManager"),
            "k8s_ver": mock.patch(f"{CTRL}.get_active_k8s_ver", return_value="v1.30"),
            "collect_load": mock.patch(f"{CTRL}.collect_current_load_for_hosts"),
            "create_hosts": mock.patch(f"{CTRL}.create_deploy_hosts"),
            "audit": mock.patch(f"{CTRL}.audit_log_info"),
            "hostname": mock.patch(f"{CTRL}.socket.gethostname",
                                   return_value=constants.CONTROLLER_0_HOSTNAME),
            "sw_version": mock.patch(f"{CTRL}.SW_VERSION", "26.03"),
            # the require_deploy_state decorator reads the current state
            "state": mock.patch("software.deploy_state.DeployState.get_deploy_state",
                                return_value=None),
            "ctrl_swrc": mock.patch(f"{CTRL}.get_SWReleaseCollection"),
            "rd_swrc": mock.patch("software.release_data.get_SWReleaseCollection"),
        }
        self.m = {}
        for name, patcher in patchers.items():
            self.m[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.deploy_state = self.m["deploy_state_cls"].get_instance.return_value
        self.m["sim_cls"].return_value.get_deployed_commit.return_value = "rollback-sha"

    def _controller(self, mps, target_product, sw_release, span_ids=(),
                    commit_id="commit-sha"):
        c = PatchController()
        c.pre_bootstrap = False
        c.install_local = False
        c._get_metapackages_to_deploy = mock.Mock(return_value=(
            [mp.id for mp in mps], dict(info="", warning="", error=""), target_product))
        c._collect_span_metapackage_ids = mock.Mock(return_value=list(span_ids))
        c._should_run_precheck_prior_deploy_start = mock.Mock(return_value=False)
        c._safe_remove_precheck_result_file = mock.Mock()
        c._get_highest_deployed = mock.Mock(return_value=[("comp", "26.03.0", sw_release)])
        c.software_sync = mock.Mock()
        c.install_releases_thread = mock.Mock()

        rc = mock.Mock()
        rc.get_ordered_metapackages.return_value = mps
        rc.running_release = mock.Mock(sw_release="26.03.0")
        # target is not below the highest release, so this is an apply
        target_release = mock.MagicMock()
        target_release.__lt__.return_value = False
        rc.get_product_release_by_id.return_value = target_release
        product_release = rc.get_product_release_by_id.return_value
        product_release.pre_upgrade_deploy = {}
        product_release.requires_release_ids = []
        rc.get_metapackage_release_by_id.side_effect = (
            lambda mp_id: make_mp(mp_id, "low", "26.03.0", "26.03"))
        self.m["ctrl_swrc"].return_value = rc
        self.m["rd_swrc"].return_value.find_commit_for_metapackages.return_value = commit_id
        return c

    def test_patch_single_release_start(self, _mock_init):
        mps = [make_mp("a-1.0", "stx-26.03.1", "26.03.1", "26.03", reboot_required=True),
               make_mp("b-1.0", "stx-26.03.1", "26.03.1", "26.03")]
        c = self._controller(mps, "stx-26.03.1", "26.03.1")

        res = c.software_deploy_start_api(["stx-26.03.1"], False)

        # selection and span collection
        c._get_metapackages_to_deploy.assert_called_once_with(["stx-26.03.1"])
        c._collect_span_metapackage_ids.assert_called_once_with("stx-26.03.1")
        # precheck covers selected + span metapackages
        args = c._should_run_precheck_prior_deploy_start.call_args[0]
        self.assertEqual(("26.03.1", False, True, ["a-1.0", "b-1.0"]), args)
        c._safe_remove_precheck_result_file.assert_called_once_with("26.03.1")
        # metapackages moved to DEPLOYING
        self.m["release_state_cls"].assert_called_once_with(release_ids=["a-1.0", "b-1.0"])
        self.m["release_state_cls"].return_value.start_deploy.assert_called_once_with()
        c.software_sync.assert_called_once_with()
        # deploy record: commit_id is None for a patch, rollback from the feed
        self.m["sim_cls"].assert_called_once_with("26.03")
        self.deploy_state.start.assert_called_once_with(
            self.m["ctrl_swrc"].return_value.running_release, "26.03.1", FEED_26_03, None, True,
            [("comp", "26.03.0", "26.03.1")],
            initial_kube_version="v1.30", rollback_commit_id="rollback-sha")
        # install thread: upgrade is False
        c.install_releases_thread.assert_called_once()
        targs, tkwargs = c.install_releases_thread.call_args
        self.assertEqual(["a-1.0", "b-1.0"], targs[0].metapackage_ids)
        self.assertEqual((FEED_26_03, False), targs[1:])
        self.assertEqual({"initial_kube_version": "v1.30",
                          "rollback_commit_id": "rollback-sha"}, tkwargs)
        # info output
        self.assertEqual("", res["error"])
        self.assertEqual(
            "a-1.0, b-1.0 is now starting, await for the states: "
            "[deploy-start-done | deploy-start-failed] in 'software deploy show'\n",
            res["info"])

    def test_patch_rollback_commit_none_when_feed_lookup_fails(self, _mock_init):
        mps = [make_mp("a-1.0", "stx-26.03.1", "26.03.1", "26.03")]
        c = self._controller(mps, "stx-26.03.1", "26.03.1")
        self.m["sim_cls"].return_value.get_deployed_commit.side_effect = Exception("boom")

        c.software_deploy_start_api(["stx-26.03.1"], False)

        _args, kwargs = self.deploy_state.start.call_args
        self.assertIsNone(kwargs["rollback_commit_id"])

    def test_patch_prerequisites_not_deployed_blocks_start(self, _mock_init):
        mps = [make_mp("a-1.0", "stx-26.03.1", "26.03.1", "26.03")]
        c = self._controller(mps, "stx-26.03.1", "26.03.1")
        product = self.m["ctrl_swrc"].return_value.get_product_release_by_id.return_value
        product.id = "stx-26.03.1"
        product.requires_release_ids = ["stx-26.03.0"]
        product.are_prerequisites_deployed.return_value = False
        product.requires_chain_deployable.return_value = False

        res = c.software_deploy_start_api(["stx-26.03.1"], False)

        self.assertEqual("Product release stx-26.03.1 requires the following releases "
                         "to be deployed or available: stx-26.03.0", res["error"])
        product.requires_chain_deployable.assert_called_once_with(
            [states.AVAILABLE, states.DEPLOY_SELECTED, states.DEPLOYED_PARTIAL])
        c._collect_span_metapackage_ids.assert_not_called()
        self.deploy_state.start.assert_not_called()
        c.install_releases_thread.assert_not_called()

    def test_upgrade_start(self, _mock_init):
        mps = [make_mp("n-1.0", "stx-26.10.0", "26.10.0", "26.10"),
               make_mp("m-1.0", "stx-26.10.0", "26.10.0", "26.10")]
        c = self._controller(mps, "stx-26.10.0", "26.10.0", span_ids=["low-1.0"],
                             commit_id="upgrade-sha")

        res = c.software_deploy_start_api(["stx-26.10.0"], False)

        # whole-chain span is collected for the target product
        c._collect_span_metapackage_ids.assert_called_once_with("stx-26.10.0")
        args, _kwargs = c._should_run_precheck_prior_deploy_start.call_args
        self.assertEqual(("26.10.0", False, False, ["n-1.0", "m-1.0", "low-1.0"]), args)
        # target set + span moved to DEPLOYING
        self.m["release_state_cls"].assert_called_once_with(
            release_ids=["n-1.0", "m-1.0", "low-1.0"])
        # rollback commit read from the running (from) release feed
        self.m["sim_cls"].assert_called_once_with("26.03")
        # commit_id is passed for an upgrade, against the target feed
        self.deploy_state.start.assert_called_once_with(
            self.m["ctrl_swrc"].return_value.running_release, "26.10.0", FEED_26_10, "upgrade-sha",
            False, [("comp", "26.03.0", "26.10.0")],
            initial_kube_version="v1.30", rollback_commit_id="rollback-sha")
        targs, _tkwargs = c.install_releases_thread.call_args
        self.assertEqual(["n-1.0", "m-1.0"], targs[0].metapackage_ids)
        self.assertEqual((FEED_26_10, True), targs[1:])
        self.assertEqual("", res["error"])
        self.assertIn("is now starting", res["info"])

    def test_upgrade_reboot_required_from_span_metapackage(self, _mock_init):
        mps = [make_mp("n-1.0", "stx-26.10.0", "26.10.0", "26.10")]
        c = self._controller(mps, "stx-26.10.0", "26.10.0", span_ids=["low-1.0"])
        self.m["ctrl_swrc"].return_value.get_metapackage_release_by_id.side_effect = (
            lambda mp_id: make_mp(mp_id, "low", "26.03.0", "26.03", reboot_required=True))

        c.software_deploy_start_api(["stx-26.10.0"], False)

        args, _kwargs = self.deploy_state.start.call_args
        self.assertTrue(args[4])

    def test_upgrade_requires_controller_0(self, _mock_init):
        mps = [make_mp("n-1.0", "stx-26.10.0", "26.10.0", "26.10")]
        c = self._controller(mps, "stx-26.10.0", "26.10.0")
        self.m["hostname"].return_value = constants.CONTROLLER_1_HOSTNAME

        with self.assertRaises(SoftwareServiceError) as ctx:
            c.software_deploy_start_api(["stx-26.10.0"], False)

        self.assertIn("needs to be executed in controller-0", str(ctx.exception))
        c._collect_span_metapackage_ids.assert_not_called()
        self.deploy_state.start.assert_not_called()

    def test_patch_allowed_on_controller_1(self, _mock_init):
        mps = [make_mp("a-1.0", "stx-26.03.1", "26.03.1", "26.03")]
        c = self._controller(mps, "stx-26.03.1", "26.03.1")
        self.m["hostname"].return_value = constants.CONTROLLER_1_HOSTNAME

        res = c.software_deploy_start_api(["stx-26.03.1"], False)

        self.assertEqual("", res["error"])
        self.deploy_state.start.assert_called_once()
