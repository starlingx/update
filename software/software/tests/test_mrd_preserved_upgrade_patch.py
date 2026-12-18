#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Tests of the multi-release behavior introduced by the commit "Add upgrade
# support to major release + patch", which must be preserved by the
# multi-release deploy changes

import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import software.tests.base  # noqa: F401 pylint: disable=unused-import
from software import constants
from software import states
from software import utils
from software.deploy_state import DEPLOY_STATES
from software.exceptions import SoftwareServiceError
from software.software_controller import PatchController

CTRL = "software.software_controller"
FEED_26_03 = f"{constants.FEED_OSTREE_BASE_DIR}/rel-26.03/ostree_repo"
FEED_26_10 = f"{constants.FEED_OSTREE_BASE_DIR}/rel-26.10/ostree_repo"


class TestGetSoftwareDeployScriptPreserved(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patcher = mock.patch("software.utils.get_release_path",
                             side_effect=lambda v: Path(self.tmp) / v)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _touch(self, release, *relpaths):
        for rel in relpaths:
            path = Path(self.tmp) / release / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

    def test_returns_single_path_string(self):
        self._touch("26.03.0", "mp-a/bin/deploy-start")

        res = utils.get_software_deploy_script("26.03.0", "deploy-start")

        self.assertIsInstance(res, str)
        self.assertEqual(str(Path(self.tmp) / "26.03.0/mp-a/bin/deploy-start"), res)

    def test_none_when_not_found(self):
        self._touch("26.03.0", "mp-a/bin/other")
        self.assertIsNone(utils.get_software_deploy_script(["26.03.0"], "deploy-start"))

    def test_highest_release_first(self):
        self._touch("26.03.0", "mp-a/bin/deploy-start")
        self._touch("26.03.1", "mp-a/bin/deploy-start")

        res = utils.get_software_deploy_script(["26.03.0", "26.03.1"], "deploy-start")

        self.assertEqual(str(Path(self.tmp) / "26.03.1/mp-a/bin/deploy-start"), res)

    def test_highest_release_is_numeric_not_lexical(self):
        self._touch("26.03.9", "mp-a/bin/deploy-start")
        self._touch("26.03.10", "mp-a/bin/deploy-start")

        res = utils.get_software_deploy_script(["26.03.10", "26.03.9"], "deploy-start")

        self.assertEqual(str(Path(self.tmp) / "26.03.10/mp-a/bin/deploy-start"), res)

    def test_multiple_matches_in_one_release_raises(self):
        self._touch("26.03.1", "mp-a/bin/deploy-start", "mp-b/bin/deploy-start")

        with self.assertRaises(SoftwareServiceError) as ctx:
            utils.get_software_deploy_script(["26.03.1"], "deploy-start")

        self.assertIn("Found multiple deploy-start scripts under release 26.03.1",
                      str(ctx.exception))

    def test_falls_back_to_lower_release_without_match(self):
        self._touch("26.03.0", "mp-a/bin/deploy-start")
        self._touch("26.03.1", "mp-a/bin/other")

        res = utils.get_software_deploy_script(["26.03.1", "26.03.0"], "deploy-start")

        self.assertEqual(str(Path(self.tmp) / "26.03.0/mp-a/bin/deploy-start"), res)

    def test_one_match_per_release_is_not_an_error(self):
        self._touch("26.03.0", "mp-a/bin/deploy-start")
        self._touch("26.03.1", "mp-b/bin/deploy-start")

        res = utils.get_software_deploy_script(["26.03.0", "26.03.1"], "deploy-start")

        self.assertIn("26.03.1", res)


@mock.patch(f"{CTRL}.PatchController.__init__", return_value=None)
class TestDeployUpgradeStartPreserved(unittest.TestCase):

    @staticmethod
    def _controller(deploying_sw_releases):
        c = PatchController()
        rc = mock.Mock()
        rc.iterate_releases_by_state.return_value = [
            mock.Mock(sw_release=v) for v in deploying_sw_releases]
        return c, rc

    @mock.patch(f"{CTRL}.utils.get_software_deploy_script", return_value=None)
    def test_passes_deploying_release_versions(self, mock_script, _mock_init):
        c, rc = self._controller(["26.03.0", "26.10.0"])

        with mock.patch(f"{CTRL}.get_SWReleaseCollection", return_value=rc):
            with self.assertRaises(SoftwareServiceError):
                c._deploy_upgrade_start("26.10.0", "sha")  # pylint: disable=protected-access

        rc.iterate_releases_by_state.assert_called_once_with(states.DEPLOYING)
        mock_script.assert_called_once_with(["26.03.0", "26.10.0"],
                                            constants.DEPLOY_START_SCRIPT)

    @mock.patch(f"{CTRL}.utils.get_software_deploy_script", return_value=None)
    def test_falls_back_to_to_release_when_none_deploying(self, mock_script, _mock_init):
        c, rc = self._controller([])

        with mock.patch(f"{CTRL}.get_SWReleaseCollection", return_value=rc):
            with self.assertRaises(SoftwareServiceError) as ctx:
                c._deploy_upgrade_start("26.10.0", "sha")  # pylint: disable=protected-access

        mock_script.assert_called_once_with("26.10.0", constants.DEPLOY_START_SCRIPT)
        self.assertIn("script was not found", str(ctx.exception))


def make_mp(rel_id, product, sw_release, sw_version):
    return mock.Mock(id=rel_id, sw_release=sw_release, sw_version=sw_version,
                     product=product, state=states.DEPLOY_SELECTED,
                     reboot_required=False, base_commit_id=None,
                     is_pre_upgrade_deploy_release=False)


@mock.patch(f"{CTRL}.PatchController.__init__", return_value=None)
class TestRollbackCommitIdFromRunningFeedPreserved(unittest.TestCase):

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
            "state": mock.patch("software.deploy_state.DeployState.get_deploy_state",
                                return_value=None),
            "ctrl_swrc": mock.patch(f"{CTRL}.get_SWReleaseCollection"),
            "rd_swrc": mock.patch("software.release_data.get_SWReleaseCollection"),
        }
        self.m = {}
        for name, patcher in patchers.items():
            self.m[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.m["sim_cls"].return_value.get_deployed_commit.return_value = "rollback-sha"

    def _controller(self, mps, target_product, sw_release):
        c = PatchController()
        c.pre_bootstrap = False
        c.install_local = False
        c._get_metapackages_to_deploy = mock.Mock(return_value=(
            [mp.id for mp in mps], dict(info="", warning="", error=""), target_product))
        c._collect_span_metapackage_ids = mock.Mock(return_value=[])
        c._should_run_precheck_prior_deploy_start = mock.Mock(return_value=False)
        c._safe_remove_precheck_result_file = mock.Mock()
        c._get_highest_deployed = mock.Mock(return_value=[("comp", "26.03.0", sw_release)])
        c.software_sync = mock.Mock()
        c.install_releases_thread = mock.Mock()

        rc = mock.Mock()
        rc.get_ordered_metapackages.return_value = mps
        rc.running_release = mock.Mock(sw_release="26.03.0")
        target_release = mock.MagicMock()
        target_release.__lt__.return_value = False
        rc.get_product_release_by_id.return_value = target_release
        target_release.pre_upgrade_deploy = {}
        target_release.requires_release_ids = []
        rc.get_metapackage_release_by_id.side_effect = (
            lambda mp_id: make_mp(mp_id, "low", "26.03.0", "26.03"))
        self.m["ctrl_swrc"].return_value = rc
        self.m["rd_swrc"].return_value.find_commit_for_metapackages.return_value = "sha"
        return c

    def test_upgrade_reads_commit_from_running_release_feed(self, _mock_init):
        mps = [make_mp("n-1.0", "stx-26.10.0", "26.10.0", "26.10")]
        c = self._controller(mps, "stx-26.10.0", "26.10.0")

        c.software_deploy_start_api(["stx-26.10.0"], False)

        # inventory of the running (26.03) feed, not of the target (26.10) one
        self.m["sim_cls"].assert_called_once_with("26.03")
        deploy_state = self.m["deploy_state_cls"].get_instance.return_value
        args, kwargs = deploy_state.start.call_args
        self.assertEqual(FEED_26_10, args[2])
        self.assertEqual("rollback-sha", kwargs["rollback_commit_id"])


def make_deploy(**overrides):
    deploy = {"from_release": "26.03.0", "to_release": "26.10.0",
              "feed_repo": FEED_26_03, "metapackages": None,
              "pre_upgrade_deploy": False}
    deploy.update(overrides)
    return deploy


@mock.patch(f"{CTRL}.PatchController.__init__", return_value=None)
class TestAbortRollbackCommitPreserved(unittest.TestCase):
    """software_deploy_abort_api feeds the activate-rollback and host-rollback
    steps with the commit stored in the deploy record
    """

    def setUp(self):
        patchers = {
            "deploy_state_cls": mock.patch(f"{CTRL}.DeployState"),
            "release_state_cls": mock.patch(f"{CTRL}.ReleaseState"),
            "host_state_cls": mock.patch(f"{CTRL}.DeployHostState"),
            "sim_cls": mock.patch(f"{CTRL}.SoftwareInventoryManager"),
            "ostree": mock.patch(f"{CTRL}.ostree_utils"),
            "swrc": mock.patch(f"{CTRL}.get_SWReleaseCollection"),
            "state": mock.patch("software.deploy_state.DeployState.get_deploy_state",
                                return_value=DEPLOY_STATES.HOST_DONE),
        }
        self.m = {}
        for name, patcher in patchers.items():
            self.m[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.deploy_state = self.m["deploy_state_cls"].get_instance.return_value
        self.rs = self.m["release_state_cls"].return_value
        self.rs.has_release_id.return_value = False
        self.rc = self.m["swrc"].return_value
        self.rc.get_release_id_by_sw_release.side_effect = lambda v: f"stx-{v}"

    def _controller(self, deploy):
        c = PatchController()
        c.db_api_instance = mock.Mock()
        c.db_api_instance.get_current_deploy.return_value = deploy
        c.db_api_instance.get_deploy_host.return_value = []
        c.manage_software_alarm = mock.Mock()
        c.software_sync = mock.Mock()
        c.send_latest_feed_commit_to_agent = mock.Mock()
        c._release_basic_checks = mock.Mock()
        return c

    def test_major_uses_rollback_commit_id(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = True
        c = self._controller(make_deploy(rollback_commit_id="rb-sha"))

        res = c.software_deploy_abort_api()

        self.assertEqual("", res["error"])
        c._release_basic_checks.assert_not_called()  # pylint: disable=protected-access
        self.deploy_state.abort.assert_called_once_with(FEED_26_03, "rb-sha")

    def test_major_legacy_fallback_without_rollback_commit_id(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = True
        c = self._controller(make_deploy())
        c._release_basic_checks.return_value = mock.Mock(  # pylint: disable=protected-access
            commit_id="legacy-sha", sw_version="26.03")
        self.rc.get_release_by_id.return_value = mock.Mock(
            pre_upgrade_deploy=False, has_pre_upgrade_deploy_deployed=False)

        c.software_deploy_abort_api()

        c._release_basic_checks.assert_called_once_with(  # pylint: disable=protected-access
            "stx-26.03.0")
        self.deploy_state.abort.assert_called_once_with(FEED_26_03, "legacy-sha")

    def test_patch_metapackages_reset_to_rollback_commit_id(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = False
        c = self._controller(make_deploy(
            to_release="26.03.1", metapackages=["a-1.0"], rollback_commit_id="rb-sha"))
        sim = self.m["sim_cls"].return_value

        c.software_deploy_abort_api()

        self.m["sim_cls"].assert_called_once_with("26.03")
        sim.get_branch_commit.assert_not_called()
        self.m["ostree"].reset_ostree_repo_head.assert_called_once_with("rb-sha", FEED_26_03)
        self.deploy_state.abort.assert_called_once_with(FEED_26_03, "rb-sha")

    def test_patch_metapackages_legacy_fallback_to_from_release_branch(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = False
        c = self._controller(make_deploy(to_release="26.03.1", metapackages=["a-1.0"]))
        sim = self.m["sim_cls"].return_value
        sim.get_branch_commit.return_value = "branch-sha"

        c.software_deploy_abort_api()

        sim.get_branch_commit.assert_called_once_with("stx-26.03.0")
        self.m["ostree"].reset_ostree_repo_head.assert_called_once_with("branch-sha", FEED_26_03)
        self.deploy_state.abort.assert_called_once_with(FEED_26_03, "branch-sha")


@mock.patch(f"{CTRL}.PatchController.__init__", return_value=None)
class TestDeployDeletePreserved(unittest.TestCase):

    def setUp(self):
        patchers = {
            "deploy_state_cls": mock.patch(f"{CTRL}.DeployState"),
            "release_state_cls": mock.patch(f"{CTRL}.ReleaseState"),
            "sim_cls": mock.patch(f"{CTRL}.SoftwareInventoryManager"),
            "ostree": mock.patch(f"{CTRL}.ostree_utils"),
            "swrc": mock.patch(f"{CTRL}.get_SWReleaseCollection"),
            "remove_script": mock.patch(f"{CTRL}.run_remove_temporary_data_script"),
            "sw_version": mock.patch(f"{CTRL}.SW_VERSION", "26.03"),
            "state": mock.patch("software.deploy_state.DeployState.get_deploy_state",
                                return_value=DEPLOY_STATES.START_DONE),
        }
        self.m = {}
        for name, patcher in patchers.items():
            self.m[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.deploy_state = self.m["deploy_state_cls"].get_instance.return_value
        self.deploy_state.get_deploy_state.return_value = DEPLOY_STATES.START_DONE
        self.rs = self.m["release_state_cls"].return_value
        self.rs.has_release_id.return_value = True
        self.rs.get_release_ids.return_value = ["a-1.0"]
        self.rc = self.m["swrc"].return_value

    def _controller(self, deploy):
        c = PatchController()
        c.pre_bootstrap = True
        c.hostname = constants.CONTROLLER_0_HOSTNAME
        c.sock_out = mock.Mock()
        c.socket_lock = threading.RLock()
        c.db_api_instance = mock.Mock()
        c.db_api_instance.get_current_deploy.return_value = deploy
        c.db_api_instance.get_deploy_host.return_value = []
        c.manage_software_alarm = mock.Mock()
        c.execute_delete_actions = mock.Mock()
        return c

    def test_major_cleanup_script_gets_deploying_versions(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = True
        deploying = [mock.Mock(sw_release="26.03.1"), mock.Mock(sw_release="26.10.0")]
        self.rc.iterate_releases_by_state.side_effect = lambda _state: list(deploying)
        # the releases leave DEPLOYING when moved back to available
        self.rs.available.side_effect = deploying.clear
        c = self._controller(make_deploy())

        c.software_deploy_delete_api()

        self.rc.iterate_releases_by_state.assert_called_once_with(states.DEPLOYING)
        # versions were read before the move to available
        self.m["remove_script"].assert_called_once_with(["26.03.1", "26.10.0"])
        self.rs.available.assert_called_once_with()

    def test_major_cleanup_script_falls_back_to_to_release(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = True
        self.rc.iterate_releases_by_state.return_value = []
        c = self._controller(make_deploy())

        c.software_deploy_delete_api()

        self.m["remove_script"].assert_called_once_with("26.10.0")

    def test_patch_delete_resets_feed_to_rollback_commit_id(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = False
        self.rc.get_ordered_metapackages.return_value = [mock.Mock()]
        c = self._controller(make_deploy(
            to_release="26.03.1", metapackages=["a-1.0"], rollback_commit_id="rb-sha"))
        sim = self.m["sim_cls"].return_value

        c.software_deploy_delete_api()

        self.m["remove_script"].assert_not_called()
        sim.get_branch_commit.assert_not_called()
        self.m["ostree"].reset_ostree_repo_head.assert_called_once_with("rb-sha", FEED_26_03)

    def test_patch_delete_legacy_fallback_to_from_release_branch(self, _mock_init):
        self.rs.is_major_release_deployment.return_value = False
        self.rc.get_ordered_metapackages.return_value = [mock.Mock()]
        self.rc.get_release_id_by_sw_release.return_value = "stx-26.03.0"
        c = self._controller(make_deploy(to_release="26.03.1", metapackages=["a-1.0"]))
        sim = self.m["sim_cls"].return_value
        sim.get_branch_commit.return_value = "branch-sha"

        c.software_deploy_delete_api()

        sim.get_branch_commit.assert_called_once_with("stx-26.03.0")
        self.m["ostree"].reset_ostree_repo_head.assert_called_once_with("branch-sha", FEED_26_03)
