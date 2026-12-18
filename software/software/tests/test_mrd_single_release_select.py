#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Wind River Systems, Inc.
#

# Characterization tests: record the single-release behavior of
# PatchController._deploy_select and _deploy_unselect before multi-release
# deploy changes

import unittest
from unittest import mock

import software.tests.base  # noqa: F401 pylint: disable=unused-import
from software import states
from software.exceptions import FileSystemError
from software.exceptions import ReleaseInvalidRequest
from software.software_controller import PatchController

IN_PROGRESS = "software.software_controller.is_deployment_in_progress"
RELEASE_STATE = "software.software_controller.ReleaseState"


def make_mp(rel_id, state, sw_release="26.03.0", deployable=True, product="starlingx-26.03.0"):
    return mock.Mock(id=rel_id, state=state, sw_release=sw_release,
                     deployable=deployable, product=product)


def make_sc(test, metapackages, selected=None):
    """Controller with a fake collection keyed by metapackage id"""
    sc = PatchController.__new__(PatchController)
    mps = {mp.id: mp for mp in metapackages}
    rc = mock.MagicMock()
    rc.get_metapackage_release_by_id.side_effect = mps.get
    rc.iterate_metapackages_by_state.return_value = list(selected or [])
    # release_collection is a read-only property, patch it on the class
    patcher = mock.patch.object(PatchController, "release_collection",
                                new_callable=mock.PropertyMock, return_value=rc)
    patcher.start()
    test.addCleanup(patcher.stop)
    return sc


class TestDeploySelect(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch(IN_PROGRESS, return_value=False)
        self.in_progress = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch(RELEASE_STATE)
        self.release_state_cls = patcher.start()
        self.addCleanup(patcher.stop)
        self.rel_state = self.release_state_cls.return_value

    def _select(self, sc, mps, apply=True, target="starlingx-26.03.0", releases=("a-1.0",)):
        sc._validate_releases_for_select = mock.Mock(return_value=(mps, apply, target))
        return sc._deploy_select(releases=list(releases))

    def test_available_moves_to_deploy_selected(self):
        sc = make_sc(self, [make_mp("a-1.0", states.AVAILABLE)])

        mps, msgs, target = self._select(sc, ["a-1.0"])

        self.assertEqual(["a-1.0"], mps)
        self.assertEqual("starlingx-26.03.0", target)
        self.release_state_cls.assert_called_once_with(release_ids=["a-1.0"])
        self.rel_state.deploy_selected.assert_called_once_with()
        self.assertEqual("Selected a-1.0 metapackage for deployment\n", msgs["info"])
        self.assertEqual("", msgs["warning"])
        self.assertEqual("", msgs["error"])

    def test_deployed_with_remove_moves_to_remove_selected(self):
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOYED)])

        mps, msgs, _ = self._select(sc, ["a-1.0"], apply=False)

        self.assertEqual(["a-1.0"], mps)
        self.rel_state.remove_selected.assert_called_once_with()
        self.rel_state.deploy_selected.assert_not_called()
        self.assertEqual("Selected a-1.0 metapackage for deployment\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_already_selected_is_info_not_error(self):
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOY_SELECTED)],
                     selected=[make_mp("a-1.0", states.DEPLOY_SELECTED)])

        _, msgs, _ = self._select(sc, ["a-1.0"])

        self.rel_state.deploy_selected.assert_not_called()
        self.assertEqual("Metapackage a-1.0 is already selected\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_invalid_state_is_info_not_error(self):
        # deployed metapackage with apply=True has no action
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOYED)])

        _, msgs, _ = self._select(sc, ["a-1.0"])

        self.rel_state.deploy_selected.assert_not_called()
        self.rel_state.remove_selected.assert_not_called()
        self.assertEqual("Metapackage a-1.0 is not in a valid state for select\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_new_selection_unselects_previous_not_in_it(self):
        old = make_mp("old-1.0", states.DEPLOY_SELECTED)
        keep = make_mp("a-1.0", states.DEPLOY_SELECTED)
        sc = make_sc(self, [old, keep, make_mp("b-1.0", states.AVAILABLE)], selected=[old, keep])
        sc._validate_releases_for_unselect = mock.Mock(return_value=["old-1.0"])

        mps, msgs, _ = self._select(sc, ["a-1.0", "b-1.0"])

        self.assertEqual(["a-1.0", "b-1.0"], mps)
        iterate = sc.release_collection.iterate_metapackages_by_state
        iterate.assert_called_once_with(  # pylint: disable=no-member
            states.COMPONENT_SELECTED_STATES)
        # only the previous one outside the new selection is unselected
        created = [c.kwargs["release_ids"] for c in self.release_state_cls.call_args_list]
        self.assertIn(["old-1.0"], created)
        self.assertNotIn(["a-1.0", "b-1.0"], created)
        self.rel_state.deploy_unselected.assert_called_once_with()
        self.assertEqual("Unselected metapackage old-1.0 for deployment\n"
                         "Metapackage a-1.0 is already selected\n"
                         "Selected b-1.0 metapackage for deployment\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_blocked_while_deployment_in_progress(self):
        self.in_progress.return_value = True
        sc = make_sc(self, [make_mp("a-1.0", states.AVAILABLE)])
        sc._validate_releases_for_select = mock.Mock()

        result = sc._deploy_select(releases=["a-1.0"])

        self.assertEqual((None,
                          dict(info="", warning="",
                               error="Select is blocked when a deployment is in progress\n"),
                          None), result)
        sc._validate_releases_for_select.assert_not_called()
        self.release_state_cls.assert_not_called()

    def test_no_releases_passed(self):
        sc = make_sc(self, [])

        result = sc._deploy_select(releases=[])

        self.assertEqual((None,
                          dict(info="", warning="",
                               error="No releases were passed for select, unable to proceed\n"),
                          None), result)

    def test_validation_error_reported_as_error(self):
        sc = make_sc(self, [])
        sc._validate_releases_for_select = mock.Mock(side_effect=ReleaseInvalidRequest("bad"))

        result = sc._deploy_select(releases=["a-1.0"])

        self.assertEqual((None, dict(info="", warning="", error="bad\n"), None), result)
        self.release_state_cls.assert_not_called()

    def test_failure_only_reports_error_and_does_not_restore(self):
        sc = make_sc(self, [make_mp("a-1.0", states.AVAILABLE), make_mp("b-1.0", states.AVAILABLE)])
        self.rel_state.deploy_selected.side_effect = [None, FileSystemError("disk")]

        mps, msgs, _ = self._select(sc, ["a-1.0", "b-1.0"])

        # a-1.0 stays selected, nothing reverts it, the list is still returned
        self.assertEqual(["a-1.0", "b-1.0"], mps)
        self.assertEqual("Selected a-1.0 metapackage for deployment\n", msgs["info"])
        self.assertEqual("General failure while selecting the metapackages: disk\n",
                         msgs["error"])
        self.rel_state.deploy_unselected.assert_not_called()
        self.rel_state.remove_unselected.assert_not_called()


class TestDeployUnselect(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch(IN_PROGRESS, return_value=False)
        self.in_progress = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch(RELEASE_STATE)
        self.release_state_cls = patcher.start()
        self.addCleanup(patcher.stop)
        self.rel_state = self.release_state_cls.return_value

    def test_unselect_passed_ids(self):
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOY_SELECTED),
                            make_mp("b-1.0", states.REMOVE_SELECTED)])
        sc._validate_releases_for_unselect = mock.Mock(return_value=["a-1.0", "b-1.0"])

        mps, msgs = sc._deploy_unselect(releases=["a-1.0", "b-1.0"])

        self.assertEqual(["a-1.0", "b-1.0"], mps)
        self.rel_state.deploy_unselected.assert_called_once_with()
        self.rel_state.remove_unselected.assert_called_once_with()
        self.assertEqual("Unselected metapackage a-1.0 for deployment\n"
                         "Unselected metapackage b-1.0 for deployment\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_unselect_all_uses_selected_states(self):
        selected = [make_mp("a-1.0", states.DEPLOY_SELECTED),
                    make_mp("b-1.0", states.REMOVE_SELECTED)]
        sc = make_sc(self, selected, selected=selected)
        sc._validate_releases_for_unselect = mock.Mock()

        mps, msgs = sc._deploy_unselect(unselect_all=True)

        self.assertEqual(["a-1.0", "b-1.0"], mps)
        iterate = sc.release_collection.iterate_metapackages_by_state
        iterate.assert_called_once_with(  # pylint: disable=no-member
            states.COMPONENT_SELECTED_STATES)
        sc._validate_releases_for_unselect.assert_not_called()
        self.rel_state.deploy_unselected.assert_called_once_with()
        self.rel_state.remove_unselected.assert_called_once_with()
        self.assertEqual("", msgs["error"])

    def test_not_selected_is_info_not_error(self):
        sc = make_sc(self, [make_mp("a-1.0", states.AVAILABLE)])
        sc._validate_releases_for_unselect = mock.Mock(return_value=["a-1.0"])

        mps, msgs = sc._deploy_unselect(releases=["a-1.0"])

        self.assertEqual(["a-1.0"], mps)
        self.rel_state.deploy_unselected.assert_not_called()
        self.assertEqual("Metapackage a-1.0 is not selected\n", msgs["info"])
        self.assertEqual("", msgs["error"])

    def test_blocked_while_deployment_in_progress(self):
        self.in_progress.return_value = True
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOY_SELECTED)])

        result = sc._deploy_unselect(releases=["a-1.0"])

        self.assertEqual((None,
                          dict(info="", warning="",
                               error="Unselect is blocked when a deployment is in progress\n")),
                         result)
        self.release_state_cls.assert_not_called()

    def test_validation_error_reported_as_error(self):
        sc = make_sc(self, [])
        sc._validate_releases_for_unselect = mock.Mock(side_effect=ReleaseInvalidRequest("bad"))

        result = sc._deploy_unselect(releases=["a-1.0"])

        self.assertEqual((None, dict(info="", warning="", error="bad\n")), result)

    def test_failure_only_reports_error_and_does_not_restore(self):
        sc = make_sc(self, [make_mp("a-1.0", states.DEPLOY_SELECTED),
                            make_mp("b-1.0", states.DEPLOY_SELECTED)])
        sc._validate_releases_for_unselect = mock.Mock(return_value=["a-1.0", "b-1.0"])
        self.rel_state.deploy_unselected.side_effect = [FileSystemError("disk"), None]

        mps, msgs = sc._deploy_unselect(releases=["a-1.0", "b-1.0"])

        # the loop continues after the failure and nothing is re-selected
        self.assertEqual(["a-1.0", "b-1.0"], mps)
        self.assertEqual("Unselected metapackage b-1.0 for deployment\n", msgs["info"])
        self.assertEqual("General failure while unselecting the metapackages: disk\n",
                         msgs["error"])
        self.rel_state.deploy_selected.assert_not_called()
        self.rel_state.remove_selected.assert_not_called()
