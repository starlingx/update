#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2024-2026 Wind River Systems, Inc.
#

import os
import shutil
import threading

from packaging import version

from software.exceptions import FileSystemError
from software.exceptions import ReleaseInvalidData
from software.exceptions import ReleaseNotFound
from software.software_functions import LOG
from software.software_functions import ReleaseData
from software import constants
from software import ostree_utils
from software import states
from software import utils


class SWRelease(object):
    '''wrapper class to group matching metadata and contents'''

    def __init__(self, rel_id: str, metadata, contents):
        # id: The release identifier string
        # metadata: The release metadata dictionary
        # contents: The release contents dictionary
        self._id = rel_id
        self._metadata = metadata
        self._contents = contents

        # sw_version: The release software version MM.mm.pp
        self._sw_version = None
        self._release = None
        self._missing_metapackages = []

    def add_missing_metapackage(self, mp_id):
        """Track a metapackage that is listed in product release but has no metadata."""
        self._missing_metapackages.append(mp_id)

    @property
    def has_missing_metapackages(self):
        """Returns True if any metapackage metadata is missing for this product release."""
        return len(self._missing_metapackages) > 0

    @property
    def missing_metapackages(self):
        """Returns list of metapackage IDs with missing metadata."""
        return self._missing_metapackages

    @property
    def metadata(self):
        return self._metadata

    @property
    def contents(self):
        return self._contents

    @property
    def id(self):
        return self._id

    @property
    def state(self):
        if self.is_product_release:
            state = self.metapackage_based_state()
        else:
            state = self.directory_based_state()
        return state

    def metapackage_based_state(self):
        mp_states = []

        if self.has_missing_metapackages:
            return states.UPLOAD_FAILED

        for _, metadata in self.metapackages.items():
            # If metapackage is missing metadata it cannot
            # be taken into account to calculate the attribute
            if "state" not in metadata:
                continue
            mp_states.append(metadata["state"])

        if all(state in [states.AVAILABLE, states.DEPLOY_SELECTED] for state in mp_states):
            return states.AVAILABLE
        elif any(state in [states.UPLOADING] for state in mp_states):
            return states.UPLOADING
        elif any(state in [states.UPLOAD_FAILED] for state in mp_states):
            return states.UPLOAD_FAILED
        elif all(state == states.UNAVAILABLE for state in mp_states):
            return states.UNAVAILABLE
        elif all(state in [states.DEPLOYED, states.REMOVE_SELECTED] for state in mp_states):
            return states.DEPLOYED
        elif states.DEPLOYING in mp_states:
            return states.DEPLOYING
        elif states.REMOVING in mp_states:
            return states.REMOVING
        elif (any(mp in mp_states for mp in (states.AVAILABLE, states.DEPLOY_SELECTED)) and
              states.DEPLOYED in mp_states):
            return states.DEPLOYED_PARTIAL
        elif (any(mp in mp_states for mp in (states.DEPLOYED, states.REMOVE_SELECTED)) and
              states.AVAILABLE in mp_states):
            return states.DEPLOYED_PARTIAL
        return None  # unexpected combination of metapackage states

    def directory_based_state(self):
        return self.metadata.get('state')

    @staticmethod
    def _ensure_state_transition(to_state):
        # Ignore non-existing states on the dictionaries
        dirs = filter(None, [
            states.RELEASE_STATE_TO_DIR_MAP.get(to_state),
            states.COMPONENT_RELEASE_STATE_TO_DIR_MAP.get(to_state),
        ])
        for to_dir in dirs:
            if not os.path.isdir(to_dir):
                try:
                    os.makedirs(to_dir, mode=0o755, exist_ok=True)
                except FileExistsError:
                    error = "Cannot create directory %s" % to_dir
                    raise FileSystemError(error)

    def update_state(self, state):
        LOG.info("%s state from %s to %s" % (self.id, self.state, state))
        SWRelease._ensure_state_transition(state)
        state_dir_map = states.RELEASE_STATE_TO_DIR_MAP
        if self.is_metapackage_release:
            state_dir_map = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP

        to_dir = state_dir_map[state]
        from_dir = state_dir_map[self.state]
        try:
            shutil.move("%s/%s" % (from_dir, self.metadata_filename),
                        "%s/%s" % (to_dir, self.metadata_filename))
        except shutil.Error:
            msg = "Failed to move the metadata for %s" % self.id
            LOG.exception(msg)
            raise FileSystemError(msg)

        self.metadata['state'] = state

    @property
    def metadata_filename(self):
        """Returns the metadata filename on disk for this release.

        Pre-upgrade-deploy metapackages have a 'pre-' prefix to avoid
        filename collision with regular metapackages that share the same ID.
        """
        prefix = "pre-" if self.is_pre_upgrade_deploy_release else ""
        return "%s%s-metadata.xml" % (prefix, self.id)

    @property
    def version_obj(self):
        '''returns packaging.version object'''
        if self._release is None:
            self._release = version.parse(self.sw_release)
        return self._release

    @property
    def sw_release(self):
        '''3 sections MM.mm.pp release version'''
        return self.metadata['sw_version']

    @property
    def sw_version(self):
        '''2 sections MM.mm software version'''
        if self._sw_version is None:
            self._sw_version = utils.get_major_release_version(self.sw_release)
        return self._sw_version

    @property
    def component(self):
        return self._get_by_key('component')

    @property
    def path_component(self):
        """Returns the relative path component for this release.

        For pre-upgrade-deploy metapackages, includes the 'pre-upgrade-deploy'
        subdirectory prefix. For regular metapackages, returns just the component name.
        """
        if self.is_pre_upgrade_deploy_release:
            return os.path.join(constants.PRE_UPGRADE_DEPLOY, self.component)
        return self.component

    def _get_latest_commit(self):
        if 'number_of_commits' not in self.contents:
            return None

        num_commits = self.contents['number_of_commits']
        if int(num_commits) > 0:
            commit_tag = "commit%s" % num_commits
            return self.contents[commit_tag]
        else:
            # may consider raise InvalidRelease exception in this case after
            # iso metadata comes with commit id
            LOG.warning("Commit data not found in metadata. Release %s" %
                        self.id)
            return None

    @property
    def commit_id(self):
        commit = self._get_latest_commit()
        if commit is not None:
            return commit['commit']
        else:
            # may consider raise InvalidRelease exception when iso comes with
            # latest commit
            return None

    @property
    def all_commit_ids(self):
        """Returns all commit IDs stored in this release's metadata (oldest to newest)."""
        if 'number_of_commits' not in self.contents:
            return []
        num_commits = int(self.contents['number_of_commits'])
        commits = []
        for i in range(1, num_commits + 1):
            commit_tag = "commit%s" % i
            commit_data = self.contents.get(commit_tag)
            if commit_data and commit_data.get('commit'):
                commits.append(commit_data['commit'])
        return commits

    @property
    def base_commit_id(self):
        commit = None
        base = self.contents.get('base')
        if base:
            commit = base.get('commit')
        return commit

    def _get_by_key(self, key, default=None):
        if key in self._metadata:
            return self._metadata[key]
        else:
            return default

    @property
    def summary(self):
        return self._get_by_key('summary')

    @property
    def description(self):
        return self._get_by_key('description')

    @property
    def install_instructions(self):
        return self._get_by_key('install_instructions')

    @property
    def warnings(self):
        return self._get_by_key('warnings')

    @property
    def status(self):
        return self._get_by_key('status')

    @property
    def unremovable(self):
        return self._get_by_key('unremovable') == "Y"

    @property
    def reboot_required(self):
        # software_client.release_file._reboot_required applies the same rule
        # to patch files that are not uploaded: keep both in sync
        if self.is_product_release:
            rr = self._metapackage_based_rr()
        else:
            rr = self._legacy_based_rr()
        return rr

    def _metapackage_based_rr(self):
        rr_values = [
            mp_data["reboot_required"]
            for mp_data in self.metapackages.values()
            if "reboot_required" in mp_data
        ]
        # No metapackage data to decide on, default to reboot required
        if not rr_values:
            return True
        # Reboot required if any metapackage requires it
        return "Y" in rr_values

    def _legacy_based_rr(self):
        return self._get_by_key('reboot_required') == "Y"

    @property
    def prepatched_iso(self):
        return self._get_by_key('prepatched_iso') == "Y"

    @property
    def preinstalled_patches(self):
        return self._get_by_key('preinstalled_patches') or []

    @property
    def k8s_releases(self):
        return self._get_by_key('k8s_releases') or []

    @property
    def has_k8s_releases(self):
        """True if the k8s releases were already recorded in the metadata
        (even if the list is empty).
        """
        return self._get_by_key('k8s_releases') is not None

    @property
    def upgrade_required_patch(self):
        """Patch release required on each previous major release to upgrade to this one."""
        return dict(self._get_by_key('upgrade_required_patch') or {})

    @property
    def has_upgrade_required_patch(self):
        """True if already recorded in the metadata (even if empty)"""
        return self._get_by_key('upgrade_required_patch') is not None

    @property
    def requires_release_ids(self):
        return self._get_by_key('requires') or []

    @property
    def original_commit_id(self):
        ocid = self._get_by_key('original_commit')
        if not ocid:
            # If metadata doesn't contain the original
            # commit-id then attempt to fetch via ostree
            sw_rel = self.sw_release
            repo_path = utils.get_feed_repo_path(sw_rel)
            repo = ostree_utils.get_repo(repo_path)
            return ostree_utils.get_commits(repo, self.id)[0]  # The first commit is the latest
        return ocid

    @property
    def packages(self):
        return self._get_by_key('packages') or []

    @property
    def activation_scripts(self):
        return self._get_by_key('activation_scripts') or []

    @property
    def pre_start(self):
        return self._get_by_key('pre_start')

    @property
    def post_start(self):
        return self._get_by_key('post_start')

    @property
    def pre_install(self):
        return self._get_by_key('pre_install')

    @property
    def post_install(self):
        return self._get_by_key('post_install')

    @property
    def apply_active_release_only(self):
        return self._get_by_key('apply_active_release_only')

    @property
    def commit_checksum(self):
        commit = self._get_latest_commit()
        if commit is not None:
            return commit['checksum']
        else:
            # may consider raise InvalidRelease exception when iso comes with
            # latest commit
            return None

    @property
    def deployable(self):
        return self._get_by_key('deployable') == "Y"

    @property
    def kernel_patch(self):
        return self._get_by_key('kernel_patch') == "Y"

    @property
    def metapackages(self):
        return self._get_by_key('metapackages')

    @property
    def metapackage_packages(self):
        metapackages = self.metapackages
        packages = [f"meta-{pkg}".removesuffix(f"_{self.sw_release}") for pkg in metapackages]
        return packages

    @property
    def pre_upgrade_deploy(self):
        return self._get_by_key('pre_upgrade_deploy')

    @property
    def product(self):
        return self._get_by_key('product')

    @property
    def is_product_release(self):
        """Indicates whether this release is a product release.

        A product release represents the top-level layer in the release hierarchy.
        It defines a product and acts as a container for one or more metapackage
        releases. A release is identified as a product release when it has
        associated metapackages.
        """
        return self.metapackages is not None

    @property
    def is_metapackage_release(self):
        """Indicates whether this release is a metapackage release.

        A metapackage release represents the second layer in the release hierarchy.
        Multiple metapackage releases compose a single product release, allowing
        the system to be patched at a finer granularity than the product level.
        A release is identified as a metapackage release when it is associated
        with a parent product.
        """
        return self.product is not None

    @property
    def is_pre_upgrade_deploy_release(self):
        """Indicates whether this release is a pre-upgrade-deploy metapackage.

        A pre-upgrade-deploy metapackage is shipped as part of a new product
        release but is meant to be deployed on the current (from) release
        before an upgrade operation.
        """
        return self.is_metapackage_release and self.pre_upgrade_deploy == "Y"

    @property
    def is_legacy_release(self):
        """Indicates whether this release follows the legacy release model.

        A legacy release predates the two-layer hierarchy. Under the legacy model,
        only the product layer existed and could be deployed directly, with no
        metapackage subdivision. A release is classified as legacy when it is
        neither a product release nor a metapackage release.
        """
        return not self.is_metapackage_release and not self.is_product_release

    @property
    def metapackage_dir(self):
        if self.is_pre_upgrade_deploy_release:
            return os.path.join(constants.COMPONENT_SOFTWARE_STORAGE_DIR,
                                self.sw_release,
                                constants.PRE_UPGRADE_DEPLOY,
                                self.component)
        if self.is_metapackage_release:
            return os.path.join(constants.COMPONENT_SOFTWARE_STORAGE_DIR,
                                self.sw_release, self.component)
        return None

    def get_all_dependencies(self, filter_states=None):
        """
        :return: sorted list of all direct and indirect required releases
        raise ReleaseNotFound if one of the release is not uploaded.
        """
        def _get_all_deps(release_id, release_collection, deps):
            release = release_collection[release_id]
            if release is None:
                raise ReleaseNotFound([release_id])

            if filter_states and release.state not in filter_states:
                return

            for id in release.requires_release_ids:
                if id not in deps:
                    deps.append(id)
                    _get_all_deps(id, release_collection, deps)

        all_deps = []
        release_collection = get_SWReleaseCollection()
        _get_all_deps(self.id, release_collection, all_deps)
        releases = sorted([release_collection[id] for id in all_deps])
        return releases

    def __lt__(self, other):
        return self.version_obj < other.version_obj

    def __le__(self, other):
        return self.version_obj <= other.version_obj

    def __eq__(self, other):
        return self.version_obj == other.version_obj

    def __ge__(self, other):
        return self.version_obj >= other.version_obj

    def __gt__(self, other):
        return self.version_obj > other.version_obj

    def __ne__(self, other):
        return self.version_obj != other.version_obj

    @property
    def is_ga_release(self):
        ver = version.parse(self.sw_release)
        if len(ver.release) == 2:
            pp = 0
        else:
            _, _, pp = ver.release
        return pp == 0

    @property
    def is_deletable(self):
        return self.state in states.DELETABLE_STATE

    @property
    def has_pre_upgrade_deploy_deployed(self):
        """Check if any pre-upgrade-deploy metapackage is in deployed state."""
        if not self.is_product_release or not self.pre_upgrade_deploy:
            return False
        return any(
            mp_data.get("state") == states.DEPLOYED
            for mp_data in self.pre_upgrade_deploy.values()
        )

    def are_prerequisites_deployed(self, pre_upgrade_deploy=False):
        """Check if the deployment prerequisites for this release are met.

        :param pre_upgrade_deploy: if True, check that pre-upgrade-deploy
            metapackages are deployed. Otherwise, check that required
            releases (from <requires> tag) are deployed.
        :return: True if all prerequisites are satisfied, False otherwise.
            Returns True if there are no prerequisites.
        """
        if pre_upgrade_deploy:
            if not self.is_product_release or not self.pre_upgrade_deploy:
                return True
            return all(
                mp_data.get("state") == states.DEPLOYED
                for mp_data in self.pre_upgrade_deploy.values()
            )
        else:
            if not self.requires_release_ids:
                return True
            release_collection = get_SWReleaseCollection()
            return all(
                release_collection[req_id] is not None
                and release_collection[req_id].state == states.DEPLOYED
                for req_id in self.requires_release_ids
            )

    def requires_chain_deployable(self, deployable_states):
        """Whether the <requires> chain below this release can be deployed in a
        single span: each release must be DEPLOYED (chain stops) or in
        deployable_states (deployed as part of the span). Any other state, or a
        missing release, breaks the chain.
        """
        release_collection = get_SWReleaseCollection()

        def _walk(release_id):
            release = release_collection[release_id]
            if release is None:
                return False
            if release.state == states.DEPLOYED:
                return True
            if release.state not in deployable_states:
                return False
            return all(_walk(req_id) for req_id in release.requires_release_ids)

        return all(_walk(req_id) for req_id in self.requires_release_ids)

    def to_query_dict(self):
        data = {"release_id": self.id,
                "state": self.state,
                "sw_version": self.sw_release,
                "component": self.component,
                "status": self.status,
                "unremovable": self.unremovable,
                "summary": self.summary,
                "description": self.description,
                "install_instructions": self.install_instructions,
                "warnings": self.warnings,
                "reboot_required": self.reboot_required,
                "prepatched_iso": self.prepatched_iso,
                "preinstalled_patches": self.preinstalled_patches[:],
                "requires": self.requires_release_ids[:],
                "upgrade_required_patch": self.upgrade_required_patch,
                "k8s_releases": self.k8s_releases[:],
                "activation_scripts": self.activation_scripts[:],
                "deployable": self.deployable,
                "metapackages": {},
                "pre_upgrade_deploy": {},
                "packages": []}
        if self.is_product_release:
            # For product releases, the pkg section is present only in
            # the metapackage metadata
            data["metapackages"] = {mp: {} for mp in self.metapackages}
            for metapackage in self.metapackages or []:
                metapackage_data = self.metapackages[metapackage]
                if "packages" in metapackage_data:
                    data["packages"].extend(metapackage_data["packages"])
                if "state" in metapackage_data:
                    data["metapackages"][metapackage]["state"] = metapackage_data["state"]
                if "deployable" in metapackage_data:
                    data["metapackages"][metapackage]["deployable"] = metapackage_data["deployable"]
            data["pre_upgrade_deploy"] = {mp: {} for mp in self.pre_upgrade_deploy}
            for metapackage in self.pre_upgrade_deploy or []:
                metapackage_data = self.pre_upgrade_deploy[metapackage]
                if "packages" in metapackage_data:
                    data["packages"].extend(metapackage_data["packages"])
                if "state" in metapackage_data:
                    data["pre_upgrade_deploy"][metapackage]["state"] = metapackage_data["state"]
                if "deployable" in metapackage_data:
                    data["pre_upgrade_deploy"][metapackage]["deployable"] = metapackage_data["deployable"]
            data["packages"].sort()
        elif self.packages:
            # Legacy releases have a pkg section in their metadata
            data["packages"] = sorted(self.packages[:])

        return data


class MetapackageDeploymentSet:
    """Encapsulate a set of SWRelease instances of metapackages to be deployed"""

    # TODO(heitormatsui): currently it will support only deploying metapackages
    #  belonging to a single product release at once, remove this limitation in the future
    def __init__(self, metapackages: list):
        """
        :param metapackages: list of SWRelease metapackages
        """
        if not metapackages:
            raise ReleaseInvalidData("Cannot deploy an empty list of metapackages")

        self._metapackages = metapackages

        sw_releases = {mp.sw_release for mp in self._metapackages}
        if len(sw_releases) > 1:
            raise ReleaseInvalidData(f"Cannot deploy multiple releases: {', '.join(sw_releases)}")
        self._sw_release = sw_releases.pop()
        self._sw_version = self._metapackages[0].sw_version  # yy.mm
        self._version_obj = version.parse(self.sw_release)

        # Commit-ids: base_commit_id is the commit before metapackages were applied
        self._base_commit_id = {mp.base_commit_id for mp in self._metapackages
                                if mp.base_commit_id is not None}

        # Review the filtered set of metapackages states
        mp_states = {mp.state for mp in self._metapackages}
        if len(mp_states) > 1:
            raise ReleaseInvalidData(f"Cannot deploy metapackages in different "
                                     f"states: {', '.join(mp_states)}")
        self._state = self._metapackages[0].state

        all_rr = {mp.reboot_required for mp in self._metapackages}
        if True in all_rr:
            self._reboot_required = True
        else:
            self._reboot_required = False

    def __str__(self):
        return ", ".join(self.metapackage_ids)

    def __iter__(self):
        return iter(self.metapackages)

    def reload(self):
        """Rebuild this set from the release collection so metadata changes
        made after construction (e.g. commit-id from a pre-start script) are
        picked up. Callers should reload_release_data() first.
        """
        swrc = get_SWReleaseCollection()
        if self.is_pre_upgrade_deploy:
            refreshed = [swrc.get_pre_upgrade_deploy_release_by_id(mp.id) for mp in self._metapackages]
        else:
            refreshed = [swrc.get_release_by_id(mp.id) for mp in self._metapackages]
        refreshed = [mp for mp in refreshed if mp is not None]
        self.__init__(refreshed or self._metapackages)

    @property
    def product(self):
        return self._metapackages[0].product

    @property
    def metapackage_ids(self):
        return [mp.id for mp in self._metapackages]

    @property
    def metapackages(self):
        return self._metapackages

    @property
    def is_pre_upgrade_deploy(self):
        return self._metapackages[0].is_pre_upgrade_deploy_release

    @property
    def sw_release(self):
        return self._sw_release

    @property
    def sw_version(self):
        return self._sw_version

    @property
    def commit_id(self):
        """Find the commit that contains exactly this set of metapackages.

        Uses the SWReleaseCollection commit_ids map to find a commit
        whose metapackage list matches this deployment set exactly.
        Returns the commit_id if found, None otherwise.
        """
        swrc = get_SWReleaseCollection()
        return swrc.find_commit_for_metapackages(self.metapackage_ids)

    @property
    def base_commit_id(self):
        return self._base_commit_id

    @property
    def state(self):
        return self._state

    @property
    def reboot_required(self):
        return self._reboot_required

    @property
    def is_product_release_deploy(self):
        """Returns True if this deployment set covers all metapackages of its product release."""
        included = set(self.metapackage_ids)
        if not included:
            return False
        products = {mp.product for mp in self.metapackages}
        if len(products) != 1:
            return False
        product_id = products.pop()
        swrc = get_SWReleaseCollection()
        release = swrc.get_release_by_id(product_id)
        if release is None:
            return False
        all_mps = set(release.metapackages)
        return all_mps == included

    @property
    def version_obj(self):
        """returns packaging.version object"""
        return self._version_obj

    def __lt__(self, other):
        return self.version_obj < other.version_obj

    def __le__(self, other):
        return self.version_obj <= other.version_obj

    def __eq__(self, other):
        return self.version_obj == other.version_obj

    def __ge__(self, other):
        return self.version_obj >= other.version_obj

    def __gt__(self, other):
        return self.version_obj > other.version_obj

    def __ne__(self, other):
        return self.version_obj != other.version_obj


class SWReleaseCollection(object):
    '''SWReleaseCollection encapsulates aggregated software release collection
       managed by USM.
    '''

    def __init__(self, release_data):
        self._sw_releases = {}
        self._sw_metapackages = {}
        self._sw_pre_upgrade_deploy_metapackages = {}

        for rel_id in release_data.metadata:
            rel_data = release_data.metadata[rel_id]
            contents = release_data.contents[rel_id]
            sw_release = SWRelease(rel_id, rel_data, contents)
            if sw_release.is_product_release:
                for mp in sw_release.metapackages or []:
                    mp_data = sw_release.metapackages[mp]
                    mp_contents = sw_release.contents["metapackages"].get(mp)
                    if mp_contents is None:
                        LOG.warning("Metapackage %s listed in product release %s "
                                    "but metadata not found, skipping", mp, rel_id)
                        sw_release.add_missing_metapackage(mp)
                        continue
                    mp_release = SWRelease(mp, mp_data, mp_contents)
                    self._sw_metapackages[mp] = mp_release
                for mp in sw_release.pre_upgrade_deploy or []:
                    mp_data = sw_release.pre_upgrade_deploy[mp]
                    mp_contents = sw_release.contents["pre_upgrade_deploy"].get(mp)
                    if mp_contents is None:
                        LOG.warning("Pre-upgrade-deploy metapackage %s listed in product "
                                    "release %s but metadata not found, skipping", mp, rel_id)
                        sw_release.add_missing_metapackage(mp)
                        continue
                    mp_release = SWRelease(mp, mp_data, mp_contents)
                    self._sw_pre_upgrade_deploy_metapackages[mp] = mp_release

            self._sw_releases[rel_id] = sw_release

        # Build commit_ids map: {commit_id: [metapackage_ids]}
        self._commit_ids = {}
        for mp_id, mp_release in self._sw_metapackages.items():
            for cid in mp_release.all_commit_ids:
                self._commit_ids.setdefault(cid, []).append(mp_id)
        for mp_id, mp_release in self._sw_pre_upgrade_deploy_metapackages.items():
            for cid in mp_release.all_commit_ids:
                self._commit_ids.setdefault(cid, []).append(mp_id)

    def _running_release(self, partial=False):
        latest = None
        state_filter = [states.DEPLOYED, states.UNAVAILABLE]
        if partial:
            state_filter += [states.DEPLOYED_PARTIAL]
        for state in state_filter:
            for rel in self.iterate_releases_by_state(state):
                if latest is None or rel.version_obj > latest.version_obj:
                    latest = rel
        return latest

    @property
    def commit_ids(self):
        """Returns the commit_ids map: {commit_id: [metapackage_ids]}"""
        return self._commit_ids

    def find_commit_for_metapackages(self, metapackage_ids):
        """Find a commit that contains exactly the given set of metapackages.

        :param metapackage_ids: list of metapackage IDs to match
        :return: commit_id if an exact match exists, None otherwise
        """
        target = set(metapackage_ids)
        for commit_id, mp_ids in self._commit_ids.items():
            if set(mp_ids) == target:
                return commit_id
        return None

    @property
    def running_release(self):
        """Return the highest fully deployed release"""
        return self._running_release()

    @property
    def highest_release(self):
        """Return the highest deployed release, even if deployed-partial"""
        return self._running_release(partial=True)

    def get_release_by_id(self, rel_id):
        if rel_id in self._sw_releases:
            return self._sw_releases[rel_id]
        if rel_id in self._sw_metapackages:
            return self._sw_metapackages[rel_id]
        return None

    def __getitem__(self, rel_id):
        return self.get_release_by_id(rel_id)

    def get_release_by_commit_id(self, commit_id):
        for _, sw_release in self._sw_releases.items():
            if sw_release.commit_id == commit_id:
                return sw_release
        return None

    def get_release_id_by_sw_release(self, sw_release):
        sorted_list = sorted(self._sw_releases)
        for rel_id in sorted_list:
            rel_data = self._sw_releases[rel_id]
            if rel_data.sw_release == sw_release:
                return rel_data.id
        return None

    def get_product_release_by_id(self, product_id):
        if product_id in self._sw_releases:
            return self._sw_releases[product_id]
        return None

    def get_metapackage_release_by_id(self, metapackage_id):
        if metapackage_id in self._sw_metapackages:
            return self._sw_metapackages[metapackage_id]
        return None

    def get_pre_upgrade_deploy_release_by_id(self, metapackage_id):
        if metapackage_id in self._sw_pre_upgrade_deploy_metapackages:
            return self._sw_pre_upgrade_deploy_metapackages[metapackage_id]
        return None

    def get_metapackages_id_by_product_id(self, product_id):
        if product_id in self._sw_releases:
            product_data = self._sw_releases[product_id]
            metapackages = []
            for mp in product_data.metapackages:
                metapackages.append(mp)
            return metapackages
        return None

    def get_pre_upgrade_deploy_id_by_product_id(self, product_id):
        if product_id in self._sw_releases:
            product_data = self._sw_releases[product_id]
            metapackages = []
            if product_data.pre_upgrade_deploy:
                for mp in product_data.pre_upgrade_deploy:
                    metapackages.append(mp)
            return metapackages
        return None

    def get_product_release_by_metapackage_id(self, metapackage_id):
        if metapackage_id in self._sw_metapackages:
            metapackage_data = self._sw_metapackages[metapackage_id]
            if metapackage_data.product in self._sw_releases:
                return self._sw_releases[metapackage_data.product]
        return None

    def get_ordered_metapackages(self, **kwargs):
        '''
        Return a ordered list of metapackages. It can be filtered by state and formatted
        into a tuple with metapackage component and release, or any single metapackage
        property value.

        :param filter_by_ids: list of release ids to be filtered in release collection.
        :param filter_by_states: list of states to be filtered in release collection.
        :param tuple_format: boolean value to format the filtered list in tuple format.
        E.g.: [(metapackage.component, metapackage.sw_release)]
        :param property_format: string representing a metapackage property name to
        format the filtered list.
        E.g.: property_format="id" -> [metapackage.id]
        E.g.: property_format="component" -> [metapackage.component]
        '''
        filter_by_states = kwargs.get("filter_by_states", [])
        if not isinstance(filter_by_states, list):
            filter_by_states = []

        filter_by_ids = kwargs.get("filter_by_ids", [])
        if not isinstance(filter_by_ids, list):
            filter_by_ids = []

        filtered_metapackages = []
        # Order metapackage list (regular + pre-upgrade-deploy)
        sorted_list = sorted(self._sw_metapackages)
        sorted_pre_upgrade = sorted(self._sw_pre_upgrade_deploy_metapackages)

        # Apply filters to the ordered list
        if filter_by_ids:
            sorted_list = [rel_id for rel_id in sorted_list if rel_id in filter_by_ids]
            sorted_pre_upgrade = [rel_id for rel_id in sorted_pre_upgrade if rel_id in filter_by_ids]

        # Apply filters to the metapackages in the ordered list
        if not filter_by_states:
            # Fallback to the ordered metapackage list
            filtered_metapackages = [self._sw_metapackages[rel_id] for rel_id in sorted_list]
            filtered_metapackages += [self._sw_pre_upgrade_deploy_metapackages[rel_id]
                                      for rel_id in sorted_pre_upgrade]
        else:
            # Filter by metapackage attributes
            for rel_id in sorted_list:
                rel_data = self._sw_metapackages[rel_id]
                if rel_data.state in filter_by_states:
                    filtered_metapackages.append(rel_data)
            for rel_id in sorted_pre_upgrade:
                rel_data = self._sw_pre_upgrade_deploy_metapackages[rel_id]
                if rel_data.state in filter_by_states:
                    filtered_metapackages.append(rel_data)

        # Define list format
        formatted_metapackages = []
        if kwargs.get("tuple_format", False):
            formatted_metapackages.extend(
                [(metapackage.path_component, metapackage.sw_release) for metapackage in filtered_metapackages])
        elif kwargs.get("property_format", None):
            property = kwargs["property_format"]
            formatted_metapackages.extend(
                [getattr(metapackage, property) for metapackage in filtered_metapackages])
        else:
            formatted_metapackages = filtered_metapackages

        return formatted_metapackages

    def iterate_releases_by_state(self, state):
        '''
        Return iteration of releases matching specified state.
        Sorted by id in ascending order
        '''
        sorted_list = sorted(self._sw_releases)
        for rel_id in sorted_list:
            rel_data = self._sw_releases[rel_id]
            if rel_data.state == state:
                yield rel_data

    def iterate_releases(self):
        '''
        Return iteration of all releases sorted by id in ascending order
        '''
        sorted_list = sorted(self._sw_releases)
        for rel_id in sorted_list:
            yield self._sw_releases[rel_id]

    def iterate_metapackages(self, state=None, query_all=False, query_pre_upgrade_deploy=False):
        '''
        Return iteration of metapackage data dicts. Can be filtered by state
        or all metapackages. Default output is the latest deployed version of
        each metapackage.

        Conditions:
        1) If state is provided, yield metapackages matching that state
           (regardless of query_all)
        2) If query_all is True and state is None, yield all metapackages
        3) If query_pre_upgrade_deploy is True and state is None, yield
           all pre-upgrade-deploy metapackages
        4) If state is None and query_all is False, for each metapackage name
           yield only the one from the latest release version that is in
           DEPLOYED state
        '''
        if state is not None:
            # Case 1: filter by state
            for mp in self._sw_metapackages:
                mp_data = self._sw_metapackages[mp]
                if mp_data.state == state:
                    yield mp_data
        elif query_all:
            # Case 2: yield all metapackages
            for mp in self._sw_metapackages:
                mp_data = self._sw_metapackages[mp]
                yield mp_data
        elif query_pre_upgrade_deploy:
            # Case 3: yield all pre-upgrade-deploy metapackages
            for mp in self._sw_pre_upgrade_deploy_metapackages:
                mp_data = self._sw_pre_upgrade_deploy_metapackages[mp]
                yield mp_data
        else:
            # Case 4: for each metapackage name, yield only the instance
            # from the latest release version that is in DEPLOYED state
            latest_deployed = {}
            for mp in self._sw_metapackages:
                mp_data = self._sw_metapackages[mp]
                # The state remove-selected is semantically deployed as well
                if mp_data.state in [states.DEPLOYED, states.REMOVE_SELECTED]:
                    latest_mp = latest_deployed.get(mp_data.component)
                    if not latest_mp or mp_data > latest_mp:
                        latest_deployed[mp_data.component] = mp_data
            for mp in latest_deployed:
                yield latest_deployed[mp]

    def iterate_metapackages_by_state(self, filter_states):
        '''
        Return iteration of metapackage releases matching specified state.
        Sorted by id in ascending order
        '''
        if not isinstance(filter_states, list):
            filter_states = [filter_states]
        sorted_list = sorted(self._sw_metapackages)
        for rel_id in sorted_list:
            rel_data = self._sw_metapackages[rel_id]
            if rel_data.state in filter_states:
                yield rel_data
        sorted_pre = sorted(self._sw_pre_upgrade_deploy_metapackages)
        for rel_id in sorted_pre:
            rel_data = self._sw_pre_upgrade_deploy_metapackages[rel_id]
            if rel_data.state in filter_states:
                yield rel_data

    def update_state(self, list_of_releases, state, pre_upgrade_deploy=False):
        for release_id in list_of_releases:
            if pre_upgrade_deploy:
                release = self.get_pre_upgrade_deploy_release_by_id(release_id)
            else:
                release = self.get_release_by_id(release_id)
            if release is not None:
                release.update_state(state)


class LocalStorage(object):
    def __init__(self):
        self._storage = threading.local()

    def get_value(self, key):
        if hasattr(self._storage, key):
            return getattr(self._storage, key)
        else:
            return None

    def set_value(self, key, value):
        setattr(self._storage, key, value)

    def void_value(self, key):
        if hasattr(self._storage, key):
            delattr(self._storage, key)


_local_storage = LocalStorage()


def get_SWReleaseCollection():
    release_data = _local_storage.get_value('release_data')
    if release_data is None:
        release_data = ReleaseData()
        release_data.load_all()
        _local_storage.set_value('release_data', release_data)

    return SWReleaseCollection(release_data)


def reload_release_data():
    _local_storage.void_value('release_data')
