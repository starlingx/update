"""
Copyright (c) 2023-2026 Wind River Systems, Inc.

SPDX-License-Identifier: Apache-2.0

"""
import sys

# prevent software_controller from importing osprofiler
sys.modules['osprofiler'] = None

import configparser
import glob
import json
import logging
import os
from pathlib import Path
import re
import select
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import typing
import uuid
import wsgiref.simple_server as simple_server
import xml.etree.ElementTree as ET

from fm_api import constants as fm_constants
from fm_api import fm_api
from oslo_config import cfg as oslo_cfg
from packaging import version
from tsconfig.tsconfig import INITIAL_CONFIG_COMPLETE_FLAG
from tsconfig.tsconfig import VOLATILE_CONTROLLER_CONFIG_COMPLETE

from software.api import app
import software.apt_utils as apt_utils
from software.authapi import app as auth_app
from software.base import PatchService
import software.config as cfg
import software.constants as constants
from software.constants import INSTALL_LOCAL_FLAG
from software.db.api import get_instance
from software.dc_utils import get_subcloud_groupby_version
from software.deploy_host_state import DeployHostState
from software.deploy_state import DeployState
from software.deploy_state import require_deploy_state
from software.exceptions import APTOSTreeCommandFail
from software.exceptions import BranchNotFound
from software.exceptions import FileSystemError
from software.exceptions import HostAgentUnreachable
from software.exceptions import HostNotFound
from software.exceptions import InternalError
from software.exceptions import InvalidOperation
from software.exceptions import MaxReleaseExceeded
from software.exceptions import MetadataFail
from software.exceptions import OSTreeCommandFail
from software.exceptions import OSTreeTarFail
from software.exceptions import ReleaseInvalidData
from software.exceptions import ReleaseInvalidRequest
from software.exceptions import ReleaseIsoDeleteFailure
from software.exceptions import ReleasePrecheckInvalidRequest
from software.exceptions import ReleaseValidationFailure
from software.exceptions import ReleaseSelectFailure
from software.exceptions import SoftwareError
from software.exceptions import SoftwareFail
from software.exceptions import SoftwareServiceError
from software.exceptions import UpgradeNotSupported
import software.lvm_snapshot as lvm_snapshot
import software.messages as messages
import software.ostree_utils as ostree_utils
from software.plugin import DeployPluginRunner
from software.release_data import get_SWReleaseCollection
from software.release_data import MetapackageDeploymentSet
from software.release_data import reload_release_data
from software.release_data import SWReleaseCollection
from software.release_state import ReleaseState
from software.release_verify import verify_files
from software.software_functions import atomic_write_xml
from software.software_functions import audit_log_info
from software.software_functions import backfill_k8s_releases
from software.software_functions import backfill_upgrade_required_patch
from software.software_functions import BasePackageData
from software.software_functions import collect_current_load_for_hosts
from software.software_functions import ComponentPatchFile
from software.software_functions import configure_logging
from software.software_functions import copy_pxeboot_update_file
from software.software_functions import copy_pxeboot_cfg_files
from software.software_functions import create_deploy_hosts
from software.software_functions import deploy_host_validations
from software.software_functions import find_product_metadata_file
from software.software_functions import get_release_from_patch
from software.software_functions import get_to_release_from_metadata_file
from software.software_functions import is_deploy_state_in_sync
from software.software_functions import is_deployment_in_progress
from software.software_functions import is_system_deploy_in_progress
from software.software_functions import mount_iso_load
from software.software_functions import package_dir
from software.software_functions import parse_release_metadata
from software.software_functions import PatchFile
from software.software_functions import read_upgrade_support_versions
from software.software_functions import repo_dir
from software.software_functions import repo_root_dir
from software.software_functions import root_scripts_dir
from software.software_functions import run_remove_temporary_data_script
from software.software_functions import set_upgrade_required_patch
from software.software_functions import set_upgrade_required_patch_for_sw_release
from software.software_functions import set_k8s_releases
from software.software_functions import set_k8s_releases_for_sw_release
from software.software_functions import SW_VERSION
from software.software_functions import to_bool
from software.software_functions import unmount_iso_load
from software.software_functions import validate_host_deploy_order
from software.software_inventory import SoftwareInventoryManager
from software.thread_utils import no_reentry
from software.thread_utils import threaded
from software.states import DEPLOY_HOST_STATES
from software.states import DEPLOY_STATES
from software.states import INTERRUPTION_RECOVERY_STATES
from software.sysinv_utils import are_all_hosts_unlocked_and_online
from software.sysinv_utils import get_active_k8s_ver
from software.sysinv_utils import get_service_parameter
from software.sysinv_utils import get_system_info
from software.sysinv_utils import is_kube_upgrade_in_progress
from software.sysinv_utils import is_subcloud
from software.sysinv_utils import is_system_controller
from software.sysinv_utils import trigger_evaluate_apps_reapply
from software.sysinv_utils import trigger_vim_host_audit
from software.sysinv_utils import update_host_sw_version
from software.sysinv_utils import validate_kube_version_upgradeable
from software.utilities import plugin_runner
import software.utils as utils
from software import states


CONF = oslo_cfg.CONF

LOG = logging.getLogger('main_logger')

pidfile_path = "/var/run/patch_controller.pid"

sc = None
state_file = "%s/.controller.state" % constants.SOFTWARE_STORAGE_DIR
app_dependency_basename = "app_dependencies.json"
app_dependency_filename = "%s/%s" % (constants.SOFTWARE_STORAGE_DIR, app_dependency_basename)

insvc_patch_restart_controller = "/run/software/.restart.software-controller"

ETC_HOSTS_FILE_PATH = "/etc/hosts"
ETC_HOSTS_BACKUP_FILE_PATH = "/etc/hosts.patchbak"
PATCH_MIGRATION_SCRIPT_DIR = "/etc/update.d"
SOFTWARE_LOG_FILE = "/var/log/software.log"

SYNC_MAX_ATTEMPTS = 3
SYNC_RETRY_DELAY = 3    # seconds

stale_hosts = []
pending_queries = []

thread_death = None
keep_running = True
system_mode = None

# Limit socket blocking to 5 seconds to allow for thread to shutdown
api_socket_timeout = 5.0


def is_simplex():
    global system_mode
    if system_mode is None:
        _, system_mode = get_system_info()

    return system_mode == constants.SYSTEM_MODE_SIMPLEX


class ControllerNeighbour(object):
    def __init__(self):
        self.last_ack = 0
        self.synced = False

    def rx_ack(self):
        self.last_ack = time.time()

    def get_age(self):
        return int(time.time() - self.last_ack)

    def rx_synced(self):
        self.synced = True

    def clear_synced(self):
        self.synced = False

    def get_synced(self):
        return self.synced


class AgentNeighbour(object):
    def __init__(self, ip):
        self.ip = ip
        self.last_ack = 0
        self.last_query_id = 0
        self.out_of_date = False
        self.hostname = "n/a"
        self.requires_reboot = False
        self.patch_failed = False
        self.stale = False
        self.pending_query = False
        self.latest_sysroot_commit = None
        self.nodetype = None
        self.sw_version = "unknown"
        self.subfunctions = []
        self.state = None
        self._is_alive = False

    @property
    def is_alive(self):
        return self._is_alive

    @is_alive.setter
    def is_alive(self, value):
        self._is_alive = value

    def rx_ack(self,
               hostname,
               out_of_date,
               requires_reboot,
               query_id,
               patch_failed,
               sw_version,
               state):
        self.last_ack = time.time()
        self.hostname = hostname
        self.patch_failed = patch_failed
        self.sw_version = sw_version
        self.state = state

        if out_of_date != self.out_of_date or requires_reboot != self.requires_reboot:
            self.out_of_date = out_of_date
            self.requires_reboot = requires_reboot
            LOG.info("Agent %s (%s) reporting out_of_date=%s, requires_reboot=%s",
                     self.hostname,
                     self.ip,
                     self.out_of_date,
                     self.requires_reboot)

        if self.last_query_id != query_id:
            self.last_query_id = query_id
            self.stale = True
            if self.ip not in stale_hosts and self.ip not in pending_queries:
                stale_hosts.append(self.ip)

    def get_age(self):
        return int(time.time() - self.last_ack)

    def handle_query_detailed_resp(self,
                                   latest_sysroot_commit,
                                   nodetype,
                                   sw_version,
                                   subfunctions,
                                   state):
        self.latest_sysroot_commit = latest_sysroot_commit
        self.nodetype = nodetype
        self.stale = False
        self.pending_query = False
        self.sw_version = sw_version
        self.subfunctions = subfunctions
        self.state = state

        if self.ip in pending_queries:
            pending_queries.remove(self.ip)

        if self.ip in stale_hosts:
            stale_hosts.remove(self.ip)

    def get_dict(self):
        d = {"ip": self.ip,
             "hostname": self.hostname,
             "deployed": not self.out_of_date,
             "secs_since_ack": self.get_age(),
             "patch_failed": self.patch_failed,
             "stale_details": self.stale,
             "latest_sysroot_commit": self.latest_sysroot_commit,
             "nodetype": self.nodetype,
             "subfunctions": self.subfunctions,
             "sw_version": self.sw_version,
             "state": self.state}

        return d


class PatchMessageHello(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_HELLO)
        self.patch_op_counter = 0

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'patch_op_counter' in data:
            self.patch_op_counter = data['patch_op_counter']

    def encode(self):
        global sc
        messages.PatchMessage.encode(self)
        self.message['patch_op_counter'] = sc.patch_op_counter

    def handle(self, sock, addr):
        global sc
        host = addr[0]
        if host == cfg.get_mgmt_ip():
            # Ignore messages from self
            return

        # Send response
        if self.patch_op_counter > 0:
            sc.handle_nbr_patch_op_counter(host, self.patch_op_counter)

        resp = PatchMessageHelloAck()
        resp.send(sock)

    def send(self, sock):
        global sc
        if sc.install_local:
            return
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class PatchMessageHelloAck(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_HELLO_ACK)

    def encode(self):
        # Nothing to add, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        global sc

        sc.controller_neighbours_lock.acquire()
        if not addr[0] in sc.controller_neighbours:
            sc.controller_neighbours[addr[0]] = ControllerNeighbour()

        sc.controller_neighbours[addr[0]].rx_ack()
        sc.controller_neighbours_lock.release()

    def send(self, sock):
        global sc
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class PatchMessageSyncReq(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_SYNC_REQ)

    def encode(self):
        # Nothing to add to the SYNC_REQ, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        global sc
        host = addr[0]
        if host == cfg.get_mgmt_ip():
            # Ignore messages from self
            return

        # We may need to do this in a separate thread, so that we continue to process hellos
        LOG.info("Handling sync req")

        # NOTE(bqian) sync_from_nbr returns "False" if sync operations failed.
        sync_succesful = False
        for attempt in range(1, SYNC_MAX_ATTEMPTS + 1):
            rc = sc.sync_from_nbr(host)

            if rc:
                LOG.info("Sync from %s successful on attempt %d",
                         host, attempt)
                sync_succesful = True
                break

            LOG.warning("Sync from %s failed on attempt %d/%d",
                        host, attempt, SYNC_MAX_ATTEMPTS)

            if attempt < SYNC_MAX_ATTEMPTS:
                time.sleep(SYNC_RETRY_DELAY)

        if sync_succesful:
            resp = PatchMessageSyncComplete()
            resp.send(sock)

    def send(self, sock):
        global sc
        LOG.info("sending sync req")
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class PatchMessageSyncComplete(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_SYNC_COMPLETE)

    def encode(self):
        # Nothing to add to the SYNC_COMPLETE, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        global sc
        LOG.info("Handling sync complete")

        sc.controller_neighbours_lock.acquire()
        if not addr[0] in sc.controller_neighbours:
            sc.controller_neighbours[addr[0]] = ControllerNeighbour()

        sc.controller_neighbours[addr[0]].rx_synced()
        sc.controller_neighbours_lock.release()

    def send(self, sock):
        global sc
        LOG.info("sending sync complete")
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class PatchMessageHelloAgent(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_HELLO_AGENT)

    def encode(self):
        global sc
        messages.PatchMessage.encode(self)
        self.message['patch_op_counter'] = sc.patch_op_counter

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock):
        global sc
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.agent_address, cfg.agent_port))
        if not sc.install_local:
            local_hostname = utils.ip_to_versioned_localhost(cfg.agent_mcast_group)
            sock.sendto(str.encode(message), (local_hostname, cfg.agent_port))


class PatchMessageSendLatestFeedCommit(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_SEND_LATEST_FEED_COMMIT)
        self.latest_feed_commit = None

    def encode(self):
        messages.PatchMessage.encode(self)
        self.message['latest_feed_commit'] = self.latest_feed_commit

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock, latest_feed_commit):
        global sc
        self.latest_feed_commit = latest_feed_commit
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.agent_address, cfg.agent_port))
        if not sc.install_local:
            local_hostname = utils.ip_to_versioned_localhost(cfg.agent_mcast_group)
            sock.sendto(str.encode(message), (local_hostname, cfg.agent_port))


class PatchMessageHelloAgentAck(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_HELLO_AGENT_ACK)
        self.query_id = 0
        self.agent_out_of_date = False
        self.agent_hostname = "n/a"
        self.agent_requires_reboot = False
        self.agent_patch_failed = False
        self.agent_sw_version = "unknown"
        self.agent_state = "unknown"

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'query_id' in data:
            self.query_id = data['query_id']
        if 'out_of_date' in data:
            self.agent_out_of_date = data['out_of_date']
        if 'hostname' in data:
            self.agent_hostname = data['hostname']
        if 'requires_reboot' in data:
            self.agent_requires_reboot = data['requires_reboot']
        if 'patch_failed' in data:
            self.agent_patch_failed = data['patch_failed']
        if 'sw_version' in data:
            self.agent_sw_version = data['sw_version']
        if 'state' in data:
            self.agent_state = data['state']

    def encode(self):
        # Nothing to add, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        global sc

        sc.hosts_lock.acquire()
        if not addr[0] in sc.hosts:
            # TODO(bqian) delete below logging in stx12
            LOG.info(f'{addr[0]} is added to the sc.hosts list')
            sc.hosts[addr[0]] = AgentNeighbour(addr[0])

        sc.hosts[addr[0]].rx_ack(self.agent_hostname,
                                 self.agent_out_of_date,
                                 self.agent_requires_reboot,
                                 self.query_id,
                                 self.agent_patch_failed,
                                 self.agent_sw_version,
                                 self.agent_state)
        sc.hosts_lock.release()

    def send(self, sock):  # pylint: disable=unused-argument
        LOG.error("Should not get here")


class PatchMessageQueryDetailed(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_QUERY_DETAILED)

    def encode(self):
        # Nothing to add to the message, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock):
        self.encode()
        message = json.dumps(self.message)
        sock.sendall(str.encode(message))


class PatchMessageQueryDetailedResp(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_QUERY_DETAILED_RESP)
        self.agent_sw_version = "unknown"
        self.latest_sysroot_commit = "unknown"
        self.subfunctions = []
        self.nodetype = "unknown"
        self.agent_sw_version = "unknown"
        self.agent_state = "unknown"

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'latest_sysroot_commit' in data:
            self.latest_sysroot_commit = data['latest_sysroot_commit']
        if 'nodetype' in data:
            self.nodetype = data['nodetype']
        if 'sw_version' in data:
            self.agent_sw_version = data['sw_version']
        if 'subfunctions' in data:
            self.subfunctions = data['subfunctions']
        if 'state' in data:
            self.agent_state = data['state']

    def encode(self):
        LOG.error("Should not get here")

    def handle(self, sock, addr):
        global sc

        ip = addr[0]
        sc.hosts_lock.acquire()
        if ip in sc.hosts:
            sc.hosts[ip].handle_query_detailed_resp(self.latest_sysroot_commit,
                                                    self.nodetype,
                                                    self.agent_sw_version,
                                                    self.subfunctions,
                                                    self.agent_state)
            for patch_id in list(sc.interim_state):
                if ip in sc.interim_state[patch_id]:
                    sc.interim_state[patch_id].remove(ip)
                    if len(sc.interim_state[patch_id]) == 0:
                        del sc.interim_state[patch_id]
            sc.hosts_lock.release()
        else:
            sc.hosts_lock.release()

    def send(self, sock):  # pylint: disable=unused-argument
        LOG.error("Should not get here")


class PatchMessageAgentInstallReq(messages.PatchMessage):
    def __init__(self, additional_data=None):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_AGENT_INSTALL_REQ)
        self.ip = None
        self.force = False
        self.major_release = None
        self.metapackages = []
        self.commit_id = None
        self.additional_data = additional_data

    def encode(self):
        global sc
        messages.PatchMessage.encode(self)
        self.message['force'] = self.force
        self.message['major_release'] = self.major_release
        self.message['metapackages'] = self.metapackages
        self.message['commit_id'] = self.commit_id
        if self.additional_data:
            self.message['additional_data'] = self.additional_data.copy()

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock):
        self.encode()
        message = json.dumps(self.message)
        msg = f"sending install request to node: {self.ip} with {message}"
        LOG.info(msg)
        sock.sendto(str.encode(message), (self.ip, cfg.agent_port))


class PatchMessageAgentInstallResp(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_AGENT_INSTALL_RESP)
        self.status = False
        self.reject_reason = None
        self.reboot_required = False
        reload_release_data()

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'status' in data:
            self.status = data['status']
        if 'reject_reason' in data:
            self.reject_reason = data['reject_reason']
        if 'reboot_required' in data:
            self.reboot_required = data['reboot_required']

    def encode(self):
        # Nothing to add, so just call the super class
        messages.PatchMessage.encode(self)

    def _set_host_install_completed(self, host):
        global sc

        sc.hosts_lock.acquire()
        try:
            host.install_status = self.status
            host.install_pending = False
            host.install_reject_reason = self.reject_reason
        finally:
            sc.hosts_lock.release()

    def handle(self, sock, addr):
        LOG.info("Handling install resp from %s", addr[0])
        global sc

        ip = addr[0]
        sc.hosts_lock.acquire()
        try:
            # NOTE(bqian) seems like trying to tolerate a failure situation
            # that a host is directed to install a patch but during the installation
            # software-controller-daemon gets restarted
            # should remove the sc.hosts which is in memory volatile storage and replaced with
            # permanent deploy-host entity
            if ip not in sc.hosts:
                sc.hosts[ip] = AgentNeighbour(ip)

            host = sc.hosts[ip]
            hostname = host.hostname
        finally:
            sc.hosts_lock.release()

        dbapi = get_instance()
        deploy = dbapi.get_deploy_all()
        if len(deploy) == 0:
            LOG.info("No deploy in progress. ignore install resp from %s", addr[0])
            return
        deploy = deploy[0]

        success = False
        deploy_host_state = DeployHostState(hostname)
        pre_upgrade_deploy = deploy.get("pre_upgrade_deploy", False)

        try:
            if self.status:
                deploying = ReleaseState(release_state=states.DEPLOYING)
                if deploying.is_major_release_deployment() and not pre_upgrade_deploy:
                    # For major release deployment, update sysinv ihost.sw_version
                    # so that right manifest can be generated.
                    sw_version = utils.get_major_release_version(deploy.get("to_release"))
                    msg = f"Update {hostname} to {sw_version}"
                    LOG.info(msg)
                    try:
                        update_host_sw_version(hostname, sw_version)
                    except Exception:
                        # Failed a step, fail the host deploy for reattempt
                        return

                success = True
        finally:
            if success:
                deploy_host_state.deployed()
                if self.reboot_required:
                    sc.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_DEPLOY_HOST_SUCCESS_RR,
                                             fm_constants.FM_ALARM_STATE_SET,
                                             "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, hostname))
            else:
                deploy_host_state.deploy_failed()
                sc.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_DEPLOY_HOST_FAILURE,
                                         fm_constants.FM_ALARM_STATE_SET,
                                         "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, hostname))

            self._set_host_install_completed(host)

    def send(self, sock):  # pylint: disable=unused-argument
        LOG.error("Should not get here")


class PatchMessageDropHostReq(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DROP_HOST_REQ)
        self.ip = None

    def encode(self):
        messages.PatchMessage.encode(self)
        self.message['ip'] = self.ip

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'ip' in data:
            self.ip = data['ip']

    def handle(self, sock, addr):
        global sc
        host = addr[0]
        if host == cfg.get_mgmt_ip():
            # Ignore messages from self
            return

        if self.ip is None:
            LOG.error("Received PATCHMSG_DROP_HOST_REQ with no ip: %s", json.dumps(self.data))
            return

        sc.drop_host(self.ip, sync_nbr=False)
        return

    def send(self, sock):
        global sc
        if sc.install_local:
            return
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class SoftwareMessageDeployStateUpdate(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DEPLOY_STATE_UPDATE)
        self.data = None

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        self.data = data

    def encode(self):
        global sc
        messages.PatchMessage.encode(self)
        filesystem_data = utils.get_software_filesystem_data()
        deploys_state = {"deploy_host": filesystem_data.get("deploy_host", {}),
                         "deploy": filesystem_data.get("deploy", {})}
        self.message["deploy_state"] = deploys_state

    def handle(self, sock, addr):
        global sc
        if sc.mgmt_ip == addr[0]:
            # update from localhost, ignore
            return

        filesystem_data = utils.get_software_filesystem_data()
        synced_filesystem_data = utils.get_synced_software_filesystem_data()

        actual_state = {"deploy_host": filesystem_data.get("deploy_host", {}),
                        "deploy": filesystem_data.get("deploy", {})}

        synced_state = {"deploy_host": synced_filesystem_data.get("deploy_host", {}),
                        "deploy": synced_filesystem_data.get("deploy", {})}

        peer_state = {"deploy_host": self.data.get("deploy_state").get("deploy_host", {}),
                      "deploy": self.data.get("deploy_state").get("deploy", {})}

        result = "diverged"
        if actual_state == peer_state:
            result = messages.MSG_ACK_SUCCESS
        elif actual_state == synced_state:
            result = messages.MSG_ACK_SUCCESS
            utils.save_to_json_file(constants.SOFTWARE_JSON_FILE, peer_state)

        if result == messages.MSG_ACK_SUCCESS:
            utils.save_to_json_file(constants.SYNCED_SOFTWARE_JSON_FILE, peer_state)

        resp = SoftwareMessageDeployStateUpdateAck()
        resp.send(sock, result)

    def send(self, sock):
        global sc
        self.encode()
        message = json.dumps(self.message)
        try:
            sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))
        except AttributeError as e:
            LOG.error("Failed to send message: %s", e)


class SoftwareMessageDeployStateUpdateAck(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DEPLOY_STATE_UPDATE_ACK)
        self.peer_state_data = {}

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        self.peer_state_data = data

    def encode(self, result):  # pylint: disable=arguments-differ
        messages.PatchMessage.encode(self)
        synced_data = utils.get_synced_software_filesystem_data()
        self.message["result"] = result
        self.message["deploy_state"] = synced_data

    def handle(self, sock, addr):
        global sc
        if sc.mgmt_ip == addr[0]:
            # update from localhost, ignore
            return

        if self.peer_state_data["result"] == messages.MSG_ACK_SUCCESS:
            LOG.debug("Peer controller is synced with value: %s",
                      self.peer_state_data["deploy_state"])
            utils.save_to_json_file(constants.SYNCED_SOFTWARE_JSON_FILE,
                                    self.peer_state_data["deploy_state"])
        else:
            LOG.error("Peer controller deploy state has diverged.")

    def send(self, sock, result):
        self.encode(result)
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class SoftwareMessageReleaseStateUpdate(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_RELEASE_STATE_UPDATE)

    def encode(self):
        # Nothing to add to the message, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        global sc
        host = addr[0]
        if host == cfg.get_mgmt_ip():
            # update from localhost, ignore
            return

        host_url = utils.ip_to_url(host)
        try:
            output = subprocess.check_output(["rsync",
                                              "-acv",
                                              "--delete",
                                              "rsync://%s/software/metadata/" % host_url,
                                              "%s/" % constants.SOFTWARE_METADATA_STORAGE_DIR],
                                             stderr=subprocess.STDOUT)
            LOG.info("Synced metadata dir via rsync: %s", output)
        except subprocess.CalledProcessError as e:
            LOG.error("Failed to rsync: %s", e.output)

    def send(self, sock):
        global sc
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class SWMessageDeployStateChanged(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DEPLOY_STATE_CHANGED)
        self.valid = False
        self.agent = None
        self.deploy_state = None
        self.hostname = None
        self.host_state = None

    def decode(self, data):
        """
        The message is a serialized json object:
        {
             "msgtype": "deploy-state-changed",
             "msgversion": 1,
             "agent": "<a valid agent>",
             "deploy-state": "<deploy-state>",
             "hostname": "<hostname>",
             "host-state": "<host-deploy-substate>"
        }
        """

        messages.PatchMessage.decode(self, data)

        self.valid = True
        self.agent = None

        valid_agents = ['deploy-start', 'deploy-activate', 'deploy-activate-rollback', 'admin']
        if 'agent' in data:
            self.agent = data['agent']
        else:
            self.agent = 'unknown'

        if self.agent not in valid_agents:
            # ignore msg from unknown senders
            LOG.info("%s received from unknown agent %s" %
                     (messages.PATCHMSG_DEPLOY_STATE_CHANGED, self.agent))
            self.valid = False

        valid_state = {
            DEPLOY_STATES.START_DONE.value: DEPLOY_STATES.START_DONE,
            DEPLOY_STATES.START_FAILED.value: DEPLOY_STATES.START_FAILED,
            DEPLOY_STATES.ACTIVATE_FAILED.value: DEPLOY_STATES.ACTIVATE_FAILED,
            DEPLOY_STATES.ACTIVATE_DONE.value: DEPLOY_STATES.ACTIVATE_DONE,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE.value: DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED.value: DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED,
            DEPLOY_STATES.HOST_FAILED.value: DEPLOY_STATES.HOST_FAILED
        }
        if 'deploy-state' in data and data['deploy-state']:
            deploy_state = data['deploy-state']
            if deploy_state in valid_state:
                self.deploy_state = valid_state[deploy_state]
                LOG.info("%s received from %s with deploy-state %s" %
                         (messages.PATCHMSG_DEPLOY_STATE_CHANGED, self.agent, deploy_state))
            else:
                self.valid = False
                LOG.error("%s received from %s with invalid deploy-state %s" %
                          (messages.PATCHMSG_DEPLOY_STATE_CHANGED, self.agent, deploy_state))

        if 'hostname' in data and data['hostname']:
            self.hostname = data['hostname']

        if 'host-state' in data and data['host-state']:
            host_state = states.DEPLOY_HOST_STATES(data['host-state'])
            if host_state not in states.VALID_HOST_DEPLOY_STATE:
                LOG.error("%s received from %s with invalid host-state %s" %
                          (messages.PATCHMSG_DEPLOY_STATE_CHANGED, self.agent, host_state))
                self.valid = False
            else:
                self.host_state = host_state

        if self.valid:
            self.valid = (bool(self.host_state and self.hostname) != bool(self.deploy_state))

        if not self.valid:
            LOG.error("%s received from %s as invalid %s" %
                      (messages.PATCHMSG_DEPLOY_STATE_CHANGED, self.agent, data))

    def handle(self, sock, addr):
        global sc
        if not self.valid:
            # nothing to do
            return

        if self.deploy_state:
            LOG.info("Received deploy state changed to %s, agent %s" %
                     (self.deploy_state, self.agent))
            try:
                sc.deploy_state_changed(self.deploy_state)
            except Exception as e:
                LOG.error("Deploy state change failed: %s" % str(e))
        else:
            LOG.info("Received %s deploy host state changed to %s, agent %s" %
                     (self.hostname, self.host_state, self.agent))
            sc.host_deploy_state_changed(self.hostname, self.host_state)

        sock.sendto(str.encode("OK"), addr)

    def send(self, sock):
        global sc
        LOG.info("sending sync req")
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.controller_address, cfg.controller_port))


class SoftwareMessageDeployDeleteCleanupReq(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DEPLOY_DELETE_CLEANUP_REQ)
        self.ip = None
        self.major_release = None

    def encode(self):
        messages.PatchMessage.encode(self)
        self.message["major_release"] = self.major_release

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock):
        global sc
        LOG.info("Sending deploy delete cleanup request to all nodes.")
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (sc.agent_address, cfg.agent_port))


class SoftwareMessageDeployDeleteCleanupResp(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_DEPLOY_DELETE_CLEANUP_RESP)
        self.success = None

    def decode(self, data):
        messages.PatchMessage.decode(self, data)
        if 'success' in data:
            self.success = data['success']

    def encode(self):
        # Nothing to add, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        ip = addr[0]
        LOG.info("Handling deploy delete cleanup resp from %s", ip)
        global sc
        if self.success:
            LOG.info("Host %s sucessfully executed deploy delete "
                     "cleanup tasks." % sc.hosts[ip].hostname)
            return
        LOG.error("Host %s failed executing deploy delete "
                  "cleanup tasks." % sc.hosts[ip].hostname)

    def send(self, sock):  # pylint: disable=unused-argument
        LOG.error("Should not get here")


class SoftwareMessageCheckAgentAliveReq(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_CHECK_AGENT_ALIVE_REQ)
        self.ip = None

    def encode(self):
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        LOG.error("Should not get here")

    def send(self, sock):
        LOG.info("Sending check agent alive to %s", self.ip)
        self.encode()
        message = json.dumps(self.message)
        sock.sendto(str.encode(message), (self.ip, cfg.agent_port))


class SoftwareMessageCheckAgentAliveResp(messages.PatchMessage):
    def __init__(self):
        messages.PatchMessage.__init__(self, messages.PATCHMSG_CHECK_AGENT_ALIVE_RESP)
        self.status = False

    def decode(self, data):
        messages.PatchMessage.decode(self, data)

    def encode(self):
        # Nothing to add, so just call the super class
        messages.PatchMessage.encode(self)

    def handle(self, sock, addr):
        LOG.info("Handling check agent alive resp from %s", addr[0])
        global sc

        ip = addr[0]
        sc.hosts_lock.acquire()
        sc.hosts[ip].is_alive = True
        sc.hosts_lock.release()
        LOG.info("Agent from %s is reachable and alive." % ip)

    def send(self, sock):  # pylint: disable=unused-argument
        LOG.error("Should not get here")


class PatchController(PatchService):
    def __init__(self):
        PatchService.__init__(self)

        # Locks
        self.socket_lock = threading.RLock()
        self.controller_neighbours_lock = threading.RLock()
        self.hosts_lock = threading.RLock()

        self.hosts = {}
        self.controller_neighbours = {}
        self.host_mgmt_ip = []

        self.db_api_instance = get_instance()

        self.ignore_errors = 'False'

        # interim_state is used to track hosts that have not responded
        # with fresh queries since a patch was applied or removed, on
        # a per-patch basis. This allows the patch controller to move
        # patches immediately into a "Partial" state until all nodes
        # have responded.
        #
        self.interim_state = {}

        self.sock_out = None
        self.sock_in = None
        self.controller_address = None
        self.agent_address = None
        self.patch_op_counter = 1
        reload_release_data()

        self.base_pkgdata = BasePackageData()

        self.hostname = socket.gethostname()
        self.fm_api = fm_api.FaultAPIs()

        self.allow_insvc_patching = True

        if os.path.exists(app_dependency_filename):
            try:
                with open(app_dependency_filename, 'r') as f:
                    self.app_dependencies = json.loads(f.read())
            except Exception:
                LOG.exception("Failed to read app dependencies: %s", app_dependency_filename)
        else:
            self.app_dependencies = {}

        if os.path.isfile(state_file):
            self.read_state_file()
        else:
            self.write_state_file()

        # Create metadata directories
        try:
            for state_dir in states.DEPLOY_STATE_METADATA_DIR:
                os.makedirs(state_dir, exist_ok=True)
        except os.error as e:
            msg = "Failed to create metadata directories: %s" % str(e)
            LOG.exception(msg)

        # Create patch activation scripts folder
        if not os.path.exists(PATCH_MIGRATION_SCRIPT_DIR):
            os.makedirs(PATCH_MIGRATION_SCRIPT_DIR, 0o755)

        self.register_deploy_state_change_listeners()

        # TODO(lvieira) solution for 24.09 upgrade enabler
        self._detect_flag_and_set_to_activate_done()

    def _detect_flag_and_set_to_activate_done(self):
        ACTIVATE_DONE_FLAG = "/run/software/.activate-done.flag"

        if os.path.isfile(ACTIVATE_DONE_FLAG):
            os.remove(ACTIVATE_DONE_FLAG)
            deploy_state = DeployState.get_instance()
            deploy_state.activate_done()

    def _state_changed_sync(self, *args):  # pylint: disable=unused-argument
        if is_simplex():
            # ensure the in-sync state for SX
            # treat it as SX for deploy before bootstrap
            shutil.copyfile(constants.SOFTWARE_JSON_FILE, constants.SYNCED_SOFTWARE_JSON_FILE)
        else:
            self._update_state_to_peer()

    def _release_state_changed_sync(self, *args):  # pylint: disable=unused-argument
        if not is_simplex():
            self.socket_lock.acquire()
            try:
                state_update_msg = SoftwareMessageReleaseStateUpdate()
                state_update_msg.send(self.sock_out)
            finally:
                self.socket_lock.release()

    def _notify_vim_on_state_change(self, target_state):
        """Notify VIM of state change.

        This method will notify VIM when one of the following state changes is made:
        - start-done
        - start-failed
        - activate-done
        - activate-failed
        - activate-rollback-done
        - activate-rollback-failed

        If new async states are added they should be added here.

        Args:
            target_state: The new deployment state to notify VIM about
        """

        if self.pre_bootstrap:
            return

        if target_state not in [
            DEPLOY_STATES.START_DONE,
            DEPLOY_STATES.START_FAILED,
            DEPLOY_STATES.ACTIVATE_DONE,
            DEPLOY_STATES.ACTIVATE_FAILED,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED,
        ]:
            return

        # Get local hostname
        LOG.info("Notifying VIM of state change: %s", target_state)
        trigger_vim_host_audit(socket.gethostname())

    def register_deploy_state_change_listeners(self):
        # data sync listener
        DeployState.register_event_listener(self._state_changed_sync)
        DeployHostState.register_event_listener(self._state_changed_sync)

        DeployHostState.register_event_listener(DeployState.host_deploy_updated)
        DeployState.register_event_listener(ReleaseState.deploy_updated)
        DeployState.register_event_listener(self.create_clean_up_deployment_alarm)
        ReleaseState.register_event_listener(self._release_state_changed_sync)

        # VIM notifications
        DeployState.register_event_listener(self._notify_vim_on_state_change)
        # TODO(jkraitbe): Add host-deploy when that becomes async

    @property
    def release_collection(self) -> SWReleaseCollection:
        swrc = get_SWReleaseCollection()
        return swrc

    def update_config(self):
        cfg.read_config()

        if self.port != cfg.controller_port:
            self.port = cfg.controller_port

        # Loopback interface does not support multicast messaging, therefore
        # revert to using unicast messaging when configured against the
        # loopback device
        if self.pre_bootstrap:
            mgmt_ip = utils.gethostbyname(constants.PREBOOTSTRAP_HOSTNAME)
            self.mcast_addr = None
            self.controller_address = mgmt_ip
            self.agent_address = mgmt_ip
        elif cfg.get_mgmt_iface() == constants.LOOPBACK_INTERFACE_NAME:
            mgmt_ip = cfg.get_mgmt_ip()
            self.mcast_addr = None
            self.controller_address = mgmt_ip
            self.agent_address = mgmt_ip
        else:
            self.mcast_addr = cfg.controller_mcast_group
            self.controller_address = cfg.controller_mcast_group
            self.agent_address = cfg.agent_mcast_group

    def socket_lock_acquire(self):
        self.socket_lock.acquire()

    def socket_lock_release(self):
        try:
            self.socket_lock.release()
        except Exception:
            pass

    def write_state_file(self):
        config = configparser.ConfigParser(strict=False)

        cfgfile = open(state_file, 'w')

        config.add_section('runtime')
        config.set('runtime', 'patch_op_counter', str(self.patch_op_counter))
        config.write(cfgfile)
        cfgfile.close()

    def read_state_file(self):
        config = configparser.ConfigParser(strict=False)

        config.read(state_file)

        try:
            counter = config.getint('runtime', 'patch_op_counter')
            self.patch_op_counter = counter

            LOG.info("patch_op_counter is: %d", self.patch_op_counter)
        except configparser.Error:
            LOG.exception("Failed to read state info")

    def handle_nbr_patch_op_counter(self, host, nbr_patch_op_counter):
        if self.patch_op_counter >= nbr_patch_op_counter:
            return

        # NOTE(bqian) sync_from_nbr returns "False" if sync operations failed.
        # need to think of reattempt to deal w/ the potential failure.
        self.sync_from_nbr(host)

    @ostree_utils.with_ostree_lock
    def sync_from_nbr(self, host):
        # Sync the software repo
        host_url = utils.ip_to_url(host)

        rsync_cmd = ["rsync", "-acv", "--delete",
                     "--exclude", "tmp",
                     "--exclude", "software.json"]

        # During a major release upgrade, the peer controller may not be
        # aware of /opt/software/releases (metapackage content). Exclude it
        # to prevent rsync --delete from wiping locally populated data
        # TODO(heitormatsui): remove after stx.14, when supported
        #  FROM releases will be all metapackage-aware
        if os.path.exists(constants.USM_UPGRADE_IN_PROGRESS_FLAG):
            rsync_cmd.extend(["--exclude", "releases"])
            LOG.info("Upgrade in progress: excluding releases dir from sync")

        rsync_cmd.extend(["rsync://%s/software/" % host_url,
                          "%s/" % constants.SOFTWARE_STORAGE_DIR])

        try:
            output = subprocess.check_output(rsync_cmd,
                                             stderr=subprocess.STDOUT,
                                             text=True)
            LOG.info("Synced to mate software via rsync: %s", output)
        except subprocess.CalledProcessError as e:
            LOG.error("Failed to rsync: %s", e.output)
            return False

        try:
            output = subprocess.check_output(["rsync",
                                              "-acv",
                                              "--delete",
                                              "rsync://%s/repo/" % host_url,
                                              "%s/" % repo_root_dir],
                                             stderr=subprocess.STDOUT,
                                             text=True)
            LOG.info("Synced to mate repo via rsync: %s", output)
        except subprocess.CalledProcessError as e:
            LOG.error("Failed to rsync: %s", e.output)
            return False

        try:
            for neighbour in list(self.hosts):
                if (self.hosts[neighbour].nodetype == "controller" and
                        self.hosts[neighbour].ip == host):
                    LOG.info("Starting sync controllers")
                    list_of_dirs = os.listdir(constants.FEED_OSTREE_BASE_DIR)

                    for rel_dir in list_of_dirs:

                        # todo(lvieira): Filtered out the sync of N-1 feed folders.
                        # Recheck this if in the future a N-1 patch apply will be
                        # supported in the system controller.
                        rel_version = rel_dir.split("rel-")[-1]
                        if rel_version < SW_VERSION:
                            LOG.info("Skip syncing %s inactive release", rel_dir)
                            continue

                        feed_repo = "%s/%s/ostree_repo/" % (constants.FEED_OSTREE_BASE_DIR, rel_dir)
                        if not os.path.isdir(feed_repo):
                            LOG.info("Skipping feed dir %s", feed_repo)
                            continue
                        LOG.info("Syncing %s", feed_repo)
                        output = subprocess.check_output(["ostree",
                                                          "--repo=%s" % feed_repo,
                                                          "pull",
                                                          "--depth=-1",
                                                          "--mirror",
                                                          "--disable-verify-bindings",
                                                          "starlingx"],
                                                         stderr=subprocess.STDOUT,
                                                         text=True)
                        LOG.info("Synced to mate feed via ostree pull: %s", output)
                        output = subprocess.check_output(["ostree",
                                                          "summary",
                                                          "--update",
                                                          "--repo=%s" % feed_repo],
                                                         stderr=subprocess.STDOUT,
                                                         text=True)

                    output = subprocess.check_output(["rsync",
                                                      "-acv",
                                                      "--delete",
                                                      "rsync://%s/update_scripts/" % host_url,
                                                      "%s/" % PATCH_MIGRATION_SCRIPT_DIR],
                                                     stderr=subprocess.STDOUT,
                                                     text=True)
                    LOG.info("Synced %s folder between controllers: %s"
                             % (PATCH_MIGRATION_SCRIPT_DIR, output))

        except subprocess.CalledProcessError as e:
            LOG.error("Failed during controllers sync tasks: %s", e.output)
            return False
        except Exception as e:
            LOG.error("Exception while syncing controllers: %s", e)
            return False

        self.read_state_file()

        self.interim_state = {}
        reload_release_data()

        if os.path.exists(app_dependency_filename):
            try:
                with open(app_dependency_filename, 'r') as f:
                    self.app_dependencies = json.loads(f.read())
            except Exception:
                LOG.exception("Failed to read app dependencies: %s", app_dependency_filename)
        else:
            self.app_dependencies = {}

        return True

    def inc_patch_op_counter(self):
        self.patch_op_counter += 1
        self.write_state_file()

    def get_release_dependency_list(self, release_id, preinstalled_patches=None):
        """
        Returns a list of software releases that are required by this release.
        Example: If R5 requires R4 and R1, R4 requires R3 and R1, R3 requires R1
                 then for input param release_id='R5', it will return ['R4', 'R1', 'R3']
        :param release: The software release ID
        :param preinstalled_patches: A list containing all pre installed patches
        """

        def get_dependencies(release_id, visited):
            release = self.release_collection.get_release_by_id(release_id)
            if release is None:
                error = f"Not all required releases are uploaded, missing {release_id}"
                raise SoftwareServiceError(error=error)

            dependencies = []
            for req_release in release.requires_release_ids:
                if req_release not in visited:
                    visited.add(req_release)
                    dependencies.append(req_release)
                    if req_release not in preinstalled_patches:
                        dependencies.extend(get_dependencies(req_release, visited))
            return dependencies

        if preinstalled_patches is None:
            preinstalled_patches = []

        return get_dependencies(release_id, set())

    def get_ostree_tar_filename(self, patch_sw_version, patch_id):
        '''
        Returns the path of the ostree tarball
        :param patch_sw_version: sw version this patch must be applied to
        :param patch_id: The patch ID
        '''
        ostree_tar_dir = package_dir[patch_sw_version]
        ostree_tar_filename = "%s/%s-software.tar" % (ostree_tar_dir, patch_id)
        return ostree_tar_filename

    def delete_start_install_script(self, patch_id):
        '''
        Deletes the start and install scripts associated with the patch
        :param patch_id: The patch ID
        '''
        release = self.release_collection.get_release_by_id(patch_id)
        scripts = ["pre_start", "post_start", "pre_install", "post_install"]

        for script in scripts:
            script_name = getattr(release, script, None)
            if script_name:
                script_path = os.path.join(root_scripts_dir, f"{patch_id}_{script_name}")
                try:
                    os.remove(script_path)
                    LOG.info("Removed %s script" % script_path)
                except OSError:
                    msg = "Failed to remove start/install script for %s" % patch_id
                    LOG.warning(msg)

    def delete_patch_activate_scripts(self, patch_id):
        '''
        Deletes the activate scripts associated with the patch
        :param patch_id: The patch ID
        '''

        release = self.release_collection.get_release_by_id(patch_id)
        activate_scripts_list = release.activation_scripts

        for script in activate_scripts_list:
            full_name_file = "%s_%s" % (patch_id, script)
            script_path = "%s/%s" % (root_scripts_dir, full_name_file)

            try:
                os.remove(script_path)
            except OSError:
                msg = "Failed to remove the activate script for %s" % patch_id
                LOG.warning(msg)

    def software_install_local_api(self, delete):
        """
        Enable patch installation to local controller
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        dbapi = get_instance()
        deploy = dbapi.get_deploy_all()
        if len(deploy) > 0:
            msg_info += "Software Deploy operation is in progress.\n"
            msg_info += "Please finish current deploy before modifying install local mode.\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        if os.path.isfile(INSTALL_LOCAL_FLAG) and delete:
            if os.path.isfile(INSTALL_LOCAL_FLAG):
                try:
                    os.remove(INSTALL_LOCAL_FLAG)
                except Exception:
                    LOG.exception("Failed to clear %s flag", INSTALL_LOCAL_FLAG)
            msg = "Software deployment in local installation mode is stopped"
            msg_info += f"{msg}.\n"
            LOG.info(msg)
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        elif not delete and not os.path.isfile(INSTALL_LOCAL_FLAG):
            open(INSTALL_LOCAL_FLAG, 'a').close()
            msg = "Software deployment in local installation mode is started"
            msg_info += f"{msg}.\n"
            LOG.info(msg)
            return dict(info=msg_info, warning=msg_warning, error=msg_error)
        else:
            mode = 'disabled' if delete else 'enabled'
            msg_info += f"Software deployment in local installation mode is already {mode}.\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def major_release_upload_check(self):
        """
        major release upload semantic check
        """
        valid_controllers = ['controller-0']
        if socket.gethostname() not in valid_controllers:
            msg = f"Upload rejected, major release must be uploaded to {valid_controllers}"
            LOG.info(msg)
            raise SoftwareServiceError(error=msg)

        max_major_releases = 3
        major_releases = []
        for rel in self.release_collection.iterate_releases():
            major_rel = rel.sw_version
            if major_rel not in major_releases:
                major_releases.append(major_rel)

        # System controller doesn't have a limit anymore, but the actual limit for standalone is 3 major releases (N, N+1 and N+2)
        if not is_system_controller() and len(major_releases) >= max_major_releases:
            msg = f"Major releases {major_releases} have already been uploaded. Max major releases is {max_major_releases}"
            LOG.info(msg)
            raise MaxReleaseExceeded(msg)

    def _run_load_import(self, from_release, to_release, iso_mount_dir, upgrade_files):
        """
        Run load and import
        :param from_release: From release
        :param to_release: To release
        :param iso_mount_dir: ISO mount directory
        :return: info, warning, error messages, dict of release metadata info
        """
        local_info = ""
        local_warning = ""
        local_error = ""
        release_meta_info = {}

        def run_script_command(cmd):
            LOG.info("Running load import command: %s", " ".join(cmd))
            result = subprocess.run(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, check=True, text=True)
            return (result.stdout, None) if result.returncode == 0 else (None, result.stdout)

        # Check if major-release-upload script exists in the iso
        has_release_upload_script = os.path.isfile(os.path.join(
            iso_mount_dir, 'upgrades', 'software-deploy', constants.MAJOR_RELEASE_UPLOAD_SCRIPT))

        # stx 10 and 11 iso contains either usm_load_import or major-release-upload script
        # The usm_load_import script only exists in stx 10 iso which is uploaded as N-1 load for DC
        # TODO(ShawnLi) remove usm_load_import support when the support stx 10 as N-1 load is dropped
        import_script_filename = constants.MAJOR_RELEASE_UPLOAD_SCRIPT if has_release_upload_script \
            else constants.USM_LOAD_IMPORT_SCRIPT

        # major-release-upload script is found. This iso supports upgrade from USM
        try:
            # Copy iso /upgrades/software-deploy/ to /opt/software/rel-<rel>/bin/
            to_release_bin_dir = os.path.join(
                constants.SOFTWARE_STORAGE_DIR, ("rel-%s" % to_release), "bin")
            if os.path.exists(to_release_bin_dir):
                shutil.rmtree(to_release_bin_dir)
            shutil.copytree(
                os.path.join(iso_mount_dir, "upgrades", constants.SOFTWARE_DEPLOY_FOLDER),
                to_release_bin_dir, symlinks=True)

            # Run major-release-upload script
            import_script = os.path.join(to_release_bin_dir, import_script_filename)
            load_import_cmd = [
                str(import_script),
                f"--from-release={from_release}",
                f"--to-release={to_release}",
                f"--iso-dir={iso_mount_dir}"
            ]

            load_import_info, load_import_error = run_script_command(load_import_cmd)
            local_info += load_import_info or ""
            local_error += load_import_error or ""

            # TODO(lvieira): fix when 24.09 is the N-1 load. Remove it in 26.09
            ostree_feed_repo_path = os.path.join(
                constants.FEED_OSTREE_BASE_DIR,
                ("rel-%s" % utils.get_major_release_version(to_release)),
                constants.OSTREE_REPO)
            ostree_utils.add_gpg_verify_false(ostree_feed_repo_path)

            # Copy metadata.xml to /opt/software/rel-<rel>/
            to_file = os.path.join(constants.SOFTWARE_STORAGE_DIR,
                                   ("rel-%s" % to_release), "metadata.xml")
            metadata_file = os.path.join(iso_mount_dir, "upgrades", "metadata.xml")
            shutil.copyfile(metadata_file, to_file)

            # Update the release metadata
            # metadata files have been copied over to the metadata/available directory
            reload_release_data()
            LOG.info("Updated release metadata for %s", to_release)

            # Major releases do not go through create_sw_releases_it so
            # persist their upgrade required patch here
            set_upgrade_required_patch_for_sw_release(self.release_collection, to_release)

            # create_sw_releases_it so persist their k8s releases
            set_k8s_releases_for_sw_release(self.release_collection, to_release)

            # Pre-build commits for the pre-upgrade-deploy metapackages the
            # script left in the uploading dir. Runs in a thread: the
            # metapackages stay in uploading until the build attempt ends, then
            # go to available even if it failed (rebuilt on deploy/prestage).
            self._build_uploaded_pud_branches()

            if "pre-upgrade-deploy" in local_info:
                local_info += ("Pre-upgrade-deploy is now uploading, await for the state "
                               f"[{states.AVAILABLE}] in "
                               "'software metapackage list --pre-upgrade-deploy'\n")

            release_meta_info = self.get_release_meta_info(iso_mount_dir, upgrade_files)

            return local_info, local_warning, local_error, release_meta_info

        except Exception as e:
            LOG.exception("Error occurred while running load import: %s", str(e))
            raise

    def get_release_meta_info(self, iso_mount_dir, upgrade_files) -> dict:
        """
        Get release metadata information from metadata.xml
        :param iso_mount_dir: ISO mount directory
        :param upgrade_files: dict of upgrade files
        :return: dict of release metadata info
        """

        # Get release metadata
        # NOTE(bqian) to_release is sw_version (MM.mm), the path isn't correct
        # also prepatched iso needs to be handled.
        # should go through the release_data to find the latest release of major release
        # to_release
        abs_meta_file_dir = os.path.join(iso_mount_dir, 'upgrades')
        release_metadata_file_list = utils.find_file_by_regex(
            abs_meta_file_dir, r'^([a-zA-Z]+)-([\d.]+)-metadata\.xml$')
        if len(release_metadata_file_list) == 0:
            raise SoftwareServiceError("No release metadata file found in %s" % abs_meta_file_dir)
        release_metadata_file = release_metadata_file_list[0]
        abs_stx_release_metadata_file = os.path.join(
            iso_mount_dir, 'upgrades', release_metadata_file)
        all_release_meta_info = parse_release_metadata(abs_stx_release_metadata_file)
        return {
            os.path.basename(upgrade_files[constants.ISO_EXTENSION]): {
                "id": all_release_meta_info.get("id"),
                "sw_release": all_release_meta_info.get("sw_version"),
            },
            os.path.basename(upgrade_files[constants.SIG_EXTENSION]): {
                "id": None,
                "sw_release": None,
            }
        }

    def _clean_up_load_import(
            self, iso_mount_dir, to_release, iso_file, is_import_completed, is_max_rel_exceeded):
        """
        Clean up load and import
        :param iso_mount_dir: ISO mount directory
        :param to_release: To release
        :param iso_file: ISO file
        :param is_import_completed: Is import completed
        :param is_max_rel_exceeded: Is max release exceeded
        """
        # Unmount the iso file
        if iso_mount_dir:
            unmount_iso_load(iso_mount_dir)
            LOG.info("Unmounted iso file %s", iso_file)

        # remove upload leftover in case of failure
        if to_release and not is_import_completed and not is_max_rel_exceeded:
            to_release_dir = os.path.join(constants.SOFTWARE_STORAGE_DIR, "rel-%s" % to_release)
            shutil.rmtree(to_release_dir, ignore_errors=True)

    def _clean_up_inactive_load_import(self, release_version):
        """
        Clean up inactive load and import
        :param release_version: Release version
        """
        dirs_to_remove = [
            f"{constants.DC_VAULT_PLAYBOOK_DIR}/{release_version}",
            f"{constants.DC_VAULT_LOADS_DIR}/{release_version}"
        ]

        for dir_path in dirs_to_remove:
            if os.path.exists(dir_path):
                shutil.rmtree(dir_path, ignore_errors=True)
                LOG.info("Removed %s", dir_path)

        # TODO(ShawnLi): the code below is to only clean up those files that were created in usm_laod_import script
        # delete 22.12 iso metadata in /opt/software/metadata/unavailable
        # delete 22.12 patches in /opt/software/metadata/committed
        file_patterns = [
            (states.UNAVAILABLE_DIR, fr'^([a-zA-Z]+)-({release_version})-metadata\.xml$'),
            (states.COMMITTED_DIR, fr'^([a-zA-Z]+)_({release_version})_PATCH_([0-9]+)-metadata\.xml$')
        ]

        # Remove files matching patterns
        for directory, pattern in file_patterns:
            matched_file_names = utils.find_file_by_regex(directory, pattern)
            for filename in matched_file_names:
                abs_filename = os.path.join(directory, filename)
                try:
                    os.remove(abs_filename)
                    LOG.info("Removed: %s", abs_filename)
                except OSError:
                    LOG.warning("Failed to remove: %s", abs_filename)

    def _process_upload_upgrade_files(
            self, from_release, to_release, iso_mount_dir, supported_from_releases, upgrade_files):
        """
        Process the uploaded upgrade files
        :param from_release: From release
        :param to_release: To release
        :param iso_mount_dir: ISO mount directory
        :param supported_from_releases: List of supported releases
        :param upgrade_files: dict of upgrade files
        :return: info, warning, error messages, dict of release metadata info
        """

        # validate this major release upload
        self.major_release_upload_check()

        try:
            # Validate that the current release is supported to upgrade to the new release
            supported_versions = [v.get("version") for v in supported_from_releases]
            if SW_VERSION not in supported_versions:
                raise UpgradeNotSupported("Current release %s not supported to upgrade to %s"
                                          % (SW_VERSION, to_release))
            # Run major-release-upload script
            LOG.info("Starting load import from %s", upgrade_files[constants.ISO_EXTENSION])
            return self._run_load_import(from_release, to_release, iso_mount_dir, upgrade_files)
        except Exception as e:
            LOG.exception("Error occurred while processing upload upgrade files: %s", str(e))
            raise

    def _process_inactive_upgrade_files(
            self, from_release, to_release, iso_mount_dir, upgrade_files):
        """
        Process the uploaded inactive upgrade files, aka N-1 release
        :param from_release: From release
        :param to_release: To release
        :param iso_mount_dir: ISO mount directory
        :param upgrade_files: dict of upgrade files
        :return: info, warning, error messages, dict of release metadata info
        """

        # validate this major release upload
        self.major_release_upload_check()

        to_release_maj_ver = utils.get_major_release_version(to_release)

        try:

            # Validate the N-1 release from the iso file is supported to upgrade to the current N release
            current_upgrade_supported_versions = read_upgrade_support_versions(
                "/usr/rootdirs/opt/")
            supported_versions = [v.get("version") for v in current_upgrade_supported_versions]

            # to_release is N-1 release in here
            if to_release_maj_ver not in supported_versions:
                raise UpgradeNotSupported(
                    "ISO file release version %s not supported to upgrade to %s" %
                    (to_release_maj_ver, SW_VERSION))

            # iso validation completed
            LOG.info("Starting load import from %s", upgrade_files[constants.ISO_EXTENSION])

            # Remove old releases
            try:
                LOG.info("Searching for releases matching major version %s", to_release_maj_ver)
                releases_to_delete = []

                for rel in self.release_collection.iterate_releases():
                    rel_maj_ver = utils.get_major_release_version(rel.sw_version)
                    if rel_maj_ver == to_release_maj_ver:
                        LOG.info("Marked for deletion: release %s (%s)", rel.id, rel.sw_version)
                        releases_to_delete.append(rel.id)

                if releases_to_delete:
                    LOG.info("Deleting %d existing releases for major version %s",
                             len(releases_to_delete), to_release_maj_ver)
                    self.software_release_delete_api(releases_to_delete)
                else:
                    LOG.info("No existing releases found for major version %s", to_release_maj_ver)

            except Exception as e:
                LOG.exception("Failed to delete existing releases for major version %s: %s",
                              to_release_maj_ver, str(e))

            # from_release is set to None when uploading N-1 load
            return self._run_load_import(from_release, to_release, iso_mount_dir, upgrade_files)

        except Exception as e:
            LOG.exception("Error occurred while processing inactive upgrade files: %s", str(e))
            raise

    def _checkout_commit_to_dc_vault_playbook_dir(self, release_version):
        """
        Checkout commit to dc-vault playbook dir
        :param release_version: release version
        :return: None
        """
        dc_vault_playbook_dir = f"{constants.DC_VAULT_PLAYBOOK_DIR}/{release_version}"

        os.makedirs(dc_vault_playbook_dir, exist_ok=True)
        ostree_repo = os.path.join(constants.FEED_DIR,
                                   "rel-%s/ostree_repo" % release_version)

        try:
            latest_commit = ostree_utils.get_feed_latest_commit(release_version)
            LOG.info("Getting latest commit for %s: %s", release_version, latest_commit)
        except OSTreeCommandFail as e:
            LOG.exception("Error occurred while getting latest commit for %s: %s",
                          release_version, str(e))
            raise

        try:
            LOG.info("Checking out commit %s to %s", latest_commit, dc_vault_playbook_dir)
            ostree_utils.checkout_commit_to_dir(
                ostree_repo, latest_commit, dc_vault_playbook_dir, sub_path=constants.PLAYBOOKS_PATH)
        except Exception:
            if os.path.exists(dc_vault_playbook_dir):
                shutil.rmtree(dc_vault_playbook_dir)
            raise

    @threaded
    @no_reentry()
    def create_sw_releases_it(self, patch_info):
        def update_commit_id_to_all_mp(base_commit_id, commit_id, sw_release):
            metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[states.UPLOADING]
            metadata_dir_path = Path(metadata_dir)
            metadata_files = [str(file) for file in metadata_dir_path.rglob(f"*{sw_release}*.xml") if file.is_file()]
            # Update metapackage metadata commit-ids
            for md in metadata_files:
                self.update_ostree_commit_id(md, base_commit_id, commit_id)
                LOG.info(f"Latest feed commit {commit_id} added to metadata files")

        def _create_sw_release(sw_rel, release_id):
            sw_ver = utils.get_major_release_version(sw_rel)
            if not sw_ver:
                return

            new_branch = release_id
            rel_state = ReleaseState(release_ids=[release_id])
            sim = None
            # Guard the whole per-release work so one failure marks only that
            # release upload-failed instead of aborting the batch
            try:
                swrc = get_SWReleaseCollection()
                release = swrc.get_release_by_id(release_id)

                # Pass metapackage ids as a list; get_ordered_metapackages
                # silently ignores a non-list filter_by_ids
                metapackages = list(release.metapackages)
                mp_data = self.release_collection.get_ordered_metapackages(
                    filter_by_ids=metapackages,
                    filter_by_states=[states.UPLOADING]
                )
                mp_deploy_set = MetapackageDeploymentSet(mp_data)
                packages = [f"meta-{pkg.component}" for pkg in mp_deploy_set.metapackages]

                require_release_ids = release.requires_release_ids
                require_release_id = utils.get_highest_required_release(require_release_ids)

                sim = SoftwareInventoryManager(sw_ver)
                if require_release_id is None:
                    commit_id = sim.get_deployed_commit()
                    require_release_id = sim.get_release_by_commit(commit_id)
                else:
                    # The new branch is built on the required release's branch;
                    # rebuild it (and its chain) if it was deleted, so upload
                    # self-heals instead of failing with a misleading error
                    self._ensure_release_branch(require_release_id, sim)

                if release.kernel_patch:
                    # Legacy kernel-patch model: the ostree commit is shipped
                    # pre-built inside extra.tar rather than assembled from debs
                    extra_repo_path = os.path.join(
                        constants.COMPONENT_SOFTWARE_STORAGE_DIR, sw_rel, "extra", "ostree_repo")
                    sim.create_kernel_release_branch(require_release_id, new_branch, extra_repo_path)
                else:
                    sim.create_sw_release_branch(require_release_id, new_branch, packages, pre_bootstrap)
                # Update metapackage metadata commit-id
                commit_id = sim.get_branch_commit(new_branch)
                base_commit_id = sim.get_branch_commit(require_release_id)
                update_commit_id_to_all_mp(base_commit_id, commit_id, sw_rel)

                # Persist the original commit in product release metadata
                self._set_original_commit(release_id, commit_id)
                set_upgrade_required_patch(self.release_collection, release_id, sw_ver, commit_id)
                set_k8s_releases(self.release_collection, release_id, sw_ver, commit_id)

                self.software_sync()
                rel_state.uploaded()
            except BranchNotFound:
                LOG.error(
                    f"Branch {require_release_id} not found, please verify if "
                    f"the required release {require_release_id} is uploaded and in "
                    f"available state before retrying the upload of {release_id}")
                self._discard_partial_branch(sim, new_branch)
                rel_state.upload_failed()
            except Exception:
                LOG.exception(f"Failed to create deployable branch for {release_id}")
                # Don't leave a half-built branch: it would pass for a valid
                # release branch and block the re-upload of this release
                self._discard_partial_branch(sim, new_branch)
                rel_state.upload_failed()

        def _sort_key(patch):
            info = next(iter(patch.values()))
            return utils.parse_release_version(info["id"])

        pre_bootstrap = self.pre_bootstrap
        # Process releases in ascending order so that when a release
        # requires another, the required release's branch is created first
        for patch in sorted(patch_info, key=_sort_key):
            for info in patch.values():
                sw_rel = info["sw_release"]
                rel_id = info["id"]
                sw_ver = utils.get_major_release_version(sw_rel)
                if version.Version(sw_ver) < version.Version(SW_VERSION):
                    LOG.info(f"{rel_id} is for older release, do not attempt to create deployable branch")
                    continue
                if sw_rel and rel_id:
                    _create_sw_release(sw_rel, rel_id)

    def _process_upload_patch_files(self, patch_files):
        """
        Process the uploaded patch files
        :param patch_files: list of patch files
        :return: info, warning, error messages
        """

        local_info = ""
        local_warning = ""
        local_error = ""
        upload_patch_info = []

        for patch_file in patch_files:

            base_patch_filename = os.path.basename(patch_file)

            # Get the release_id from the patch's metadata
            # and check to see if it's already uploaded
            release_id = get_release_from_patch(patch_file, 'id')

            release = self.release_collection.get_release_by_id(release_id)
            patch_id = None
            thispatch = None
            extraction_failed = False

            # Check if release contains metapackages (26.09 onwards)
            # TODO(heitormatsui): revisit when non-metapackage
            #  releases are no longer supported for DC subclouds
            metapackages_enabled = get_release_from_patch(patch_file, key="metapackages")
            if metapackages_enabled:
                if release:
                    msg = f"Release {release_id} already exists, delete it first"
                    LOG.error(msg)
                    local_error += msg + "\n"
                    continue
                try:
                    patch_inst = ComponentPatchFile(patch_file)
                    patch_id, patch_metadata, error_msg = patch_inst.extract_patch(
                        base_pkgdata=self.base_pkgdata)
                except Exception as e:
                    msg = f"Failed to upload release {release_id}: {str(e)}"
                    local_error += msg + "\n"
                    LOG.error(msg)
                    extraction_failed = True
                    continue

                if error_msg:
                    extraction_failed = True
                    raise ReleaseValidationFailure(error=error_msg)

                # Sort so the metapackages are listed in a stable, numeric order
                # (e.g. 1.32.2 before 1.32.13); the parsed metadata dict follows
                # the <pkg> order in the patch metadata.xml, which is not sorted.
                # Every metapackage goes to the log; the user output only gets a count
                metapackages = sorted(patch_metadata.metadata[patch_id]["metapackages"],
                                      key=utils.numeric_sort_key)
                for metapackage in metapackages:
                    LOG.info(f"Uploading {metapackage} metapackage release")
                if metapackages:
                    local_info += f"Uploaded {len(metapackages)} metapackage releases\n"
                local_info += f"Uploading {release_id} product release\n"

                local_info += f"{release_id} is now uploading, await for the states: " \
                              f"[{states.AVAILABLE} | {states.UPLOAD_FAILED}] in 'software list'\n"

                reload_release_data()
            else:
                try:
                    if release:
                        if release.state == states.COMMITTED:
                            msg = "%s is committed. Metadata not updated" % release_id
                            LOG.info(msg)
                            local_info += msg + "\n"
                        elif release.state != states.AVAILABLE:
                            msg = "%s is not currently in available state to be deployed." % release_id
                            LOG.info(msg)
                            local_info += msg + "\n"
                        else:
                            # todo(abailey) PatchFile / extract_patch should be renamed
                            patch_id, thispatch, error_msg = PatchFile.extract_patch(
                                patch_file,
                                metadata_dir=states.AVAILABLE_DIR,
                                metadata_only=True,
                                existing_content=release.contents,
                                base_pkgdata=self.base_pkgdata)

                            if error_msg:
                                extraction_failed = True
                                raise ReleaseValidationFailure(error=error_msg)

                            PatchFile.unpack_patch(patch_file)
                            reload_release_data()
                            msg = "%s is already uploaded. Updated metadata only" % release_id
                            LOG.info(msg)
                            local_info += msg + "\n"
                    else:
                        patch_id, thispatch, error_msg = PatchFile.extract_patch(
                            patch_file,
                            metadata_dir=states.AVAILABLE_DIR,
                            base_pkgdata=self.base_pkgdata)

                        if error_msg:
                            extraction_failed = True
                            raise ReleaseValidationFailure(error=error_msg)

                        PatchFile.unpack_patch(patch_file)
                        local_info += "%s is now uploaded\n" % release_id
                        reload_release_data()

                        # NOTE(bqian) Below check an exception raise should be revisit,
                        # if applicable, should be applied to the beginning of all requests.
                        if len(self.hosts) == 0:
                            msg = "service is running in incorrect state. No registered host"
                            raise InternalError(msg)
                except Exception as e:
                    msg = "Failed to upload release %s" % release_id
                    LOG.exception("%s: %s" % (msg, e))
                    local_error += msg + "\n"
                    extraction_failed = True

                    if patch_id and thispatch:
                        PatchFile.delete_extracted_patch(patch_id, thispatch)

                        try:
                            release_sw_version = thispatch.metadata[patch_id]["sw_version"]
                            pkg_feed_dir = "%s/rel-%s" % (constants.PACKAGE_FEED_DIR, release_sw_version)
                            apt_utils.component_remove(pkg_feed_dir, release_sw_version)

                            software_dir = "%s/rel-%s" % (constants.SOFTWARE_STORAGE_DIR, release_sw_version)
                            if os.path.exists(software_dir):
                                shutil.rmtree(software_dir)
                        except Exception:
                            LOG.info("Could not delete apt-ostree component, does not exist")
                    continue

            # Apply patch script overrides after successful extraction
            if not extraction_failed:
                self._apply_upload_script_overrides(release_id, metapackages_enabled)

            release = self.release_collection.get_release_by_id(release_id)
            if release:
                upload_patch_info.append({
                    base_patch_filename: {
                        "id": release_id,
                        "sw_release": release.sw_release,  # MM.mm.pp release version
                        "is_product_release": release.is_product_release,
                    }
                })

        greatest_previous_patch = None

        # create versioned precheck for uploaded patches
        for patch in upload_patch_info:
            filename, values = list(patch.items())[0]
            # TODO(heitormatsui): Remove when legacy versioned directory is no longer supported
            LOG.info("Creating precheck for release %s..." % values.get("id"))
            for pf in patch_files:
                if filename in pf:
                    patch_file = pf

            sw_release = values.get("sw_release")

            required_patches = []
            for dep_id in self.release_collection.get_release_by_id(values.get("id")).requires_release_ids:
                required_patches.append((utils.parse_release_version(dep_id), dep_id))

            # sort the required patches list and get the latest, if available
            req_patch_version = None
            if len(required_patches) > 0:
                required_patches.sort(key=lambda x: x[0])
                req_patch = required_patches[-1][1]
                _, req_patch_version, _, _ = utils.get_component_and_versions(req_patch)
                if self.release_collection.get_release_by_id(req_patch) is None:
                    LOG.warning("Required patch '%s' is not uploaded." % req_patch)

            PatchFile.create_versioned_precheck(patch_file, sw_release, req_patch_version=req_patch_version)

            # Get the greatest uploading patch from previous release, if any exists
            patch_sw_version = utils.get_major_release_version(sw_release)
            if utils.compare_release_version(SW_VERSION, patch_sw_version):
                if greatest_previous_patch is None:
                    greatest_previous_patch = values
                elif utils.compare_release_version(sw_release, greatest_previous_patch.get("sw_release")):
                    greatest_previous_patch = values

        # Call deploy start, if patches are from previous releases
        # Supports any previous USM release (e.g. N-1, N-2, N-3...)
        if greatest_previous_patch is not None:
            deployment_list = self.previous_release_apply_order(greatest_previous_patch.get("id"))
            rel_folder_path = utils.get_feed_path(greatest_previous_patch.get("sw_release"))
            feed_repo = os.path.join(rel_folder_path, constants.OSTREE_REPO)
            # Sync
            try:
                self.install_releases(deployment_list, feed_repo)
                local_info += "%s from previous release installed (deploy start).\n" % deployment_list
            except SoftwareError as e:
                local_error += "Error when installing patches from previous release: %s" % e

        self.create_sw_releases_it(upload_patch_info)
        return local_info, local_warning, local_error, upload_patch_info

    def software_release_upload_api(self, release_files):
        """
        Upload software release files
        :return: dict of info, warning and error messages
        """

        msg_info = ""
        msg_warning = ""
        msg_error = ""

        upload_info = []
        is_importing_inactive_load = False

        # Refresh data, if needed
        self.base_pkgdata.loaddirs()

        msg = "Uploading files: %s" % ",".join(release_files)
        audit_log_info(msg)

        # We now need to put the files in the category (patch or upgrade)
        patch_files = []
        upgrade_files = {}

        uploadings = []
        for rel in self.release_collection.iterate_releases_by_state(states.UPLOADING):
            uploadings.append(rel.id)
        for mp_rel in self.release_collection.iterate_metapackages_by_state(states.UPLOADING):
            uploadings.append(mp_rel.id)
        if uploadings:
            raise InvalidOperation(f"Uploading in progress {uploadings} ... try again later")

        for uploaded_file in release_files:
            (_, ext) = os.path.splitext(uploaded_file)
            if ext in [constants.PATCH_EXTENSION]:
                patch_files.append(uploaded_file)
            elif ext == constants.ISO_EXTENSION:
                upgrade_files[constants.ISO_EXTENSION] = uploaded_file
            elif ext == constants.SIG_EXTENSION:
                upgrade_files[constants.SIG_EXTENSION] = uploaded_file
            else:
                msg = "The file extension is not supported. Supported extensions include .patch, .iso and .sig"
                LOG.exception(msg)
                raise ReleaseValidationFailure(error=msg)

        if len(upgrade_files) == 1:  # Only one upgrade file uploaded
            msg = "Missing upgrade file or signature file"
            LOG.error(msg)
            msg_error += msg + "\n"
        elif upgrade_files.get(constants.ISO_EXTENSION, None) and self.hostname != constants.CONTROLLER_0_HOSTNAME:
            raise SoftwareServiceError("Upload can only be performed on controller-0.")
        elif len(upgrade_files) == 2:  # Two upgrade files uploaded
            tmp_info = ""
            tmp_error = ""
            tmp_warning = ""
            tmp_release_meta_info = {}
            is_import_completed = True
            is_max_rel_exceeded = False

            iso = upgrade_files[constants.ISO_EXTENSION]
            sig = upgrade_files[constants.SIG_EXTENSION]

            if not verify_files([iso], sig):
                msg = "Software %s:%s signature validation failed" % (iso, sig)
                raise ReleaseValidationFailure(error=msg)

            LOG.info("iso and signature files upload completed.")

            try:
                # Mount the iso file after signature verification
                iso_mount_dir = mount_iso_load(iso, constants.TMP_DIR)
                LOG.info("Mounted iso file %s to %s", iso, iso_mount_dir)

                # Read the metadata from the iso file to get to-release and supported-from-releases
                supported_from_releases = read_upgrade_support_versions(iso_mount_dir)
                to_release = get_to_release_from_metadata_file(iso_mount_dir)
                to_release_maj_ver = utils.get_major_release_version(to_release)
                LOG.info("Reading metadata from iso file %s completed. \nto_release: %s", iso, to_release_maj_ver)

                # Same release is uploaded, return the metadata info from the iso file
                if to_release_maj_ver == SW_VERSION:
                    tmp_info = f"Uploaded release {to_release} is the same as current release on the controller"
                    tmp_release_meta_info = self.get_release_meta_info(iso_mount_dir, upgrade_files)
                elif to_release > SW_VERSION:
                    # N + 1 release is uploaded, process it regardless
                    tmp_info, tmp_warning, tmp_error, tmp_release_meta_info = self._process_upload_upgrade_files(
                        SW_VERSION, to_release, iso_mount_dir, supported_from_releases, upgrade_files)
                elif to_release < SW_VERSION and is_system_controller():
                    # N - 1 release is uploaded, process it only if the region is system controller
                    is_importing_inactive_load = True
                    tmp_info, tmp_warning, tmp_error, tmp_release_meta_info = self._process_inactive_upgrade_files(
                        None, to_release, iso_mount_dir, upgrade_files)
                    # Checkout commit to dc-vault/playbooks directory
                    self._checkout_commit_to_dc_vault_playbook_dir(to_release_maj_ver)
            except MaxReleaseExceeded:
                is_max_rel_exceeded = True
                raise
            except Exception as e:
                LOG.error("Error occurred while processing software release upload: %s", str(e))
                is_import_completed = False
                raise
            finally:
                self._clean_up_load_import(iso_mount_dir, to_release, iso,
                                           is_import_completed, is_max_rel_exceeded)
                if is_importing_inactive_load and not is_import_completed:
                    self._clean_up_inactive_load_import(to_release)

            msg_info += tmp_info
            msg_warning += tmp_warning
            msg_error += tmp_error
            upload_info.append(tmp_release_meta_info)

        if len(patch_files) > 0:
            tmp_info, tmp_warning, tmp_error, tmp_patch_meta_info = self._process_upload_patch_files(
                patch_files)
            msg_info += tmp_info
            msg_warning += tmp_warning
            msg_error += tmp_error
            upload_info += tmp_patch_meta_info

        reload_release_data()

        return dict(info=msg_info, warning=msg_warning, error=msg_error, upload_info=upload_info)

    def release_apply_order(self, release_id, running_release_sw_version):
        """
        Determines the order of releases for applying.
        :param release_id: The applying release id
        :param running_release_sw_version: The running release major version
        :return: List of releases in the order for applying
        """

        deployed_or_unavailable_releases_id = []
        preinstalled_patches = []
        for rel in self.release_collection.iterate_releases():
            if rel.state == states.DEPLOYED or rel.state == states.UNAVAILABLE:
                deployed_or_unavailable_releases_id.append(rel.id)

            # Product releases of a prepatched ISO are flagged prepatched but
            # carry no preinstalled_patches; only take a non-empty list.
            if rel.prepatched_iso and rel.preinstalled_patches:
                preinstalled_patches = rel.preinstalled_patches

        release_dependencies = self.get_release_dependency_list(release_id, preinstalled_patches)
        release_dependencies.append(release_id)

        # filter release_dependencies to include only releases
        # that matches the major running release version
        # and remove all releases already deployed, including prepatched
        to_apply_releases = [
            rel_id for rel_id in release_dependencies
            if f"-{running_release_sw_version}." in rel_id and
            rel_id not in deployed_or_unavailable_releases_id + preinstalled_patches
        ]

        to_apply_releases.sort()
        return to_apply_releases

    def previous_release_apply_order(self, release_id):
        """
        Determines the order of patches from previous release for applying.
        :param release_id: The applying release id
        :return: List of patches from previous release in the order for applying
        """

        previous_deployed_releases_id = []
        preinstalled_patches = []

        # Cache of SoftwareInventoryManager per major version to avoid
        # re-opening the ostree repo for every release.
        sim_by_version = {}

        # get all previous releases
        for unavailable_rel in self.release_collection.iterate_releases():
            if utils.compare_release_version(SW_VERSION, unavailable_rel.sw_version):
                # A release is only "already applied" if its metadata
                # commit_id is still valid in the feed. A release's commit
                # lives on its own deployable branch created when the release
                # is uploaded even before it is deployed.
                # Check that the branch exists AND the commit_id is present in
                # the branch history.
                if unavailable_rel.commit_id:
                    sw_version = unavailable_rel.sw_version
                    if sw_version not in sim_by_version:
                        sim_by_version[sw_version] = SoftwareInventoryManager(sw_version)
                    sim = sim_by_version[sw_version]
                    try:
                        branch_commits = ostree_utils.get_commits(sim.repo, unavailable_rel.id)
                    except Exception:
                        # Branch does not exist in the feed repo.
                        branch_commits = []
                    if unavailable_rel.commit_id in branch_commits:
                        previous_deployed_releases_id.append(unavailable_rel.id)

                # Product releases of a prepatched ISO are flagged prepatched
                # but carry no preinstalled_patches; only take a non-empty list.
                if (unavailable_rel.prepatched_iso and
                        unavailable_rel.preinstalled_patches):
                    preinstalled_patches = unavailable_rel.preinstalled_patches

        release_dependencies = self.get_release_dependency_list(release_id, preinstalled_patches)
        release_dependencies.append(release_id)

        to_apply_releases = [
            rel_id for rel_id in release_dependencies
            if rel_id not in previous_deployed_releases_id + preinstalled_patches
        ]

        to_apply_releases.sort()
        return to_apply_releases

    def release_remove_order(self, target_release_id, running_release_id, running_release_sw_version):
        """
        Determines the order of releases for removing based on the feed commit order.
        :param target_release_id: The target release id
        :param running_release_id: The running release id
        :param running_release_sw_version: The running release major version
        :return: List of releases in the order for removing
        """

        # if removing release is not from the major running version, cannot remove it
        if f"-{running_release_sw_version}." not in target_release_id:
            return []

        releases = list(self.release_collection.iterate_releases_by_state(states.DEPLOYED))
        release_map = {release.id: release for release in releases}

        to_remove_releases = []
        current = running_release_id

        while current != target_release_id:
            to_remove_releases.append(current)
            current_release = release_map.get(current)
            if not current_release:
                error = f"Release {current} not found in releases map"
                raise SoftwareServiceError(error=error)

            next_release = next((r for r in releases if r.commit_id == current_release.base_commit_id), None)
            if not next_release:
                error = f"Release with commit id {current_release.base_commit_id} not found"
                raise SoftwareServiceError(error=error)

            current = next_release.id

        return to_remove_releases

    def reset_feed_commit(self, release, feed_repo=None):
        commit_id = release.commit_id

        if commit_id is None:
            LOG.warning("Unable to find the commit id in metadata")
            return

        LOG.info("Reset feed to commit %s" % commit_id)

        try:
            if not feed_repo:
                feed_repo = "%s/rel-%s/ostree_repo" % \
                    (constants.FEED_OSTREE_BASE_DIR, release.sw_version)

            apt_utils.run_rollback(feed_repo, commit_id)
        except APTOSTreeCommandFail:
            msg = "Failure when reseting commit %s" % commit_id
            LOG.exception(msg)
            raise APTOSTreeCommandFail(msg)

    def _verify_releases_to_delete(self, release_ids):
        """Releases must be deleted with their dependents.
           Dependents are those releases directly and indirectly require the release
        """
        to_delete_ids = release_ids[:]

        not_founds = []
        cannot_del = []
        uploading = []
        used_by_subcloud = []
        has_deployed_pre_upgrade_deploy = []
        release_list = []
        for rel_id in to_delete_ids:
            rel = self.release_collection.get_release_by_id(rel_id)
            if rel is None:
                not_founds.append(rel_id)
            else:
                if rel.state == states.UPLOADING:
                    uploading.append(rel_id)
                elif not rel.is_deletable:
                    cannot_del.append(rel_id)
                elif rel.has_pre_upgrade_deploy_deployed:
                    has_deployed_pre_upgrade_deploy.append(rel_id)
                elif rel.is_ga_release and is_system_controller():
                    subcloud_by_sw_version = get_subcloud_groupby_version()
                    if rel.sw_version in subcloud_by_sw_version:
                        used_by_subcloud.append(rel_id)
                    else:
                        release_list.append(rel_id)
                else:
                    release_list.append(rel_id)

        err_msg = ""
        if not_founds:
            list_str = ','.join(not_founds)
            err_msg = f"Release{'' if len(not_founds) == 1 else 's'} {list_str} can not be found\n"

        if uploading:
            list_str = ','.join(uploading)
            err_msg += (f"Release{'' if len(uploading) == 1 else 's'} {list_str} "
                        f"{'is' if len(uploading) == 1 else 'are'} being uploaded, "
                        f"please wait for the states: [{states.AVAILABLE} | {states.UPLOAD_FAILED}] "
                        f"in 'software list'.\n")

        if cannot_del:
            list_str = ','.join(cannot_del)
            err_msg += (f"Release{'' if len(cannot_del) == 1 else 's'} {list_str} "
                        f"{'is' if len(cannot_del) == 1 else 'are'} not ready to be deleted\n")

        if used_by_subcloud:
            list_str = ','.join(used_by_subcloud)
            err_msg += f"Release{'' if len(used_by_subcloud) == 1 else 's'} {list_str} still used by subcloud(s)\n"

        if has_deployed_pre_upgrade_deploy:
            list_str = ','.join(has_deployed_pre_upgrade_deploy)
            err_msg += (f"Release{'' if len(has_deployed_pre_upgrade_deploy) == 1 else 's'} "
                        f"{list_str} {'has' if len(has_deployed_pre_upgrade_deploy) == 1 else 'have'} "
                        f"deployed pre-upgrade-deploy metapackages. "
                        f"Undeploy them before deleting the release.\n")

        required = set()
        for release in self.release_collection.iterate_releases():
            if release.id in to_delete_ids:
                continue

            for req_id in release.requires_release_ids:
                if req_id in to_delete_ids:
                    required.add(req_id)

        if required:
            err_msg += f"{list(required)} are required by other releases"

        if err_msg:
            raise SoftwareServiceError(error=err_msg)

    def _get_release_by_dependency(self, release_ids):
        """Reorder the list of release ids based on dependency order.
           Return a list of release ids with dependents first.
           This is a shortcut function that assumes the list of releases does not
           have external dependents and circular dependency is not possible
        """
        ordered_list = []
        remaining_release_ids = release_ids[:]
        while remaining_release_ids:
            for release_id in remaining_release_ids[:]:
                release = self.release_collection.get_release_by_id(release_id)
                has_internal_dependency = any(
                    req_id in remaining_release_ids
                    for req_id in release.requires_release_ids
                )
                if not has_internal_dependency:
                    ordered_list.append(release_id)
                    remaining_release_ids.remove(release_id)
                    break

        ordered_list.reverse()
        return ordered_list

    def _get_mp_branches(self, release):
        """
        Get all metapackage release deployable branches that are created
        """
        release_id = release.id
        sim = SoftwareInventoryManager(release.sw_version)
        branches = sim.get_branches()
        mp_branches = [branch for branch in branches if branch.startswith(f"{release_id}-")]
        return mp_branches

    def software_release_delete_api(self, release_ids):
        """
        Delete release(s)
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        # Protect against duplications
        full_list = sorted(list(set(release_ids)))
        self._verify_releases_to_delete(full_list)

        release_list = self._get_release_by_dependency(full_list)

        msg = "Deleting releases: %s" % ",".join(release_list)
        LOG.info(msg)
        audit_log_info(msg)

        # Handle operation
        for release_id in release_list:
            release = self.release_collection.get_release_by_id(release_id)
            if release.is_product_release:
                sim = SoftwareInventoryManager(release.sw_version)
                # TODO(bqian) below multiple steps ostree branch deletection is not atomic and enhancement is required.
                mp_branches = self._get_mp_branches(release)
                try:
                    sim.delete_branch(release_id)
                except Exception as e:
                    LOG.exception(f"Failed to delete deployable branch {release_id}. {str(e)}")
                    raise SoftwareServiceError(f"Failed to delete {release_id}")

                for mpb in mp_branches:
                    try:
                        sim.delete_branch(mpb)
                    except Exception as e:
                        LOG.exception(f"Failed to delete metapackage release branch {mpb}. {str(e)}")
                        # product release has been deleted, so continue even mp branch deletion has failed.

                # Determine if feed should be removed before deleting metadata
                try:
                    release_state = ReleaseState(release_ids=[release_id])
                    delete_feed = release_state.is_major_release_deployment()
                except Exception:
                    delete_feed = False

                # Remove patch-related content and metadata
                # Major product release may have an apt-ostree repo that is removed in this step
                try:
                    LOG.info(f"Removing product release {release_id} contents")
                    ComponentPatchFile.delete_patch_product_release(release_id)
                    # Sort for a stable, numeric listing (e.g. 1.32.2 before
                    # 1.32.13); the metapackage dicts follow metadata order.
                    for metapackage in sorted(release.metapackages,
                                              key=utils.numeric_sort_key):
                        msg = f"Deleted {metapackage} metapackage release"
                        LOG.info(msg)
                        msg_info += msg + "\n"
                    for metapackage in sorted(release.pre_upgrade_deploy,
                                              key=utils.numeric_sort_key):
                        msg = f"Deleted {metapackage} pre-upgrade-deploy metapackage release"
                        LOG.info(msg)
                        msg_info += msg + "\n"
                    LOG.info("Removed product release contents and metadata successfully")
                except Exception as e:
                    msg = f"Error deleting release {release_id}: {str(e)}"
                    LOG.error(msg)
                    msg_error += msg + "\n"
                    continue
                # Remove the feed if is a major product release
                try:
                    if delete_feed:
                        feed_dir = Path(constants.FEED_OSTREE_BASE_DIR) / f"rel-{release.sw_version}"
                        LOG.info(f"Removing feed directory {feed_dir}")
                        if feed_dir.is_dir():
                            shutil.rmtree(feed_dir)
                            msg = f"Removed {release.sw_version} feed directory"
                            LOG.info(msg)
                        else:
                            LOG.warning(f"Feed directory {feed_dir} does not exist")
                except Exception as e:
                    msg = f"Error removing feed: {str(e)}\n"
                    LOG.error(msg)
                    msg_error += msg
            else:
                release_sw_version = release.sw_version

                # Delete ostree content if it exists
                ostree_tar_filename = self.get_ostree_tar_filename(release_sw_version, release_id)
                if os.path.isfile(ostree_tar_filename):
                    try:
                        os.remove(ostree_tar_filename)
                    except OSError:
                        msg = "Failed to remove ostree tarball %s" % ostree_tar_filename
                        LOG.exception(msg)
                        raise OSTreeTarFail(msg)
                is_major_release = ReleaseState(release_ids=[release.id]).is_major_release_deployment()
                if not is_major_release:
                    package_repo_dir = "%s/rel-%s" % (constants.PACKAGE_FEED_DIR, release_sw_version)
                    apt_utils.component_remove(package_repo_dir, release.sw_release)

                # Delete upgrade iso file in folder
                metadata_file = "%s-metadata.xml" % release_id
                delete_feed = False
                to_release_iso_dir = os.path.join(constants.FEED_OSTREE_BASE_DIR, ("rel-%s" % release_sw_version))

                if os.path.isdir(to_release_iso_dir):
                    # check if the release being deleted is related to this feed
                    if os.path.isfile("%s/upgrades/%s" % (to_release_iso_dir, metadata_file)):
                        delete_feed = True
                    if delete_feed:
                        try:
                            shutil.rmtree(to_release_iso_dir)
                        except OSError:
                            msg = "Failed to remove release iso %s folder" % to_release_iso_dir
                            LOG.exception(msg)
                            raise ReleaseIsoDeleteFailure(msg)
                        msg = "Deleted feed directory %s" % to_release_iso_dir
                        LOG.info(msg)
                        msg_info += msg + "\n"

                # TODO(lbonatti): treat the upcoming versioning changes
                PatchFile.delete_versioned_directory(release.sw_release)

                try:
                    # Delete the metadata
                    metadata_dir = states.RELEASE_STATE_TO_DIR_MAP[release.state]
                    os.remove("%s/%s" % (metadata_dir, metadata_file))
                except OSError:
                    msg = "Failed to remove metadata for %s" % release_id
                    LOG.exception(msg)
                    raise MetadataFail(msg)

                # We need to clean up all N-1 release related scripts before
                # reload_release_data() run to remove the N-1 from the release_collection
                self.delete_start_install_script(release_id)
                self.delete_patch_activate_scripts(release_id)

                # Delete N-1 load on system controller, if it is the latest N-1 release
                if is_system_controller() and release_sw_version < SW_VERSION:
                    reload_release_data()
                    latest_n_1_release = True
                    for sys_release in list(self.release_collection.iterate_releases()):
                        if sys_release.sw_version < SW_VERSION:
                            LOG.info("Detected an inactive release")
                            latest_n_1_release = False
                            break
                    if latest_n_1_release:
                        LOG.info("Latest inactive release, cleaning up inactive load import")
                        self._clean_up_inactive_load_import(release_sw_version)

            reload_release_data()
            msg = f"Deleted {release_id} product release"
            LOG.info(msg)
            msg_info += msg + "\n"

        # Refresh data, if needed
        self.base_pkgdata.loaddirs()

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def in_sync_controller_api(self):
        """
        Check if both controllers are in sync
        by checking the database JSON file
        """
        is_in_sync = is_deploy_state_in_sync()
        return {"in_sync": is_in_sync}

    def patch_init_release_api(self, release_id):
        """
        Create an empty repo for a new release_id
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        msg = "Initializing repo for: %s" % release_id
        LOG.info(msg)
        audit_log_info(msg)

        if release_id == SW_VERSION:
            msg = "Rejected: Requested release %s is running release" % release_id
            msg_error += msg + "\n"
            LOG.info(msg)
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Refresh data
        self.base_pkgdata.loaddirs()

        reload_release_data()

        repo_dir[release_id] = "%s/rel-%s" % (repo_root_dir, release_id)

        # Verify the release doesn't already exist
        if os.path.exists(repo_dir[release_id]):
            msg = "Patch repository for %s already exists" % release_id
            msg_info += msg + "\n"
            LOG.info(msg)
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Create the repo
        try:
            # todo(jcasteli)  determine if ostree change needs a createrepo equivalent
            output = "UNDER CONSTRUCTION for OSTREE"
            LOG.info("Repo[%s] updated:\n%s", release_id, output)
        except Exception:
            msg = "Failed to update the repo for %s" % release_id
            LOG.exception(msg)

            # Wipe out what was created
            shutil.rmtree(repo_dir[release_id])
            del repo_dir[release_id]

            raise SoftwareFail(msg)

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def patch_query_what_requires(self, patch_ids):
        """
        Query the known patches to see which have dependencies on the specified patches
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        msg = "Querying what requires patches: %s" % ",".join(patch_ids)
        LOG.info(msg)
        audit_log_info(msg)

        # First, verify that all specified patches exist
        id_verification = True
        for patch_id in patch_ids:
            release = self.release_collection.get_release_by_id(patch_id)
            if release is None:
                msg = "Patch %s does not exist" % patch_id
                LOG.error(msg)
                msg_error += msg + "\n"
                id_verification = False

        if not id_verification:
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        required_patches = {}
        for release in self.release_collection.iterate_releases():
            for req_patch in release.requires_release_ids:
                if req_patch not in patch_ids:
                    continue

                if req_patch not in required_patches:
                    required_patches[req_patch] = []

                required_patches[req_patch].append(release.id)

        for patch_id in patch_ids:
            if patch_id in required_patches:
                iter_patch_list = required_patches[patch_id]
                msg_info += "%s is required by: %s\n" % (patch_id, ", ".join(sorted(iter_patch_list)))
            else:
                msg_info += "%s is not required by any patches.\n" % patch_id

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def send_latest_feed_commit_to_agent(self, latest_feed_commit):
        """
        Notify the patch agent that the latest commit on the feed
        repo has been updated
        """
        # Skip sending messages if host not yet provisioned
        if self.sock_out is None:
            LOG.info("Skipping send feed commit to agent")
            return

        send_commit_to_agent = PatchMessageSendLatestFeedCommit()
        self.socket_lock.acquire()
        send_commit_to_agent.send(self.sock_out, latest_feed_commit)
        self.socket_lock.release()

    def software_sync(self):
        # Increment the software_op_counter here
        self.inc_patch_op_counter()

        if self.sock_out is None or self.install_local:
            return True

        # Send the sync requests

        self.controller_neighbours_lock.acquire()
        for n in self.controller_neighbours:
            self.controller_neighbours[n].clear_synced()
        self.controller_neighbours_lock.release()

        msg = PatchMessageSyncReq()
        self.socket_lock.acquire()
        msg.send(self.sock_out)
        self.socket_lock.release()

        # Now we wait, up to two mins. future enhancement: Wait on a condition
        my_ip = cfg.get_mgmt_ip()
        sync_rc = False
        max_time = time.time() + 120
        while time.time() < max_time:
            all_done = True
            self.controller_neighbours_lock.acquire()
            for n in self.controller_neighbours:
                if n != my_ip and not self.controller_neighbours[n].get_synced():
                    all_done = False
            self.controller_neighbours_lock.release()

            if all_done:
                LOG.info("Sync complete")
                sync_rc = True
                break

            time.sleep(0.5)

        # Send hellos to the hosts now, to get queries performed
        hello_agent = PatchMessageHelloAgent()
        self.socket_lock.acquire()
        hello_agent.send(self.sock_out)
        self.socket_lock.release()

        if not sync_rc:
            LOG.info("Timed out waiting for sync completion")
        return sync_rc

    def software_release_query_cached(self, **kwargs):
        query_state = None
        if "show" in kwargs:
            valid_query_states = [
                # Legacy States
                states.AVAILABLE,
                states.UNAVAILABLE,
                states.DEPLOYED,
                states.REMOVING,
                states.COMMITTED,
                states.DEPLOYING,
                # Component States
                states.DEPLOY_SELECTED,
                states.REMOVE_SELECTED,
            ]
            if kwargs["show"] in valid_query_states:
                query_state = kwargs["show"]

        query_release = None
        if "release" in kwargs:
            query_release = kwargs["release"]

        query_all = False
        query_metapackages = False
        query_pre_upgrade_deploy = False
        if "metapackages" in kwargs:
            query_metapackages = True
            # The parameter "all" is supported only for metapackage filters
            if "all" in kwargs:
                query_all = True
            if "pre-upgrade-deploy" in kwargs:
                query_pre_upgrade_deploy = True

        if "k8s_releases" in kwargs and not query_metapackages:
            if backfill_k8s_releases(self.release_collection):
                reload_release_data()
                self.software_sync()

        results = []

        # Legacy filters
        def filter_by_version():
            for r in self.release_collection.iterate_releases():
                if r.sw_version in query_release:
                    yield r

        def filter_by_state():
            for rel in self.release_collection.iterate_releases_by_state(query_state):
                yield rel

        # Metapackage filters
        def filter_by_metapackages():
            for mp in self.release_collection.iterate_metapackages(state=query_state, query_all=query_all,
                                                                   query_pre_upgrade_deploy=query_pre_upgrade_deploy):
                yield mp

        if query_metapackages:
            iterator = filter_by_metapackages
        elif query_state is not None:
            iterator = filter_by_state
        elif query_release is not None:
            iterator = filter_by_version
        else:
            iterator = self.release_collection.iterate_releases

        for release in iterator():
            results.append(release.to_query_dict())

        return results

    def _backfill_upgrade_required_patch(self):
        # No software_sync() here, this runs on the GET path.
        # The peer controller fills in its own copy on its first 'software show'
        if backfill_upgrade_required_patch(self.release_collection):
            reload_release_data()

    def software_release_query_specific_cached(self, release_ids):
        # 'software show' displays the upgrade required patch
        self._backfill_upgrade_required_patch()
        results = []

        for release_id in release_ids:
            release = self.release_collection.get_release_by_id(release_id)
            if release is not None:
                results.append(release.to_query_dict())

        return results

    def get_dependencies(self, patch_ids, recursive):
        dependencies = set()
        patch_added = False

        # Add patches to workset
        for patch_id in sorted(patch_ids):
            dependencies.add(patch_id)
            patch_added = True

        while patch_added:
            patch_added = False
            for patch_id in sorted(dependencies):
                release = self.release_collection.get_release_by_id(patch_id)
                for req in release.requires:
                    if req not in dependencies:
                        dependencies.add(req)
                        patch_added = recursive

        return sorted(dependencies)

    def patch_query_dependencies(self, patch_ids, **kwargs):
        msg = "Patch query-dependencies %s" % patch_ids
        LOG.info(msg)
        audit_log_info(msg)

        failure = False

        results = {"patches": [],
                   "error": ""}

        recursive = False
        if kwargs.get("recursive") == "yes":
            recursive = True

        # Verify patch IDs
        for patch_id in sorted(patch_ids):
            release = self.release_collection.get_release_by_id(patch_id)
            if release is None:
                errormsg = "%s is unrecognized\n" % patch_id
                LOG.info("patch_query_dependencies: %s", errormsg)
                results["error"] += errormsg
                failure = True

        if failure:
            LOG.info("patch_query_dependencies failed")
            return results

        results["patches"] = self.get_dependencies(patch_ids, recursive)

        return results

    def patch_commit(self, patch_ids, dry_run=False):
        msg = "Patch commit %s" % patch_ids
        LOG.info(msg)
        audit_log_info(msg)

        try:
            if not os.path.exists(states.COMMITTED_DIR):
                os.makedirs(states.COMMITTED_DIR)
        except os.error:
            msg = "Failed to create %s" % states.COMMITTED_DIR
            LOG.exception(msg)
            raise SoftwareFail(msg)

        failure = False
        recursive = True
        cleanup_files = set()
        results = {"info": "",
                   "error": ""}

        # Ensure there are only REL patches
        non_rel_list = []
        for release in self.release_collection.iterate_releases():
            if release.status != constants.STATUS_RELEASED:
                non_rel_list.append(release.id)

        if len(non_rel_list) > 0:
            errormsg = "A commit cannot be performed with non-REL status patches in the system:\n"
            for patch_id in non_rel_list:
                errormsg += "    %s\n" % patch_id
            LOG.info("patch_commit rejected: %s", errormsg)
            results["error"] += errormsg
            return results

        # Verify Release IDs
        for patch_id in sorted(patch_ids):
            release = self.release_collection.get_release_by_id(patch_id)
            if release is None:
                errormsg = "%s is unrecognized\n" % patch_id
                LOG.info("patch_commit: %s", errormsg)
                results["error"] += errormsg
                failure = True

        if failure:
            LOG.info("patch_commit: Failed patch ID check")
            return results

        commit_list = self.get_dependencies(patch_ids, recursive)

        # Check patch states
        avail_list = []
        for patch_id in commit_list:
            release = self.release_collection.get_release_by_id(patch_id)
            if release.state not in [states.DEPLOYED, states.COMMITTED]:
                avail_list.append(patch_id)

        if len(avail_list) > 0:
            errormsg = "The following patches are not applied and cannot be committed:\n"
            for patch_id in avail_list:
                errormsg += "    %s\n" % patch_id
            LOG.info("patch_commit rejected: %s", errormsg)
            results["error"] += errormsg
            return results

        # TODO(ShawnLi): Comment out for 24.09 release. This is gated to 25.03
        # NOTE(lviera): Must include start scripts, refactor like self.delete_start_install_script(patch_id)
        # for patch_id in commit_list:
        #     # Fetch file paths that need to be cleaned up to
        #     # free patch storage disk space
        #     pre_install_filename = self.release_data.metadata[patch_id].get("pre_install")
        #     post_install_filename = self.release_data.metadata[patch_id].get("post_install")

        #     if pre_install_filename:
        #         pre_install_script_path = "%s/%s_%s" % (root_scripts_dir, patch_id, pre_install_filename)
        #         post_install_script_path = "%s/%s_%s" % (root_scripts_dir, patch_id, post_install_filename)
        #         if os.path.exists(pre_install_script_path):
        #             cleanup_files.add(pre_install_script_path)
        #         if os.path.exists(post_install_script_path):
        #             cleanup_files.add(post_install_script_path)

        #     patch_sw_version = utils.get_major_release_version(
        #         self.release_data.metadata[patch_id]["sw_version"])
        #     abs_ostree_tar_dir = package_dir[patch_sw_version]
        #     software_tar_path = "%s/%s-software.tar" % (abs_ostree_tar_dir, patch_id)
        #     if os.path.exists(software_tar_path):
        #         cleanup_files.add(software_tar_path)

        # Calculate disk space
        disk_space = 0
        for file in cleanup_files:
            statinfo = os.stat(file)
            disk_space += statinfo.st_size

        if dry_run:
            results["info"] = "This commit operation would free %0.2f MiB" % (disk_space / (1024.0 * 1024.0))
            return results

        # Do the commit

        # Move the metadata to the committed dir
        for patch_id in commit_list:
            metadata_fname = "%s-metadata.xml" % patch_id
            deployed_fname = os.path.join(states.DEPLOYED_DIR, metadata_fname)
            committed_fname = os.path.join(states.COMMITTED_DIR, metadata_fname)
            if os.path.exists(deployed_fname):
                try:
                    shutil.move(deployed_fname, committed_fname)
                except shutil.Error:
                    msg = "Failed to move the metadata for %s" % patch_id
                    LOG.exception(msg)
                    raise MetadataFail(msg)

        # Delete the files
        for file in cleanup_files:
            try:
                os.remove(file)
            except OSError:
                msg = "Failed to remove: %s" % file
                LOG.exception(msg)
                raise MetadataFail(msg)

        reload_release_data()

        results["info"] = "The releases have been committed."
        return results

    def query_host_cache(self):
        output = []

        self.hosts_lock.acquire()
        for nbr in list(self.hosts):
            host = self.hosts[nbr].get_dict()
            host["interim_state"] = False
            for patch_id in list(sc.interim_state):
                if nbr in sc.interim_state[patch_id]:
                    host["interim_state"] = True

            output.append(host)

        self.hosts_lock.release()

        return output

    def any_patch_host_installing(self):
        rc = False

        with self.hosts_lock:
            for host in self.hosts.values():
                if host.state == constants.PATCH_AGENT_STATE_INSTALLING:
                    rc = True
                    break
        return rc

    def copy_install_scripts(self):
        applying_states = [states.DEPLOYING, states.REMOVING]
        for release in self.release_collection.iterate_releases():
            pre_install = release.pre_install
            post_install = release.post_install
            folder = ["preinstall", "postinstall"]
            if release.state in applying_states:
                try:
                    for i, file in enumerate([pre_install, post_install]):
                        if file:
                            full_name_file = "%s_%s" % (release.id, file)
                            script_path = "%s/%s" % (root_scripts_dir, full_name_file)
                            dest_path = constants.PATCH_SCRIPTS_STAGING_DIR + "/" + folder[i]
                            dest_script_file = "%s/%s" % (dest_path, full_name_file)
                            if not os.path.exists(dest_path):
                                os.makedirs(dest_path, 0o700)
                            shutil.copyfile(script_path, dest_script_file)
                            os.chmod(dest_script_file, 0o700)
                            msg = "Creating install script %s for %s" % (full_name_file, release.id)
                            LOG.info(msg)
                except shutil.Error:
                    msg = "Failed to copy the install script %s for %s" % (full_name_file, release.id)
                    LOG.exception(msg)
                    raise SoftwareError(msg)
            else:
                try:
                    for i, file in enumerate(file for file in (pre_install, post_install) if file):
                        full_name_file = "%s_%s" % (release.id, file)
                        script_path = "%s/%s/%s" % (constants.PATCH_SCRIPTS_STAGING_DIR, folder[i], full_name_file)
                        if os.path.exists(script_path):
                            os.remove(script_path)
                        msg = "Removing install script %s for %s" % (full_name_file, release.id)
                        LOG.info(msg)
                except shutil.Error:
                    msg = "Failed to delete the install script %s for %s" % (full_name_file, release.id)
                    LOG.exception(msg)

    def _update_state_to_peer(self):
        self.socket_lock.acquire()
        try:
            state_update_msg = SoftwareMessageDeployStateUpdate()
            state_update_msg.send(self.sock_out)
        finally:
            self.socket_lock.release()

    def _sanitize_extra_options(self, value):
        """
        Make sure value have only allowed characters.
        """
        # Only letters, numbers, space, -, and _ are allowed.
        if not re.match(r'^[\w\s\-]+$', value):
            msg_error = f"Invalid value: '{value}'."
            raise SoftwareServiceError(msg_error)
        return value

    def _parse_and_sanitize_extra_options(self, options_list):
        """
        Validate, sanitize and convert a 'key=value' to dictionary.
        """

        for item in options_list:
            if item.count('=') != 1:
                msg_error = f"Invalid format: '{item}'. Expected format is key=value"
                raise SoftwareServiceError(msg_error)

        options = {}
        for item in options_list:
            key, value = item.split('=', 1)
            key = self._sanitize_extra_options(key.strip())
            value = self._sanitize_extra_options(value.strip())

            if key in constants.RESERVED_WORDS_SET:
                msg_error = f"{key} is a reserved word and can't be used."
                raise SoftwareServiceError(msg_error)

            options[key] = value
        return options

    def _release_basic_checks(self, deployment):
        """
        Does basic sanity checks on the release data
        :param deployment: release to be checked
        :return: release object (if exists),
                 bool with success output,
                 strings with info, warning and error messages
        """

        # We need to verify that the software release exists
        release = self.release_collection.get_release_by_id(deployment)
        if not release:
            msg = "Software release version corresponding to the specified release " \
                  "%s does not exist." % deployment
            LOG.error(msg)
            msg = msg + " Try deleting and re-uploading the software for recovery."
            raise SoftwareServiceError(error=msg)

        return release

    # TODO(mbenedit): Change the metapackage field to a required parameter in _deploy_precheck
    # once deploy start supports component releases.
    def _deploy_precheck(self, release_version: str, metapackage: typing.Optional[str] = None,
                         force: bool = False, region_name: typing.Optional[str] = None,
                         patch: bool = False, snapshot: bool = False, **kwargs) -> dict:
        """
        Verify if system satisfy the requisites to upgrade to a specified deployment.
        :param release_version: full release name, e.g. starlingx-MM.mm.pp
        :param metapackage: metapackage name, e.g. base, infra, etc
        :param force: if True will ignore minor alarms during precheck
        :param region_name: region_name
        :param patch: if True then indicate precheck is for patch release
        :return: dict of info, warning and error messages
        """

        msg_info = ""
        msg_warning = ""
        msg_error = ""

        if region_name is None:
            region_name = utils.get_local_region_name()
        precheck_script = kwargs.pop("precheck_script_override", None)
        if not precheck_script:
            precheck_script = utils.get_precheck_script(release_version, metapackage)

        if not os.path.isfile(precheck_script) and patch:
            # Precheck script may not be available for some patches
            # In that case, report system as healthy with info message to proceed
            msg_info = f"No deploy-precheck script available for patch version {release_version}"
            return dict(info=msg_info, warning=msg_warning, error=msg_error, system_healthy=True)

        if not os.path.isfile(precheck_script):
            if metapackage:
                # For component based releases, the deploy-precheck script is not mandatory
                system_healthy = True
            else:
                # For legacy releases, the deploy-precheck script is mandatory
                system_healthy = False
                msg = "Release files for deployment %s are not present on the system, " \
                      "cannot proceed with the precheck." % release_version
                LOG.error(msg)
                msg_error = "Fail to perform deploy precheck. " \
                            "Uploaded release may have been damaged. " \
                            "Try delete and re-upload the release.\n"
            self._save_precheck_result(release_version, healthy=system_healthy)
            return dict(info=msg_info, warning=msg_warning, error=msg_error, system_healthy=system_healthy)

        if self.pre_bootstrap and not patch:
            # Deploy precheck should be avoided in case of major release.
            msg_info = "Major release precheck is not valid in pre bootstrap scenario.\n"
            return dict(info=msg_info, warning=msg_info, error=msg_error, system_healthy=True)

        if self.pre_bootstrap and not force:
            # Deploy precheck may not be supported in prebootstrap environment if
            # script access any of services like sysinv, keystone, etc.
            msg_warning = "Pre-bootstrap environment may not support deploy precheck.\n" \
                          "Use --force option to execute deploy precheck script.\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error, system_healthy=True)

        deploy_in_progress = self._get_software_upgrade()

        # parse local config file to pass parameters to precheck script
        try:
            cp = configparser.ConfigParser(interpolation=None)
            cp.read(constants.SOFTWARE_CONFIG_FILE_LOCAL)
            ks_section = dict(cp["keystone_authtoken"]) if cp.has_section("keystone_authtoken") else {}
            auth_url = ks_section.get("auth_url")
            username = ks_section.get("username")
            password = ks_section.get("password")
            project_name = ks_section.get("project_name")
            user_domain_name = ks_section.get("user_domain_name")
            project_domain_name = ks_section.get("project_domain_name")
        except Exception as e:
            msg = "Error parsing config file: %s." % str(e)
            LOG.error(msg)
            msg_error = "Fail to perform deploy precheck. Internal error has occured." \
                        "Try lock and unlock the controller for recovery.\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Get releases info required for precheck
        releases = self.software_release_query_cached()

        preinstalled_patches = []
        for release in releases:
            # Product releases of a prepatched ISO are flagged prepatched but
            # carry no preinstalled_patches; skip them.
            if release['prepatched_iso'] and release.get('preinstalled_patches'):
                preinstalled_patches = release['preinstalled_patches']
                break

        for release in releases:
            keys_to_delete = ['packages', 'summary', 'description',
                              'install_instructions', 'warnings', 'component']
            for key in keys_to_delete:
                del release[key]

            # remove patch from requires if present in preinstalled_patches
            if preinstalled_patches:
                requires = release.get('requires', [])
                common = set(requires) & set(preinstalled_patches)
                if common:
                    release['requires'] = [id for id in requires if id not in common]
                    LOG.info("Removed %s from %s requires list, since these are prepatched"
                             % (common, release['release_id']))

        cmd = [precheck_script,
               "--auth_url=%s" % auth_url,
               "--username=%s" % username,
               "--password=%s" % password,
               "--project_name=%s" % project_name,
               "--user_domain_name=%s" % user_domain_name,
               "--project_domain_name=%s" % project_domain_name,
               "--region_name=%s" % region_name,
               "--releases=%s" % json.dumps(releases),
               "--options=%s" % json.dumps(kwargs.get("options", {})),
               "--deploy_in_progress=%s" % json.dumps(deploy_in_progress)]
        if force:
            cmd.append("--force")
        if patch:
            cmd.append("--patch")
        if snapshot:
            cmd.append("--snapshot")

        # Call precheck from the deployment files
        precheck_return = subprocess.run(
            cmd,
            stderr=subprocess.STDOUT,
            stdout=subprocess.PIPE,
            check=False,
            text=True,
        )
        system_healthy = None
        if precheck_return.returncode in [constants.RC_SUCCESS, constants.RC_UNHEALTHY]:
            system_healthy = precheck_return.returncode == constants.RC_SUCCESS
            msg_info += precheck_return.stdout
        else:
            msg_error += precheck_return.stdout

        return dict(info=msg_info, warning=msg_warning, error=msg_error, system_healthy=system_healthy)

    def _get_release_additional_info(self, release):
        """
        Get additional information related to release in precheck api.
        :return: dict with release info.
        """
        release_info = {}
        running_release = self.release_collection.running_release

        release_info["major_release"] = utils.is_upgrade_deploy(SW_VERSION, release.sw_release)
        release_info["reboot_required"] = release.reboot_required
        release_info["prepatched_iso"] = release.prepatched_iso
        release_info["apply_operation"] = release > running_release

        deploy = self.db_api_instance.get_current_deploy()
        if not deploy:
            LOG.info("No running deploy found in database")
            release_info["from_release"] = running_release.sw_release
            release_info["to_release"] = release.sw_release
        else:
            release_info["from_release"] = deploy.get("from_release")
            release_info["to_release"] = deploy.get("to_release")

        return release_info

    def _remove_backup_files(self, bkp_info):
        msg_info = ""
        msg = ""
        for bkp_path, fail_warning_msg in bkp_info.items():
            msg = "Deleted existing %s" % bkp_path
            if os.path.isdir(bkp_path):
                shutil.rmtree(bkp_path)
                LOG.info(msg)
            else:
                try:
                    if os.path.exists(bkp_path):
                        os.remove(bkp_path)
                        LOG.info(msg)
                    else:
                        msg = "There is no %s to be deleted. Skipped" % bkp_path
                        LOG.info(msg)
                except OSError as e:
                    msg = fail_warning_msg + str(e)
                    LOG.warning(fail_warning_msg + str(e))
            msg_info += "%s\n" % msg
        return msg_info

    def software_system_deploy_delete_api(self) -> dict:
        """
        Delete system deployment.
        :return: dict of info, warning and error messages
        :raises SoftwareServiceError: if pre-checks fail
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""
        files_to_delete = {constants.KUBERNETES_MANIFESTS_BKP: "Failed to delete Kubernetes manifests backups: ",
                           constants.CONTAINERD_CONFIG_TOML_BKP: "Failed to delete Containerd config backups: ",
                           constants.K8S_CONTROL_PLANE_BACKUPS_DIR: "Failed to delete K8s control plane backups: "}

        try:
            # Check if there is a system_deploy in progress
            if not is_system_deploy_in_progress():
                raise SoftwareServiceError(
                    error="There is no system deploy in progress to be deleted.")

            # Check if a kubernetes upgrade is still in progress
            try:
                if is_kube_upgrade_in_progress():
                    raise SoftwareServiceError(
                        error="Cannot delete system-deploy while a Kubernetes "
                              "upgrade is in progress.")
            except SoftwareServiceError:
                raise
            except Exception as e:
                raise SoftwareServiceError(
                    error="Failed to check Kubernetes upgrade state: %s" % str(e))

            # Check if a software deploy is still in progress
            if is_deployment_in_progress():
                raise SoftwareServiceError(
                    error="Cannot delete system-deploy while a software "
                          "deploy is in progress.")

            # Deleting existing LVM snapshot
            manager = lvm_snapshot.LVMSnapshotManager()
            manager.delete_snapshots()

            # Deleting backup /etc/kubernetes/manifests.bkp, /etc/containerd/config.toml.bkp
            # and backup /opt/backups/k8s-control-plane
            msg_info += self._remove_backup_files(files_to_delete)

            self.db_api_instance.delete_system_deploy()

            # Set deployment state to completed so the 900.023 alarm can be cleared.
            self._move_releases_from_deploying_to_deployed()

            # Clear the 900.023 alarm immediately instead of waiting for
            # the next patch-alarm daemon polling cycle (60s)
            entity_instance_id = "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST,
                                            constants.CONTROLLER_FLOATING_HOSTNAME)
            self.fm_api.clear_fault(
                fm_constants.FM_ALARM_ID_USM_RELEASE_DEPLOY_IN_PROGRESS,
                entity_instance_id)

        except SoftwareServiceError:
            raise
        except Exception as e:
            msg = "Failed on deleting system-deploy"
            msg_error += msg + ".\n"
            LOG.exception("%s: %s", msg, str(e))

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def software_system_deploy_init_api(self, release_id: str, kube_version: str = "") -> dict:
        """
        Initialize a system deploy for the given release.
        :param release_id: release ID to deploy
        :param kube_version: optional target k8s version
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        LOG.info("System deploy init, release_id: %s, kube_version: %s" % (release_id, kube_version))

        try:
            # 1a. Must be SX
            if not is_simplex():
                msg_error = "'system-deploy init' is only supported on simplex systems"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 1b. No system_deploy in progress
            if is_system_deploy_in_progress():
                msg_error = "A system deploy is already in progress"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 1c. No deploy in progress
            if is_deployment_in_progress():
                msg_error = "A software deployment is already in progress"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 1d. No kube-upgrade in progress
            # Note(lvieira): deploy-precheck allows kube-upgrade in certain finished states,
            # but system-deploy init requires no kube-upgrade at all.
            if is_kube_upgrade_in_progress():
                msg_error = "A kubernetes upgrade is already in progress"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 1e. Validate kube_version format
            if kube_version and not re.match(r'^v?\d{1,2}\.\d{1,2}\.\d{1,2}$', kube_version):
                msg_error = "Invalid kube_version '%s': must match '[v]n.n.n'" % kube_version
                return dict(info=msg_info, warning=msg_warning, error=msg_error)
            if kube_version and not kube_version.startswith('v'):
                kube_version = 'v' + kube_version

            # 1f. Validate kube_version is available and upgradeable
            if kube_version:
                err = validate_kube_version_upgradeable(kube_version)
                if err:
                    msg_error = err
                    return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 1g. Block P&K upgrade to 26.03 - must use legacy upgrade method
            if "26.03" in release_id:
                msg_error = ("Upgrading to release '%s' using the P&K approach is not supported. "
                             "Please use the legacy upgrade method." % release_id)
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            release = self._release_basic_checks(release_id)

            # 1h. Only allowed for platform major releases upgrade
            # NOTE(lvieira) Remove this in the future to support combined P&K
            # for patches, but need to handle the in-service patch use-case
            if not utils.is_upgrade_deploy(SW_VERSION, release.sw_release):
                msg_error = ("System deploy is supported only for major release, "
                             "but '%s' to '%s' is not a major release upgrade"
                             % (SW_VERSION, release.sw_release))
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # 2. Run deploy precheck
            metapackages = self.release_collection.get_metapackages_id_by_product_id(release_id)
            precheck_script = utils.get_precheck_script(release.sw_release)
            if os.path.isfile(precheck_script):
                if self._should_run_precheck_prior_deploy_start(release.sw_release, False,
                                                                False, metapackages):
                    LOG.info("Executing software deploy precheck prior to system deploy init")
                    if precheck_result := self._precheck_before_start(
                        metapackages,
                        release.sw_release,
                        is_patch=False,
                        force=False,
                        snapshot=True,
                    ):
                        return precheck_result
                self._safe_remove_precheck_result_file(release.sw_release)
            else:
                LOG.warning("No precheck script for %s", release.id)

            # 3. Create system deploy with a unique deploy ID
            system_deploy_id = str(uuid.uuid4())
            self.db_api_instance.create_system_deploy(
                id=system_deploy_id, to_release=release.id, to_k8s_version=kube_version)
            msg = "Created system-deploy entity"
            msg_info += msg + "\n"
            LOG.info(msg)

            # 4. Create LVM snapshot
            manager = lvm_snapshot.LVMSnapshotManager()
            success = manager.create_snapshots(tag_id=system_deploy_id)
            if not success:
                msg_error = "Failed to create LVM snapshots"
                LOG.error(msg_error)
                return dict(info=msg_info, warning=msg_warning, error=msg_error)
            msg_info += "LVM snapshots created successfully\n"

            # 5. Backup /etc/kubernetes/manifests/
            manifests_src = constants.KUBERNETES_MANIFESTS_DIR
            manifests_bkp = constants.KUBERNETES_MANIFESTS_BKP
            if os.path.isdir(manifests_src):
                if os.path.exists(manifests_bkp):
                    shutil.rmtree(manifests_bkp)
                    LOG.info("Deleted existing %s", manifests_bkp)
                shutil.copytree(manifests_src, manifests_bkp)
                LOG.info("Backed up %s to %s", manifests_src, manifests_bkp)
                msg_info += "Backed up K8s manifest\n"
            else:
                msg = f"Kubernetes manifests directory {manifests_src} does not exist"
                msg_warning += msg + "\n"
                LOG.warning(msg)

            # 6. Backup /etc/containerd/config.toml
            containerd_cfg_src = constants.CONTAINERD_CONFIG_TOML
            containerd_cfg_bkp = constants.CONTAINERD_CONFIG_TOML_BKP
            if os.path.isfile(containerd_cfg_src):
                if os.path.exists(containerd_cfg_bkp):
                    os.remove(containerd_cfg_bkp)
                    LOG.info("Deleted existing %s", containerd_cfg_bkp)
                shutil.copy2(containerd_cfg_src, containerd_cfg_bkp)
                LOG.info("Backed up %s to %s", containerd_cfg_src, containerd_cfg_bkp)
                msg_info += "Backed up containerd config\n"
            else:
                msg = f"Containerd config {containerd_cfg_src} does not exist"
                msg_warning += msg + "\n"
                LOG.warning(msg)

            LOG.info("system-deploy init completed. Deploy ID: %s, "
                     "release: %s, k8s: %s" % (
                         system_deploy_id, release.id, kube_version))

        except SoftwareServiceError as e:
            msg_error += "%s\n" % str(e.error)
            msg = "Failed to init system-deploy"
            msg_error += msg + ".\n"
            LOG.exception("%s: %s", msg, str(e.error))
        except Exception as e:
            msg = "Failed to init system-deploy"
            msg_error += msg + ".\n"
            LOG.exception("%s: %s", msg, str(e))
            self.software_system_deploy_delete_api()

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _get_system_deploy(self):
        """
        Get system deploy entity
        :return: system deploy entity
        """
        return self.db_api_instance.get_system_deploy()

    def software_system_deploy_show_api(self):
        """
        Get system deploy state from database
        :return: current system deploy state
        """
        system_deploy = self._get_system_deploy()
        return system_deploy

    def _pud_intermediate_span(self, base_release):
        """Not-yet-deployed metapackages at or below the pre-upgrade-deploy base.

        The pre-upgrade-deploy branch is built on top of base_release, so its
        single commit already contains these releases' content. They may be
        co-deployed as state bookkeeping only: available -> deploying ->
        deployed, carrying the commit they were already built with.

        Combines the releases below the base (via _collect_span_metapackage_ids)
        with the base's own not-yet-deployed metapackages (the "and including
        the base" part, which that helper excludes).
        """
        span_ids = list(self._collect_span_metapackage_ids(base_release.id))
        for mp_id in self.release_collection.get_metapackages_id_by_product_id(
                base_release.id) or []:
            mp = self.release_collection.get_metapackage_release_by_id(mp_id)
            if mp is not None and mp.state != states.DEPLOYED:
                span_ids.append(mp_id)

        span = []
        for mp_id in span_ids:
            mp = self.release_collection.get_metapackage_release_by_id(mp_id)
            if mp is not None:
                span.append(mp)
        return span

    @threaded
    @no_reentry()
    def _build_uploaded_pud_branches(self):
        """Pre-build commits for pre-upgrade-deploy metapackages left in uploading.

        major-release-upload drops pre-upgrade-deploy metadata into the uploading
        dir without a commit. Build each product's branch on the running major's
        highest available release; the metapackages stay in uploading until the
        build attempt ends, then move to available. The branch is left in the
        feed for a later deploy/prestage to reuse; if the base is no longer
        current by then, it is rebuilt at deploy time.

        The pre-built branch is an optimization only: on any failure the
        metapackages still go to available without a commit, and deploy
        start/prestage builds the branch on the then-highest available release.
        Unlike a patch, whose commit is the release content, the PUD commit is
        derived from metapackages already on disk, so a failure (e.g. lack of
        disk space) is retryable without re-uploading the ISO. Every path must
        leave uploading: a metapackage stuck there blocks all further uploads.
        """
        uploading_pud = [mp for mp in
                         self.release_collection.iterate_metapackages_by_state(states.UPLOADING)
                         if mp.is_pre_upgrade_deploy_release]
        if not uploading_pud:
            return

        by_product = {}
        for mp in uploading_pud:
            by_product.setdefault(mp.product, []).append(mp)

        sim = None
        try:
            running_release = self.release_collection.running_release
            if running_release is None:
                raise SoftwareError("No running release to build pre-upgrade-deploy on")
            running_sw_version = running_release.sw_version
            feed_repo = (f"{constants.FEED_OSTREE_BASE_DIR}/rel-{running_sw_version}/"
                         f"{constants.OSTREE_REPO}")
            sim = SoftwareInventoryManager(running_sw_version)
            base_commit = sim.get_branch_commit(
                self._highest_available_product_release(running_sw_version).id)
        except Exception:
            LOG.exception("Cannot pre-build pre-upgrade-deploy branches; they will be "
                          "built on deploy start/prestage")
            sim = None

        for product_rel_id, mp_releases in by_product.items():
            if sim is not None:
                try:
                    self._build_pud_branch(sim, feed_repo, product_rel_id, mp_releases,
                                           base_commit, states.UPLOADING)
                    self.software_sync()
                    LOG.info(f"Pre-built pre-upgrade-deploy branch for {product_rel_id}")
                except Exception:
                    LOG.exception(f"Failed to pre-build pre-upgrade-deploy branch for "
                                  f"{product_rel_id}; it will be built on deploy "
                                  "start/prestage")
                    self._discard_partial_branch(
                        sim, utils.get_pud_branch_name(product_rel_id))
            # Available either way: a missing or stale branch is rebuilt at deploy time
            ReleaseState(release_ids=[mp.id for mp in mp_releases],
                         pre_upgrade_deploy=True).uploaded()
            LOG.info(f"Pre-upgrade-deploy metapackages for {product_rel_id} are available")
        reload_release_data()

    def _discard_partial_branch(self, sim, branch_name):
        """Best-effort removal of a branch left behind by a failed build.

        A failed build can leave the branch created at the bare base commit
        without its content. Left in place it would be mistaken for a valid
        branch (branch_exists() is true, so _ensure_release_branch does not
        rebuild it) and a retry could not recreate it (creating a ref that
        already exists fails). Only this ref is deleted, nothing is built on it.

        :param sim: SoftwareInventoryManager, or None if it was never created
        :param branch_name: the branch the failed build was creating
        """
        if sim is None:
            return
        try:
            if sim.branch_exists(branch_name):
                sim.delete_ref(branch_name)
                LOG.info(f"Removed partial branch {branch_name}")
        except Exception:
            LOG.exception(f"Failed to remove partial branch {branch_name}")

    def _build_pud_branch(self, sim, feed_repo, product_rel_id, mp_releases,
                          base_commit, metadata_state):
        """Build (or rebuild) a pre-upgrade-deploy branch on top of base_commit.

        Creates the branch in the feed, installs the metapackages onto it, and
        rewrites each metapackage's metadata so <base> and the single commit
        track this build. Does not deploy the branch; the caller decides whether
        to reset the feed to it. Returns the new branch commit.
        """
        branch_name = utils.get_pud_branch_name(product_rel_id)
        packages = [f"meta-{pkg.component}" for pkg in mp_releases]
        LOG.info(f"Building pre-upgrade-deploy branch {branch_name} "
                 f"from base {base_commit[:10]}")
        sim.delete_ref(branch_name)
        sim.create_branch(base_commit, branch_name)
        a_mp = mp_releases[0]
        apt_utils.run_install(feed_repo, a_mp.sw_version, product_rel_id,
                              packages, self.pre_bootstrap, branch=branch_name)

        new_commit = sim.get_branch_commit(branch_name)
        metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[metadata_state]
        # Overwrite to a single commit on the current base; keeps a rebuilt
        # branch's metadata correct without accumulating commits.
        for mp in mp_releases:
            md_file = Path(metadata_dir) / mp.metadata_filename
            self.update_ostree_commit_id(str(md_file), base_commit, new_commit)
        return new_commit

    def _highest_available_product_release(self, sw_version):
        """Highest available/deployed product release for a major version.

        Falls back to the running release when none is found, so a
        pre-upgrade-deploy always has a concrete base to build on.

        DEPLOYING and DEPLOYED_PARTIAL are accepted alongside AVAILABLE and
        DEPLOYED: a pre-upgrade-deploy may co-deploy the available releases
        below its base, moving them out of AVAILABLE, and this is called again
        from the install path after that transition. Without them the base would
        regress to the running release mid-deploy.
        """
        candidate_states = [states.AVAILABLE, states.DEPLOYED,
                            states.DEPLOYING, states.DEPLOYED_PARTIAL]
        highest = None
        for rel in self.release_collection.iterate_releases():
            if rel.sw_version != sw_version:
                continue
            if rel.state not in candidate_states:
                continue
            if highest is None or rel.version_obj > highest.version_obj:
                highest = rel
        return highest or self.release_collection.running_release

    def _get_target_component_versions(self, target_product_id):
        """Map each component to the version it runs at after rolling back to
        the target release (target + its requires closure; highest at/below
        the target wins).
        """
        component_versions = {}
        target_release = self.release_collection.get_product_release_by_id(target_product_id)
        if target_release is None:
            return component_versions

        kept_releases = target_release.get_all_dependencies()
        kept_releases.append(target_release)
        for rel in sorted(kept_releases):  # ascending version; higher overwrites
            for mp_id in rel.metapackages.keys():
                mp = self.release_collection.get_metapackage_release_by_id(mp_id)
                if mp is not None:
                    component_versions[mp.component] = mp.sw_release
        return component_versions

    def _removal_reboot_required(self, removed_span):
        """Whether removing a set of metapackages requires a reboot.

        On removal, reboot_required is driven by the change being undone (the
        removed span), not the target release we roll back to. The target's RR
        describes what it took to reach it originally, which is irrelevant to
        whether backing out the span needs a reboot.

        :param removed_span: metapackage releases being removed.
        :return: True if any removed metapackage is reboot-required.
        """
        return any(mp.reboot_required for mp in removed_span)

    def _get_metapackages_to_remove(self, release):
        """Metapackages to remove to roll the system back to the target release:
        the deployed metapackages of every release above the target (running +
        its requires closure - target closure).

        :param release: target release id to roll back to.
        """
        metapackage_releases = []

        # Running release plus its full requires closure. Not filtered by
        # DEPLOYED: the highest release may be deployed-partial, and filtering
        # would cut the traversal there and miss the releases below
        highest_release = self.release_collection.highest_release
        deployed_releases = highest_release.get_all_dependencies()
        deployed_releases.append(highest_release)
        # TODO(heitormatsui): what should happen if the dependency chain is broken?
        #  i.e. a release in the middle of the chain doesn't require any releases

        # The target and its requires closure stay deployed; only releases
        # strictly above the target are removed
        target_release = self.release_collection.get_product_release_by_id(release)
        keep = set()
        if target_release is not None:
            keep = {dep.id for dep in target_release.get_all_dependencies()}
            keep.add(target_release.id)

        # Only deployed metapackages are removed: a removed release may be
        # deployed-partial, and its available metapackages must not enter the
        # removal set. REMOVE_SELECTED is included so this stays idempotent when
        # deploy start re-resolves a selection made by a prior deploy select
        removable_states = (states.DEPLOYED, states.REMOVE_SELECTED)
        for dep in deployed_releases:
            if dep.id in keep:
                continue
            for mp_id in dep.metapackages.keys():
                mp = self.release_collection.get_metapackage_release_by_id(mp_id)
                if mp is not None and mp.state in removable_states:
                    metapackage_releases.append(mp_id)

        return metapackage_releases

    def _validate_releases_for_select(self, releases):
        """
        Validate if a release list is valid for deployment selection.

        :param releases: list of releases to be validated
        """
        # Remove duplicates
        releases = list(set(releases))

        LOG.info(f"Validating release list for select: {', '.join(releases)}")

        if not releases:
            raise ReleaseInvalidRequest("Release list must not be empty")

        # Resolve all inputs into metapackage releases
        metapackage_releases = []
        invalid_releases = []
        uploading_releases = []

        for release in releases:
            product_data = self.release_collection.get_product_release_by_id(release)
            if product_data:
                if product_data.state == states.UPLOADING:
                    uploading_releases.append(release)
                    continue
                product_mps = self.release_collection.get_metapackages_id_by_product_id(release)
                metapackage_releases.extend(product_mps)
            elif self.release_collection.get_metapackage_release_by_id(release):
                metapackage_releases.append(release)
            else:
                invalid_releases.append(release)

        if uploading_releases:
            raise ReleaseInvalidRequest(
                f"Software release {', '.join(uploading_releases)} is being uploaded, "
                f"please wait for it to be available before deploying.")

        if invalid_releases:
            raise ReleaseInvalidRequest(
                f"Releases not found: {', '.join(invalid_releases)}")

        if not metapackage_releases:
            raise ReleaseInvalidRequest("No metapackages resolved from the provided releases")

        # Validate metapackages belong to a single version
        metapackage_versions = set()
        for mp in metapackage_releases:
            mp_data = self.release_collection.get_metapackage_release_by_id(mp)
            if not mp_data:
                raise ReleaseInvalidRequest(f"Metapackage {mp} metadata is missing. "
                                            f"Re-upload the product release to fix.")
            metapackage_versions.add(mp_data.sw_release)

        # A selection may only target a single product release. Releases below
        # the target in the <requires> chain are deployed automatically as part
        # of the same deploy (the target ostree commit is built on top of them),
        # so they must not be selected explicitly. Only the target release may
        # be selected as a partial subset of its metapackages.
        if len(metapackage_versions) > 1:
            raise ReleaseInvalidRequest(
                f"A subset of metapackages can only be selected for a single "
                f"product release; required releases are deployed automatically. "
                f"Found metapackages from versions: "
                f"{', '.join(sorted(metapackage_versions))}")

        # Full product release or partial (individual metapackages)
        target_sw_release = metapackage_versions.pop()
        target_product_id = self.release_collection.get_release_id_by_sw_release(target_sw_release)
        target_release = self.release_collection.get_release_by_id(target_product_id)
        product_mps = target_release.metapackages.keys()
        is_full_product = all(mp in metapackage_releases for mp in product_mps)

        # Validate deployability (only for partial selections)
        if not is_full_product:
            undeployable = [mp for mp in metapackage_releases
                            if not self.release_collection.get_metapackage_release_by_id(
                                mp).deployable]
            if undeployable:
                raise ReleaseInvalidRequest(
                    f"Metapackages {', '.join(sorted(undeployable))} "
                    "can be deployed only by selecting its product release")

        # Determine apply or remove operation
        apply = True
        highest_release = self.release_collection.highest_release
        if (highest_release == target_release and
                highest_release.state == states.DEPLOYED):
            raise ReleaseInvalidRequest(
                f"Cannot deploy the current running release: {highest_release.id}")

        if target_release < highest_release:
            apply = False
            if not is_full_product:
                raise ReleaseInvalidRequest(
                    f"Cannot remove metapackages {', '.join(metapackage_releases)} "
                    "individually, removing a release is only supported by selecting "
                    "a previous product release in deployed state")
            metapackage_releases = self._get_metapackages_to_remove(target_release.id)

        LOG.info(
            f"Metapackage release list validated successfully: {', '.join(metapackage_releases)}")
        # target_product_id identifies the target release for both apply and
        # remove. For remove, metapackage_releases is the removed span (target
        # excluded), so the caller needs target_product_id to key the operation
        # (ostree reset / deploy record) on the target release.
        return metapackage_releases, apply, target_product_id

    # TODO(heitormatsui): add support for the pre-upgrade-deploy parameter for
    #  the upgrade scenario using product releases containing metapackages
    def _deploy_select(self, **kwargs):
        """
        Select metapackages to be deployed
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        releases = list(set(kwargs.get("releases", [])))  # Remove duplicates

        # Block select operations if deployment is in progress
        if is_deployment_in_progress():
            msg = "Select is blocked when a deployment is in progress"
            LOG.error(msg)
            msg_error += msg + "\n"
            return None, dict(info=msg_info, warning=msg_warning, error=msg_error), None

        if not releases:
            msg = "No releases were passed for select, unable to proceed"
            LOG.error(msg)
            msg_error += msg + "\n"
            return None, dict(info=msg_info, warning=msg_warning, error=msg_error), None
        else:
            # Validate provided releases
            try:
                metapackage_releases, apply, target_product_id = \
                    self._validate_releases_for_select(releases)
            except ReleaseInvalidRequest as e:
                LOG.error(f"Error validating releases for select: {str(e)}")
                msg_error += f"{str(e)}\n"
                return None, dict(info=msg_info, warning=msg_warning, error=msg_error), None

        # Get selected metapackages and determine which ones need unselect
        selected_metapackages = self.release_collection.iterate_metapackages_by_state(
            states.COMPONENT_SELECTED_STATES)
        unselect_metapackages = [mp.id for mp in selected_metapackages if mp.id not in metapackage_releases]

        # Unselect previously selected metapackages
        if unselect_metapackages:
            _, unselect_dict = self._deploy_unselect(**{"releases": unselect_metapackages})
            msg_info += unselect_dict.get("info")
            msg_warning += unselect_dict.get("warning")
            msg_error += unselect_dict.get("error")

        # Select metapackages
        for mp in metapackage_releases:
            mp_data = self.release_collection.get_metapackage_release_by_id(mp)
            rel_state = ReleaseState(release_ids=[mp])
            actions = {
                (states.AVAILABLE, True): rel_state.deploy_selected,
                (states.DEPLOYED, False): rel_state.remove_selected,
            }
            try:
                actions[(mp_data.state, apply)]()
            except KeyError:
                if mp_data.state in states.COMPONENT_SELECTED_STATES:
                    msg = f"Metapackage {mp} is already selected"
                    LOG.info(msg)
                    msg_info += msg + "\n"
                else:
                    msg = f"Metapackage {mp} is not in a valid state for select"
                    LOG.info(msg)
                    msg_info += msg + "\n"
            except FileSystemError as e:
                msg = f"General failure while selecting the metapackages: {str(e)}"
                LOG.error(msg)
                msg_error += msg + "\n"
            else:
                msg = f"Selected {mp} metapackage for deployment"
                LOG.info(msg)
                msg_info += msg + "\n"

        return (metapackage_releases,
                dict(info=msg_info, warning=msg_warning, error=msg_error),
                target_product_id)

    def software_deploy_select_api(self, **kwargs):
        pre_upgrade_deploy = kwargs.pop("pre_upgrade_deploy", False)
        if pre_upgrade_deploy:
            remove = kwargs.pop("remove", False)
            result = self._pre_upgrade_deploy_select(remove=remove, **kwargs)
        else:
            _, result, _ = self._deploy_select(**kwargs)
        return result

    def _validate_releases_for_unselect(self, releases):
        """
        Validate if a release list is valid for deployment unselection.

        :param releases: list of releases to be validated
        """
        releases = list(set(releases))
        LOG.info(f"Validating release list for unselect: {', '.join(releases)}")

        # Resolve all inputs into metapackages
        metapackage_releases = []
        invalid_releases = []

        for release in releases:
            rel_data = self.release_collection.get_release_by_id(release)
            if rel_data is None:
                invalid_releases.append(release)
            elif rel_data.is_product_release:
                product_mps = self.release_collection.get_metapackages_id_by_product_id(release)
                metapackage_releases.extend(product_mps)
            elif rel_data.is_metapackage_release:
                metapackage_releases.append(release)

        if invalid_releases:
            raise ReleaseInvalidRequest(f"Releases not found: {', '.join(invalid_releases)}")

        # Collect metadata and determine which product releases are fully covered
        metapackage_versions = set()
        mp_data_map = {}
        for mp in metapackage_releases:
            mp_data = self.release_collection.get_metapackage_release_by_id(mp)
            mp_data_map[mp] = mp_data  # Cache metapackage metadata
            metapackage_versions.add(mp_data.sw_release)

        full_products = set()
        for mpv in metapackage_versions:
            product_id = self.release_collection.get_release_id_by_sw_release(mpv)
            product_mps = self.release_collection.get_metapackages_id_by_product_id(product_id)
            if all(mp in metapackage_releases for mp in product_mps):
                full_products.add(product_id)

        # Validate deployability
        undeployable = [mp for mp, data in mp_data_map.items()
                        if not data.deployable and data.product not in full_products]

        if undeployable:
            raise ReleaseInvalidRequest(
                f"Metapackages {', '.join(sorted(undeployable))} can be unselected "
                f"only by unselecting all metapackages from its product release, the "
                f"product release directly or with --all")

        LOG.info(
            f"Metapackage release list validated successfully: {', '.join(metapackage_releases)}")
        return metapackage_releases

    def _deploy_unselect(self, **kwargs):
        """
        Unselect metapackages to be deployed
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        releases = list(set(kwargs.get("releases", [])))  # Remove duplicates
        unselect_all = kwargs.get("unselect_all")

        # Block unselect operations if deployment is in progress
        if is_deployment_in_progress():
            msg = "Unselect is blocked when a deployment is in progress"
            LOG.error(msg)
            msg_error += msg + "\n"
            return None, dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Get metapackages to unselect
        if unselect_all:
            metapackage_releases = []
            for mp_data in self.release_collection.iterate_metapackages_by_state(states.COMPONENT_SELECTED_STATES):
                metapackage_releases.append(mp_data.id)
        else:
            # Validate the provided releases
            try:
                metapackage_releases = self._validate_releases_for_unselect(releases)
            except ReleaseInvalidRequest as e:
                LOG.error(f"Error validating releases for unselect: {str(e)}")
                msg_error += f"{str(e)}\n"
                return None, dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Unselect metapackages
        for mp in metapackage_releases:
            mp_data = self.release_collection.get_metapackage_release_by_id(mp)
            rel_state = ReleaseState(release_ids=[mp])
            actions = {
                states.DEPLOY_SELECTED: rel_state.deploy_unselected,
                states.REMOVE_SELECTED: rel_state.remove_unselected,
            }
            try:
                actions[mp_data.state]()
            except KeyError:
                msg = f"Metapackage {mp} is not selected"
                LOG.info(msg)
                msg_info += msg + "\n"
            except FileSystemError as e:
                msg = f"General failure while unselecting the metapackages: {str(e)}"
                LOG.error(msg)
                msg_error += msg + "\n"
            else:
                msg = f"Unselected metapackage {mp} for deployment"
                LOG.info(msg)
                msg_info += msg + "\n"

        return metapackage_releases, dict(info=msg_info, warning=msg_warning, error=msg_error)

    def software_deploy_unselect_api(self, **kwargs):
        pre_upgrade_deploy = kwargs.pop("pre_upgrade_deploy", False)
        if pre_upgrade_deploy:
            result = self._pre_upgrade_deploy_unselect(**kwargs)
        else:
            _, result = self._deploy_unselect(**kwargs)
        return result

    def _pre_upgrade_deploy_select(self, remove=False, **kwargs):
        """
        Select pre-upgrade-deploy metapackages from a product release.
        Pre-upgrade-deploy metapackages are always selected as a full group.

        :param remove: if True, select for removal (deployed -> remove-selected)
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        releases = list(set(kwargs.get("releases", [])))

        if not releases:
            msg = "No releases were passed for pre-upgrade-deploy select"
            LOG.error(msg)
            msg_error += msg + "\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Resolve product release to pre-upgrade-deploy metapackages
        pre_upgrade_deploy_ids = []
        for release in releases:
            product = self.release_collection.get_product_release_by_id(release)
            if product:
                pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(release)
                if pud_ids:
                    pre_upgrade_deploy_ids.extend(pud_ids)
                else:
                    msg = f"Product release {release} has no pre-upgrade-deploy metapackages"
                    LOG.error(msg)
                    msg_error += msg + "\n"
                    return dict(info=msg_info, warning=msg_warning, error=msg_error)
            else:
                msg = (f"Release {release} is not a full product release deployment."
                       "Pre-upgrade-deploy select requires a product release")
                LOG.error(msg)
                msg_error += msg + "\n"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Select pre-upgrade-deploy metapackages
        for mp_id in pre_upgrade_deploy_ids:
            mp_data = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
            if mp_data is None:
                msg = f"Pre-upgrade-deploy metapackage {mp_id} not found"
                LOG.error(msg)
                msg_error += msg + "\n"
                continue

            try:
                if remove:
                    if mp_data.state == states.DEPLOYED:
                        mp_data.update_state(states.REMOVE_SELECTED)
                    elif mp_data.state == states.REMOVE_SELECTED:
                        msg = f"Pre-upgrade-deploy metapackage {mp_id} is already selected for removal"
                        LOG.info(msg)
                        msg_info += msg + "\n"
                        continue
                    else:
                        msg = (f"Pre-upgrade-deploy metapackage {mp_id} is not in a valid "
                               f"state for removal (current state: {mp_data.state})")
                        LOG.error(msg)
                        msg_error += msg + "\n"
                        continue
                else:
                    if mp_data.state == states.AVAILABLE:
                        mp_data.update_state(states.DEPLOY_SELECTED)
                    elif mp_data.state in states.COMPONENT_SELECTED_STATES:
                        msg = f"Pre-upgrade-deploy metapackage {mp_id} is already selected"
                        LOG.info(msg)
                        msg_info += msg + "\n"
                        continue
                    else:
                        msg = (f"Pre-upgrade-deploy metapackage {mp_id} is not in a valid "
                               f"state for select (current state: {mp_data.state})")
                        LOG.info(msg)
                        msg_info += msg + "\n"
                        continue
            except FileSystemError as e:
                msg = f"Failure selecting pre-upgrade-deploy metapackage {mp_id}: {str(e)}"
                LOG.error(msg)
                msg_error += msg + "\n"
                continue

            msg = f"Selected pre-upgrade-deploy metapackage {mp_id} for deployment"
            LOG.info(msg)
            msg_info += msg + "\n"

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _pre_upgrade_deploy_unselect(self, **kwargs):
        """
        Unselect pre-upgrade-deploy metapackages from a product release.
        Pre-upgrade-deploy metapackages are always unselected as a full group.
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        releases = list(set(kwargs.get("releases", [])))
        unselect_all = kwargs.get("unselect_all", False)

        # Get pre-upgrade-deploy metapackages to unselect
        pre_upgrade_deploy_ids = []
        if unselect_all:
            for mp in self.release_collection.iterate_metapackages_by_state(
                    states.COMPONENT_SELECTED_STATES):
                if mp.is_pre_upgrade_deploy_release:
                    pre_upgrade_deploy_ids.append(mp.id)
        elif not releases:
            msg = "No releases were passed for pre-upgrade-deploy unselect"
            LOG.error(msg)
            msg_error += msg + "\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)
        else:
            # Resolve product release to pre-upgrade-deploy metapackages
            for release in releases:
                product = self.release_collection.get_product_release_by_id(release)
                if product:
                    pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(release)
                    if pud_ids:
                        pre_upgrade_deploy_ids.extend(pud_ids)
                    else:
                        msg = f"Product release {release} has no pre-upgrade-deploy metapackages"
                        LOG.error(msg)
                        msg_error += msg + "\n"
                        return dict(info=msg_info, warning=msg_warning, error=msg_error)
                else:
                    msg = (f"Release {release} is not a product release. "
                           "Pre-upgrade-deploy unselect requires a product release")
                    LOG.error(msg)
                    msg_error += msg + "\n"
                    return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Unselect pre-upgrade-deploy metapackages
        for mp_id in pre_upgrade_deploy_ids:
            mp_data = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
            if mp_data is None:
                msg = f"Pre-upgrade-deploy metapackage {mp_id} not found"
                LOG.error(msg)
                msg_error += msg + "\n"
                continue

            target_state = {
                states.DEPLOY_SELECTED: states.AVAILABLE,
                states.REMOVE_SELECTED: states.DEPLOYED,
            }
            try:
                new_state = target_state[mp_data.state]
                mp_data.update_state(new_state)
            except KeyError:
                msg = (f"Pre-upgrade-deploy metapackage {mp_id} is not selected "
                       f"(current state: {mp_data.state})")
                LOG.info(msg)
                msg_info += msg + "\n"
            except FileSystemError as e:
                msg = f"Failure unselecting pre-upgrade-deploy metapackage {mp_id}: {str(e)}"
                LOG.error(msg)
                msg_error += msg + "\n"
            else:
                msg = f"Unselected pre-upgrade-deploy metapackage {mp_id}"
                LOG.info(msg)
                msg_info += msg + "\n"

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _software_pre_upgrade_deploy_precheck_api(self, **kwargs):
        """
        Run deploy precheck for pre-upgrade-deploy metapackages.
        The precheck scripts are located at:
        /opt/software/releases/<sw-release>/pre-upgrade-deploy/<metapackage>/support-scripts/deploy-precheck
        """
        msg_info = ""
        msg_error = ""
        msg_warning = ""
        msg_additional_data = {}

        releases = list(set(kwargs.pop("releases", [])))
        force = kwargs.pop("force", None) is not None
        kwargs.pop("region_name", None)
        kwargs.pop("options", None)

        if not releases:
            msg = "No releases were passed for pre-upgrade-deploy precheck"
            msg_error += msg
            LOG.error(msg)
            return dict(info=msg_info, error=msg_error, warning=msg_warning,
                        additional_data=msg_additional_data)

        # Resolve product release to pre-upgrade-deploy metapackages
        pre_upgrade_deploy_releases = []
        for release in releases:
            product = self.release_collection.get_product_release_by_id(release)
            if not product:
                msg = (f"Release {release} is not a product release. "
                       "Pre-upgrade-deploy precheck requires a product release")
                msg_error += msg
                LOG.error(msg)
                return dict(info=msg_info, error=msg_error, warning=msg_warning,
                            additional_data=msg_additional_data)

            pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(release)
            if not pud_ids:
                msg = f"Product release {release} has no pre-upgrade-deploy metapackages"
                msg_error += msg
                LOG.error(msg)
                return dict(info=msg_info, error=msg_error, warning=msg_warning,
                            additional_data=msg_additional_data)

            for mp_id in pud_ids:
                mp_data = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
                if mp_data:
                    pre_upgrade_deploy_releases.append(mp_data)

        # Select the pre-upgrade-deploy metapackages before precheck
        select_result = self._pre_upgrade_deploy_select(
            releases=releases)
        if select_result.get("error"):
            return dict(info=msg_info, error=select_result["error"],
                        warning=msg_warning, additional_data=msg_additional_data)

        # Run precheck for each pre-upgrade-deploy metapackage
        healthy_releases = []
        unhealthy_releases = []

        for release in pre_upgrade_deploy_releases:
            release_id = release.id
            release_name = release.component
            release_version = release.sw_release

            # Build precheck script path using metapackage_dir which includes
            # the pre-upgrade-deploy subdirectory
            precheck_script = os.path.join(release.metapackage_dir,
                                           constants.SUPPORT_SCRIPTS_DIR,
                                           constants.DEPLOY_PRECHECK_SCRIPT)

            LOG.info(f"Running precheck for pre-upgrade-deploy metapackage {release_id}")
            ret = self._deploy_precheck(release_version, release_name,
                                        force, None, True,
                                        precheck_script_override=precheck_script,
                                        **kwargs)
            if ret:
                if ret.get(constants.SYSTEM_HEALTHY) is None:
                    msg = ("Failed to perform deploy precheck. Internal error "
                           "has occurred.\n" + ret.get('error', ''))
                    msg_error += f"{release_id}:\n{msg}\n"
                    ret[constants.SYSTEM_HEALTHY] = False
                    unhealthy_releases.append(release_id)
                elif not ret.get(constants.SYSTEM_HEALTHY):
                    msg = ("The following issues have been detected, which "
                           "prevents deploying the release.\n" + ret.get('info', ''))
                    msg_error += f"{release_id}:\n{msg}\n"
                    ret[constants.SYSTEM_HEALTHY] = False
                    unhealthy_releases.append(release_id)
                else:
                    healthy_releases.append(release_id)

            msg_info += f"{release_id}:\n{ret.get('info', '')}\n"
            msg_additional_data.update({release_id: ret})

        if not unhealthy_releases:
            msg = ("The following pre-upgrade-deploy release(s) passed precheck:\n"
                   + ", ".join(healthy_releases))
            LOG.info(msg)
            msg_info += msg
        else:
            msg = ("The following pre-upgrade-deploy release(s) are unhealthy:\n"
                   + ", ".join(unhealthy_releases))
            LOG.error(msg)
            msg_error += msg

        # Get additional information before returning
        release_version = next(iter({rel.sw_release for rel in pre_upgrade_deploy_releases}), None)
        product_id = self.release_collection.get_release_id_by_sw_release(release_version)
        product_release = self.release_collection.get_release_by_id(product_id)
        release_info = self._get_release_additional_info(product_release)

        return dict(info=msg_info, error=msg_error, warning=msg_warning, **release_info,
                    additional_data=msg_additional_data)

    def _software_pre_upgrade_deploy_start_api(self, releases, force, **kwargs):
        """
        Start the deployment or removal of pre-upgrade-deploy metapackages.
        For apply: installs into the from-release (current running) feed.
        For remove: resets the from-release feed to the base commit.

        :param releases: list containing the product release ID
        :param force: ignore non-critical alarms
        :param kwargs: optional additional parameters (remove=True for removal)
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""
        remove = kwargs.pop("remove", False)

        if not releases:
            # Check for previously selected pre-upgrade-deploy metapackages
            selected = [mp for mp in
                        self.release_collection.iterate_metapackages_by_state(
                            states.COMPONENT_SELECTED_STATES)
                        if mp.is_pre_upgrade_deploy_release]
            if not selected:
                msg = ("No releases were passed and no pre-upgrade-deploy "
                       "metapackages are selected")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # Detect if this is a removal based on the selected state
            if selected[0].state == states.REMOVE_SELECTED:
                remove = True

            # Resolve the product release from the selected metapackages
            product_id = selected[0].product
            releases = [product_id]
            msg = (f"Pre-upgrade-deploy metapackages previously selected for "
                   f"{'removal' if remove else 'deployment'} from {product_id}\n")
            LOG.info(msg)
            msg_info += msg

        # Resolve product release to pre-upgrade-deploy metapackages
        pre_upgrade_deploy_ids = []
        for release in releases:
            product = self.release_collection.get_product_release_by_id(release)
            if not product:
                msg = (f"Release {release} is not a product release. "
                       "Pre-upgrade-deploy start requires a product release")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            if product.has_missing_metapackages:
                msg = (f"Product release {release} has missing metapackage metadata: "
                       f"{', '.join(product.missing_metapackages)}. "
                       f"Re-upload the product release to fix.")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(release)
            if not pud_ids:
                msg = f"Product release {release} has no pre-upgrade-deploy metapackages"
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)
            pre_upgrade_deploy_ids.extend(pud_ids)

        # Select pre-upgrade-deploy metapackages (deploy-selected or remove-selected)
        select_result = self._pre_upgrade_deploy_select(remove=remove, releases=releases)
        if select_result.get("error"):
            msg_error += select_result["error"]
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Run precheck for each pre-upgrade-deploy metapackage before starting
        for mp_id in pre_upgrade_deploy_ids:
            mp_release = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
            if not mp_release:
                continue
            LOG.info(f"Running precheck for pre-upgrade-deploy metapackage {mp_id}")
            precheck_script = os.path.join(mp_release.metapackage_dir,
                                           constants.SUPPORT_SCRIPTS_DIR,
                                           constants.DEPLOY_PRECHECK_SCRIPT)
            ret = self._deploy_precheck(mp_release.sw_release, mp_release.component,
                                        force, None, True,
                                        precheck_script_override=precheck_script)
            if ret and not ret.get(constants.SYSTEM_HEALTHY, True):
                msg = (f"Pre-upgrade-deploy precheck failed for {mp_id}:\n"
                       f"{ret.get('error', ret.get('info', ''))}")
                LOG.error(msg)
                msg_error += msg + "\n"
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Build MetapackageDeploymentSet from pre-upgrade-deploy metapackages
        mp_data = []
        for mp_id in pre_upgrade_deploy_ids:
            mp_release = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
            if mp_release:
                mp_data.append(mp_release)

        try:
            mp_deploy_set = MetapackageDeploymentSet(mp_data)
        except ReleaseInvalidData as e:
            msg = str(e)
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Pre-upgrade-deploy operates on the from-release (current running) feed
        running_release = self.release_collection.running_release
        deploy_sw_version = running_release.sw_version
        feed_repo = f"{constants.FEED_OSTREE_BASE_DIR}/rel-{deploy_sw_version}/ostree_repo"
        reboot_required = mp_deploy_set.reboot_required

        # Set deploy state and start the deployment
        hostname = None
        if self.pre_bootstrap:
            hostname = constants.PREBOOTSTRAP_HOSTNAME
        elif self.install_local:
            hostname = socket.gethostname()

        if remove:
            # Remove: reset ostree to base commit, transition to removing
            msg = f"Deploy start remove operation for pre-upgrade-deploy: {mp_deploy_set}"
            LOG.info(msg)
            audit_log_info(msg)

            # Transition to removing state
            for mp in mp_deploy_set.metapackages:
                mp.update_state(states.REMOVING)
            self.software_sync()

            # Get base commit from metadata (the commit before pre-upgrade-deploy was applied)
            base_commit_id = list(mp_deploy_set.base_commit_id)

            # Get metapackage deploy state for deploy entity
            metapackage_deploy_state = self._get_highest_deployed(
                mp_deploy_set.metapackages, apply=False)

            collect_current_load_for_hosts(deploy_sw_version, hostname=hostname)
            create_deploy_hosts(hostname=hostname)
            deploy_state = DeployState.get_instance()
            deploy_state.start(mp_deploy_set.sw_release, running_release, feed_repo,
                               base_commit_id, reboot_required, metapackage_deploy_state,
                               pre_upgrade_deploy=True, **kwargs)

            try:
                # Get base commit from metadata
                base_commit = next(iter(mp_deploy_set.base_commit_id), None)
                if not base_commit:
                    raise SoftwareError("Could not find base commit for pre-upgrade-deploy removal")

                # Reset starlingx to base commit
                ostree_utils.reset_ostree_repo_head(base_commit, feed_repo)
                LOG.info(f"Reset ostree feed {feed_repo} to base commit {base_commit}")

                # Keep the branch and its metadata commit so a later re-apply of
                # the same metapackage set reuses them instead of rebuilding. The
                # feed reset above is what takes the pre-upgrade-deploy off the
                # running system.
                product_id = mp_deploy_set.product
                branch_name = utils.get_pud_branch_name(product_id)
                LOG.info(f"Keeping pre-upgrade-deploy branch {branch_name} for reuse")

                # Update feed summary
                ostree_utils.update_repo_summary_file(feed_repo)

                # Move deploy state to start-done
                latest_feed_commit = ostree_utils.get_feed_latest_commit(deploy_sw_version)
                deploy_state = DeployState.get_instance()
                deploy_state.start_done(latest_feed_commit)

                self.send_latest_feed_commit_to_agent(latest_feed_commit)
                self.software_sync()

                msg_info += (f"Pre-upgrade-deploy removal for {mp_deploy_set} completed "
                             "deploy-start. Await for states: "
                             "[deploy-start-done | deploy-start-failed] "
                             "in 'software deploy show'\n")
            except Exception as e:
                msg = f"Pre-upgrade-deploy removal failed: {str(e)}"
                LOG.exception(msg)
                audit_log_info(msg)
                msg_error += msg + "\n"

                deploy_state = DeployState.get_instance()
                deploy_state.start_failed()
        else:
            # Apply: install pre-upgrade-deploy into the running release feed
            msg = f"Deploy start apply operation for pre-upgrade-deploy: {mp_deploy_set}"
            LOG.info(msg)
            audit_log_info(msg)

            commit_id = mp_deploy_set.commit_id

            # The branch is built on top of the highest available release, so its
            # commit already contains any available release at or below that
            # base. Co-deploy those (state bookkeeping only; the ostree commit
            # and metadata are already in place) alongside the metapackages.
            base_release = self._highest_available_product_release(deploy_sw_version)
            span_metapackages = self._pud_intermediate_span(base_release)

            # Transition to deploying state
            for mp in list(mp_deploy_set.metapackages) + span_metapackages:
                mp.update_state(states.DEPLOYING)
            self.software_sync()

            # Get metapackage deploy state for deploy entity
            metapackage_deploy_state = self._get_highest_deployed(
                list(mp_deploy_set.metapackages) + span_metapackages, apply=True)

            collect_current_load_for_hosts(deploy_sw_version, hostname=hostname)
            create_deploy_hosts(hostname=hostname)
            deploy_state = DeployState.get_instance()
            deploy_state.start(running_release, mp_deploy_set.sw_release, feed_repo,
                               commit_id, reboot_required, metapackage_deploy_state,
                               pre_upgrade_deploy=True, **kwargs)

            # Start applying the releases (patch mode, not upgrade)
            self.install_releases_thread(mp_deploy_set, feed_repo, False, **kwargs)

            msg_info += (f"Pre-upgrade-deploy metapackages {mp_deploy_set} are now starting, "
                         "await for the states: [deploy-start-done | deploy-start-failed] "
                         "in 'software deploy show'\n")

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _validate_parameters_for_prestage(self, release, metapackage_overrides: list,
                                          pre_upgrade_deploy: bool, restore: bool):
        """
        Validate parameters passed for deploy prestage.
        """
        metapackage_overrides = list(set(metapackage_overrides))  # Avoid repeated metapackages
        LOG.info(f"Validating deploy prestage parameters (release: {release}, "
                 f"metapackage_overrides:{metapackage_overrides}, "
                 f"pre_upgrade_deploy:{pre_upgrade_deploy}, "
                 f"restore:{restore})")

        # Must be running on a subcloud
        if not is_subcloud():
            raise Exception("Deploy prestage is only allowed on subclouds")

        # Mutually exclusive parameters
        prestage_param_set = sum(bool(param) for param in
                                 (pre_upgrade_deploy, metapackage_overrides, restore))
        if prestage_param_set > 1:
            raise Exception("--pre-upgrade-deploy, --metapackage-overrides and --restore "
                            "parameters cannot be used together")

        # At least one of pre-upgrade-deploy, restore or metapackage-overrides must be specified
        if not pre_upgrade_deploy and not metapackage_overrides and not restore:
            raise Exception("At least one of --pre-upgrade-deploy, --metapackage-overrides "
                            "or --restore must be specified for deploy prestage")

        # Release parameter is mandatory
        if not release:
            raise Exception("A product release ID is required for deploy prestage")

        # Release must be a valid product release
        product_release = self.release_collection.get_product_release_by_id(release)
        if not product_release:
            raise Exception(f"Release {release} is not a valid product release. "
                            "Deploy prestage requires a product release")

        # Release must be in available state
        if product_release.state not in [states.AVAILABLE, states.DEPLOYED]:
            raise Exception(f"Release {release} is not in a valid state (available or deployed)")

        running_release = self.release_collection.running_release
        metapackage_data = []
        mp_product_id = None
        # If restore is true, skip the version/metapackage validation below and
        # return the running_release to continue the restore operation. Restore
        # deletes every custom branch for the release, so it must only run while
        # nothing deployed depends on those branches:
        #   - The release itself must still be 'available'. A 'deployed' or
        #     'deployed-partial' product holds its deployed commit on a custom
        #     branch (the full set, or a partial <release>-<hash> set), which
        #     restore would delete.
        #   - No pre-upgrade-deploy metapackage may be deployed. A deployed PUD
        #     leaves the product in 'available' state, so the state check alone
        #     misses it, yet its commit lives on the <release>-pud branch that
        #     restore would delete.
        if restore:
            if product_release.state != states.AVAILABLE:
                raise Exception(
                    f"Release {release} is in '{product_release.state}' state; "
                    "deploy prestage --restore is only allowed when the release "
                    "is in 'available' state")
            if product_release.has_pre_upgrade_deploy_deployed:
                raise Exception(
                    f"Release {release} has deployed pre-upgrade-deploy "
                    "metapackages; deploy prestage --restore is not allowed while "
                    "pre-upgrade-deploy is deployed")
        else:
            # Pre-upgrade-deploy and metapackage-overrides
            # Prestage release version must be greater than current running version
            # Compare at full patch level (MM.mm.pp) to cover both patch and major upgrades
            running_sw_release = running_release.sw_release
            product_release_sw_release = product_release.sw_release
            running_ver = version.parse(running_sw_release)
            product_ver = version.parse(product_release_sw_release)

            if product_ver < running_ver:
                raise Exception(f"Product release {release} (version {product_release_sw_release}) "
                                f"must be greater than or equal to the running version "
                                f"({running_sw_release})")

            if pre_upgrade_deploy:
                LOG.info("Validating deploy prestage parameters for --pre-upgrade-deploy")
                # The product being prestaged is the target release itself
                mp_product_id = release
                # Release skip is allowed when pre_upgrade_deploy parameter is specified
                # Use pre-upgrade-deploy metapackages from the product release
                pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(release)
                if not pud_ids:
                    msg = f"Product release {release} has no pre-upgrade-deploy metapackages"
                    raise Exception(msg)

                for mp_id in pud_ids:
                    mp_release = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
                    if mp_release:
                        metapackage_data.append(mp_release)
                    else:
                        msg = f"Pre-upgrade-deploy metapackage {mp_id} not found"
                        raise Exception(msg)
            else:
                # Resolve each override and validate all belong to the same product release,
                # are in available state and are deployable=True
                mp_sw_releases = set()
                for mp_id in metapackage_overrides:
                    mp_release = self.release_collection.get_metapackage_release_by_id(mp_id)
                    if not mp_release:
                        raise Exception(f"Metapackage {mp_id} not found")
                    if mp_release.state != states.AVAILABLE:
                        raise Exception(f"Metapackage {mp_id} is not in available state")
                    # A non-deployable metapackage can only be deployed as part
                    # of its full product release, so it cannot be prestaged as
                    # an individual override (a partial operation)
                    if not mp_release.deployable:
                        raise Exception(f"Metapackage {mp_id} can't be prestaged, since it "
                                        "can be deployed only by selecting its product release")
                    metapackage_data.append(mp_release)
                    mp_sw_releases.add(mp_release.sw_release)

                # All metapackages must belong to the same product release
                if len(mp_sw_releases) > 1:
                    msg = ("All metapackage overrides must belong to the same product release, "
                           f"but found versions: {', '.join(sorted(mp_sw_releases))}")
                    raise Exception(msg)

                # Metapackage overrides are only valid for patches.
                # 1. Same major.minor (MM.mm) as the product_release
                # 2. Patch level (.pp) must be greater than product_release's patch level
                mp_product_sw_release = next(iter(mp_sw_releases))
                mp_product_id = self.release_collection.get_release_id_by_sw_release(mp_product_sw_release)
                mp_product = self.release_collection.get_product_release_by_id(mp_product_id)
                if not mp_product:
                    raise Exception(f"Product release for version {mp_product_sw_release} not found")

                # Validate that the overrides do not match the entire product release's
                # metapackage list. If so, deploy start should be used instead.
                product_mp_ids = set(mp_product.metapackages.keys())
                override_mp_ids = set(metapackage_overrides)
                if override_mp_ids == product_mp_ids:
                    raise Exception(
                        "The metapackage overrides match the entire metapackage list of "
                        "the product release. Use 'software deploy start' instead "
                        "of prestage with --metapackage-overrides")

                mp_ver = version.parse(mp_product.sw_release)
                if (mp_ver.major != product_ver.major
                        or mp_ver.minor != product_ver.minor):
                    raise Exception(
                        f"Metapackage overrides (version {mp_product_sw_release}) must have the "
                        f"same major.minor as the product release {release} "
                        f"(version {product_release_sw_release})")
                if mp_ver.micro <= product_ver.micro:
                    raise Exception(
                        f"Metapackage overrides (version {mp_product_sw_release}) must have a "
                        f"patch level greater than the product release {release} "
                        f"(version {product_release_sw_release})")

                # Validate if the product release requirements are met
                if mp_product.requires_release_ids:
                    missing_prereqs = []
                    for req_id in mp_product.requires_release_ids:
                        # If the requirement is the product_release parameter, it's satisfied
                        # regardless of state
                        if req_id == release:
                            continue
                        # Otherwise it must be deployed in the current running release
                        req_release = self.release_collection.get_release_by_id(req_id)
                        if not req_release or req_release.state != states.DEPLOYED:
                            missing_prereqs.append(req_id)
                    if missing_prereqs:
                        raise Exception(
                            f"Product release {mp_product_id} has unmet prerequisites: "
                            f"{', '.join(missing_prereqs)}. Required releases must be "
                            f"deployed or be the product release being prestaged")
                    LOG.info("All product release requirements are met")

            if not metapackage_data:
                raise Exception("No metapackages resolved for prestage operation")

        LOG.info("Validation complete for deploy prestage parameters")
        return running_release, metapackage_data, mp_product_id

    def _prune_prestage_branch(self, sw_version, base_release):
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        sw_inventory = SoftwareInventoryManager(sw_ver=sw_version)

        # Prestage just builds a custom branch and leaves it for later deploy,
        # so restore removes every custom branch for the release. Custom
        # branches carry the "<release>-" prefix, covering both partial sets
        # (<release>-<hash>) and pre-upgrade-deploy (<release>-pud). The
        # release's own base branch "<release>" has no trailing dash and is
        # preserved
        prefix = f"{base_release}-"
        custom_branches = [b for b in sw_inventory.get_branches() if b.startswith(prefix)]

        if not custom_branches:
            msg = f"No prestage branch created based on the release {base_release} yet.\n\n"
            msg += "Restore completed successfully."
            msg_info += msg
            LOG.info(msg)
            self.software_sync()
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Capture each branch tip before deletion so the appended commit can be
        # stripped from the metapackage metadata, avoiding accumulation across
        # prestage/restore cycles
        branch_commits = {}
        for branch in custom_branches:
            try:
                branch_commits[branch] = sw_inventory.get_branch_commit(branch)
            except BranchNotFound:
                branch_commits[branch] = None

        deleted_branches = []
        try:
            for branch in custom_branches:
                LOG.info(f"Deleting prestage branch {branch}")
                sw_inventory.delete_ref(branch)
                deleted_branches.append(branch)
            sw_inventory.prune()
            sw_inventory.update_summary()
        except Exception as e:
            msg = str(e)
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Strip each deleted branch's commit from the release's metapackage
        # metadata. Restore does not know which subset each branch covered, so
        # every metapackage of the release is checked, including the
        # pre-upgrade-deploy metapackages (a PUD prestage appends its commit to
        # those, not to the regular metapackages)
        product_release = self.release_collection.get_release_by_id(base_release)
        commits_to_remove = [c for c in branch_commits.values() if c]
        if product_release and commits_to_remove:
            mp_releases = []
            for mp_id in product_release.metapackages:
                mp = self.release_collection.get_metapackage_release_by_id(mp_id)
                if mp is not None:
                    mp_releases.append(mp)
            for mp_id in (self.release_collection.get_pre_upgrade_deploy_id_by_product_id(
                    base_release) or []):
                mp = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
                if mp is not None:
                    mp_releases.append(mp)

            for mp in mp_releases:
                # Each metapackage's metadata lives in its own state directory
                metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP.get(mp.state)
                if not metadata_dir:
                    continue
                md_file = "%s/%s" % (metadata_dir, mp.metadata_filename)
                if not os.path.exists(md_file):
                    continue
                for commit in commits_to_remove:
                    self.remove_commit_from_metadata(md_file, commit)
            reload_release_data()

        msg = f"The following branches were removed during restore of {base_release}:\n"
        msg += ", ".join(deleted_branches) + "\n\n"
        msg += "Restore completed successfully."
        msg_info += msg
        LOG.info(msg)
        self.software_sync()
        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def software_deploy_prestage_api(self, **kwargs):
        """
        Prestage the software deployment on a subcloud.

        Builds a new ostree commit on top of the parent commit from the product
        release, using the metapackages specified via --metapackage-overrides or
        --pre-upgrade-deploy for metapackages from the product release.

        This command is only allowed on subclouds and must target a product
        release with a software version greater than the currently running
        version. The metapackages must be from a patch level greater then
        the target product release (no release skip allowed), unless
        pre-upgrade-deploy is specified.

        This command can be executed with --restore parameter to reset a specific
        branch release and remove its prestage commit.

        :param kwargs: release, metapackage_overrides, pre_upgrade_deploy,
                       restore
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        release = kwargs.get("release", None)
        metapackage_overrides = kwargs.get("metapackage_overrides", [])
        pre_upgrade_deploy = kwargs.get("pre_upgrade_deploy", False)
        restore = kwargs.get("restore", False)

        try:
            running_release, metapackage_data, target_release = \
                self._validate_parameters_for_prestage(
                    release, metapackage_overrides, pre_upgrade_deploy, restore)
        except Exception as e:
            msg = "Failed to execute prestage command: %s" % (str(e))
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Derive feed repo from the running release sw_version (same as deploy start)
        deploy_sw_version = running_release.sw_version
        feed_repo = f"{constants.FEED_OSTREE_BASE_DIR}/rel-{deploy_sw_version}/{constants.OSTREE_REPO}"

        # Restore removes every custom branch built for the release; it does not
        # need the metapackage set or a specific branch name
        if restore:
            return self._prune_prestage_branch(deploy_sw_version, release)

        # Determine the base release from the appropriate ostree branch
        if pre_upgrade_deploy:
            # The branch is built on top of the highest available release of the
            # running major version.
            base_release = self._highest_available_product_release(deploy_sw_version).id
            LOG.info(f"Highest available release: {base_release}")
            target_branch = utils.get_pud_branch_name(release)
        else:
            # For metapackage overrides or restore: parent commit is the top commit of the
            # target product release branch in the feed repo
            base_release = release
            # "<name>_<sw_release>" keeps multi-release sets distinct; mp names have no underscore
            metapackage_components = [f"{mp.component}_{mp.sw_release}" for mp in metapackage_data]
            target_branch = utils.get_partial_branch_name(target_release, metapackage_components)

        # Build MetapackageDeploymentSet for the install step
        deploy_set = None
        try:
            deploy_set = MetapackageDeploymentSet(metapackage_data)
        except ReleaseInvalidData as e:
            msg = str(e)
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        target_metapackages = [mp.id for mp in deploy_set.metapackages]
        # Build a new ostree commit on the target branch with all prestage metapackages
        LOG.info(f"Starting prestage for product release {base_release} with "
                 f"metapackages: {target_metapackages}")

        # Get the original commit from the base release.
        # The original commit is the commit in the base release who will
        # parent the commit in the target branch.
        sw_inventory = SoftwareInventoryManager(sw_ver=deploy_sw_version)
        try:
            original_commit = sw_inventory.get_branch_original_commit(base_release)
        except BranchNotFound:
            msg = (f"Ostree branch '{base_release}' not found in feed repo "
                   f"{feed_repo}. Ensure the release is properly uploaded")
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)
        except Exception as e:
            msg = (f"Failed to determine original commit from {base_release} "
                   f"to prestage: {str(e)}")
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        msg = (f"Original commit to prestage: {original_commit} (target_branch: "
               f"{target_branch})")
        LOG.info(msg)
        audit_log_info(msg)

        # Reuse the branch only if it exists AND its tip matches the commit
        # recorded for this exact metapackage set. Rebuild otherwise
        metapackage_ids = [mp.id for mp in deploy_set.metapackages]
        reuse_branch = False
        stale_commit = None
        if sw_inventory.branch_exists(target_branch):
            branch_commit = sw_inventory.get_branch_commit(target_branch)
            expected_commit = self.release_collection.find_commit_for_metapackages(
                metapackage_ids)
            if expected_commit and expected_commit == branch_commit:
                reuse_branch = True
            else:
                # The recorded commit (if any) is stale; strip it from the
                # metadata when rebuilding so commits don't accumulate
                stale_commit = expected_commit

        if reuse_branch:
            LOG.info(f"Prestage branch '{target_branch}' already exists with matching "
                     f"commit {branch_commit[:10]}, reusing")
            latest_feed_commit = branch_commit
        else:
            # Rebuild from scratch: drop a stale/mismatched branch first
            if sw_inventory.branch_exists(target_branch):
                LOG.info(f"Prestage branch '{target_branch}' commit does not match the "
                         f"recorded metapackage set, rebuilding")
                sw_inventory.delete_ref(target_branch)

            # Create target branch
            LOG.info(f"Creating prestage branch {target_branch}")
            sw_inventory.create_branch(original_commit, target_branch)

            # New commit is created on top of the target branch
            packages = [f"meta-{pkg.component}" for pkg in deploy_set.metapackages]
            LOG.info(f"Installing prestage metapackages: {packages}")
            try:
                apt_utils.run_install(
                    feed_repo,
                    deploy_set.sw_version,
                    deploy_set.sw_release,
                    packages,
                    self.pre_bootstrap,
                    branch=target_branch)
            except APTOSTreeCommandFail as e:
                msg = str(e)
                # Delete prestage branch on failure
                sw_inventory.delete_ref(target_branch)
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # Update metadata and update summary
            try:
                latest_feed_commit = sw_inventory.get_branch_commit(target_branch)

                # Update metapackage metadata with the new commit-id and base
                # commit, dropping any stale commit from a rebuilt branch first
                metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[states.AVAILABLE]
                for mp in deploy_set.metapackages:
                    metadata_file = "%s/%s" % (metadata_dir, mp.metadata_filename)
                    if stale_commit:
                        self.remove_commit_from_metadata(metadata_file, stale_commit)
                    self.append_commit_to_metadata(metadata_file, latest_feed_commit, original_commit)
                LOG.info(f"Updated metapackage metadata with commit {latest_feed_commit} "
                         f"(base: {original_commit})")

                reload_release_data()

                # Update the feed ostree summary
                ostree_utils.update_repo_summary_file(feed_repo)
            except Exception as e:
                msg = f"Deploy prestage failed during post-install: {str(e)}"
                # Delete prestage branch on failure
                sw_inventory.delete_ref(target_branch)
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

            # Record the hashed partial branch now that it exists. The PUD
            # branch has a fixed, readable name and needs no decoding
            if not pre_upgrade_deploy:
                utils.record_custom_branch(target_branch, target_release,
                                           metapackage_components)

        msg_info += f"Prestage completed successfully for product release {release}"
        LOG.info("Prestage completed for %s. commit: %s, parent: %s, branch: %s",
                 release, latest_feed_commit, original_commit, target_branch)

        self.software_sync()

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _validate_releases_for_precheck(self, releases: list):
        """
        Validate and resolve the releases list for deploy precheck.
        """
        # No releases are provided
        if not releases:
            # Resolve releases from an active system deploy
            system_deploy_data = self._get_system_deploy()
            if system_deploy_data:
                metapackage_releases = self._get_metapackages_from_system_deploy(system_deploy_data)
                return self._validate_informed_releases(metapackage_releases)

            # Fall back to currently selected metapackages
            selected_releases = list(self.release_collection.iterate_metapackages_by_state(
                states.COMPONENT_SELECTED_STATES))
            if not selected_releases:
                raise ReleasePrecheckInvalidRequest(
                    "No metapackage releases found in selected state for deployment.")
            return selected_releases

        # Releases are informed
        return self._validate_informed_releases(releases)

    def _get_metapackages_from_system_deploy(self, system_deploy_data):
        """Extract metapackage release IDs from an active system deploy."""
        to_release = system_deploy_data.get("to_release")
        product = self.release_collection.get_product_release_by_id(to_release)

        if not product:
            raise ReleasePrecheckInvalidRequest(
                "No release found for deployment. "
                "Specify a product/metapackage release or select for deployment.")

        if not product.metapackages:
            raise ReleasePrecheckInvalidRequest(
                f"No valid metapackages found for deployment in {to_release} release.")

        return list(product.metapackages.keys())

    def _validate_informed_releases(self, release_ids: list):
        """Validate list of release IDs."""
        valid_releases = []

        for rel_id in release_ids:
            rel_data = self.release_collection.get_release_by_id(rel_id)

            if not rel_data:
                raise ReleasePrecheckInvalidRequest(f"Release {rel_id} does not exist.")

            if rel_data.is_metapackage_release:
                product = rel_data.product
                if not product:
                    raise ReleasePrecheckInvalidRequest(
                        f"No product release was found for metapackage {rel_id}. Try deleting "
                        "and re-uploading the software for recovery.")

                product_release = self.release_collection.get_product_release_by_id(product)
                # Reject only the fully-deployed running release; a
                # deployed-partial release is a valid target (it can be
                # continued or removed), so use highest_release and check state
                highest_release = self.release_collection.highest_release
                if (product_release == highest_release
                        and highest_release.state == states.DEPLOYED):
                    raise ReleasePrecheckInvalidRequest(
                        f"Cannot run precheck against current release {rel_id}.")

                valid_releases.append(rel_data)
            elif rel_data.is_product_release:
                highest_release = self.release_collection.highest_release
                if rel_data == highest_release and highest_release.state == states.DEPLOYED:
                    raise ReleasePrecheckInvalidRequest(
                        f"Cannot run precheck against current release {rel_id}.")

                if valid_releases or len(release_ids) > 1:
                    raise ReleasePrecheckInvalidRequest(
                        f"Cannot process releases in {release_ids}. Only a single "
                        "product release or a list of metapackage releases is supported.")

                for mp in rel_data.metapackages:
                    metapackage = self.release_collection.get_release_by_id(mp)
                    if not metapackage:
                        raise ReleasePrecheckInvalidRequest(
                            f"Metapackage {mp} listed in product release {rel_id} "
                            "does not exist. Try deleting and re-uploading the "
                            "software for recovery.")
                    valid_releases.append(metapackage)
            else:
                raise ReleasePrecheckInvalidRequest(
                    f"Cannot perform componentized upgrade on legacy release {rel_id}. "
                    "Only product and metapackage releases are allowed.")

        return valid_releases

    def _select_releases_for_precheck(self, releases: list):
        """Select valid releases for precheck"""
        valid_releases = self._validate_releases_for_precheck(releases)
        releases_to_select = [release.id for release in valid_releases]

        _, ret, _ = self._deploy_select(releases=releases_to_select)
        if ret['error']:
            raise ReleaseSelectFailure(ret["error"])

        return valid_releases

    def software_deploy_precheck_api(self, **kwargs) -> dict:
        """
        Verify if system satisfy the requisites to upgrade to a product release or list of
        metapackage releases. The deploy precheck is executed ONLY in selected metapackage
        releases, so if a metapackage containing in releases list is not selected, the
        precheck API select it before running the precheck scripts.
        :param kwargs: dict containing the request body data
        :return: dict of info, warning, error and additional_data
        """
        pre_upgrade_deploy = kwargs.pop("pre_upgrade_deploy", False)
        if pre_upgrade_deploy:
            return self._software_pre_upgrade_deploy_precheck_api(**kwargs)

        msg_info = ""
        msg_error = ""
        msg_warning = ""
        msg_additional_data = {}

        healthy_releases = []
        unhealthy_releases = []
        releases = list(set(kwargs.pop("releases", [])))

        try:
            selected_releases = self._select_releases_for_precheck(releases)
        except ReleasePrecheckInvalidRequest as e:
            msg = "Failed to validate release(s) for precheck. %s" % e
            msg_error += msg
            LOG.error(msg_error)
            return dict(info=msg_info, error=msg_error, warning=msg_warning, additional_data=msg_additional_data)
        except ReleaseSelectFailure as e:
            msg = "Failed to select release(s) before precheck.\n%s" % e
            msg_error += msg
            LOG.error(msg_error)
            return dict(info=msg_info, error=msg_error, warning=msg_warning, additional_data=msg_additional_data)

        force = kwargs.pop("force", None) is not None
        region_name = kwargs.pop("region_name", None)
        options = kwargs.pop("options", {})
        if options:
            options = self._parse_and_sanitize_extra_options(options)
        snapshot = to_bool(options.get('snapshot', False))

        # Block precheck if product release has missing metapackage metadata
        if selected_releases:
            product_id = selected_releases[0].product
            product_release = self.release_collection.get_product_release_by_id(product_id)
            if product_release and product_release.has_missing_metapackages:
                msg = (f"Product release {product_release.id} has missing metapackage metadata: "
                       f"{', '.join(product_release.missing_metapackages)}. "
                       f"Re-upload the release to fix.")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, error=msg_error, warning=msg_warning,
                            additional_data=msg_additional_data)

        for release in selected_releases:
            release_id = release.id
            release_name = release.component
            release_version = release.sw_release

            # Check fields (MM.mm) of release_version to set patch flag
            is_patch = (not utils.is_upgrade_deploy(SW_VERSION, release_version))
            if not is_patch and socket.gethostname() != constants.CONTROLLER_0_HOSTNAME:
                msg = ("Deploy precheck for major releases needs to be executed in "
                       f"{constants.CONTROLLER_0_HOSTNAME} host")
                LOG.error(msg)
                msg_error += f"{release_id}:\n{msg}\n"
                unhealthy_releases.append(release_id)

                msg_additional_data.update({release_id: {"error": msg}})
                continue

            ret = self._deploy_precheck(release_version, release_name,
                                        force, region_name, is_patch,
                                        snapshot=snapshot, **kwargs)
            if ret:
                if ret.get(constants.SYSTEM_HEALTHY) is None:
                    msg = ("Failed to perform deploy precheck. Internal error "
                           "has occurred.\n" + ret.get('error'))
                    msg_error += f"{release_id}:\n{msg}\n"

                    ret[constants.SYSTEM_HEALTHY] = False
                    unhealthy_releases.append(release_id)
                elif not ret.get(constants.SYSTEM_HEALTHY):
                    msg = ("The following issues have been detected, which "
                           "prevents deploying the release.\n" + ret.get('info'))
                    msg_error += f"{release_id}:\n{msg}\n"

                    ret[constants.SYSTEM_HEALTHY] = False
                    unhealthy_releases.append(release_id)
                else:
                    healthy_releases.append(release_id)

            msg_info += f"{release_id}:\n{ret.get('info')}\n"
            msg_additional_data.update({release_id: ret})

        release_version = next(iter({rel.sw_release for rel in selected_releases}), None)
        healthy = not unhealthy_releases
        self._save_precheck_result(release_version, healthy,
                                   metapackages=[rel.id for rel in selected_releases])

        if not unhealthy_releases:
            healthy_releases = ", ".join(healthy_releases)
            msg = "The following metapackage release(s) will be deployed:\n" + healthy_releases
            LOG.info(msg)
            msg_info += msg
        else:
            unhealthy_releases = ", ".join(unhealthy_releases)
            msg = "The following metapackage release(s) are unhealthy:\n" + unhealthy_releases
            LOG.error(msg)
            msg_error += msg

        product_id = self.release_collection.get_release_id_by_sw_release(release_version)
        product_release = self.release_collection.get_release_by_id(product_id)
        release_info = self._get_release_additional_info(product_release)

        return dict(info=msg_info, error=msg_error, warning=msg_warning, **release_info,
                    additional_data=msg_additional_data)

    def _deploy_upgrade_start(self, to_release, commit_id, **kwargs):
        LOG.info("Start deploy upgrade from %s to %s" % (SW_VERSION, to_release))
        deploy_script_name = constants.DEPLOY_START_SCRIPT
        # A deploy can span multiple releases; the script may live under any of
        # them, so search every deploying release and take the highest match
        deploying_versions = [r.sw_release for r in
                              self.release_collection.iterate_releases_by_state(states.DEPLOYING)]
        cmd_path = utils.get_software_deploy_script(deploying_versions or to_release,
                                                    deploy_script_name)
        if not cmd_path:
            msg = (f"The {deploy_script_name} script was not found under "
                   f"the deploying release directories")
            LOG.error(msg)
            raise SoftwareServiceError(msg)
        major_to_release = utils.get_major_release_version(to_release)
        postgresql_port = str(cfg.alt_postgresql_port)

        # Copy to_release_feed/pxelinux.cfg.files to /var/pxeboot/pxelinux.cfg.files
        var_pxeboot_dir = "/var/pxeboot"
        major_to_release_dir = os.path.join(constants.FEED_DIR, "rel-%s/" % major_to_release)
        pxeboot_cfg_files = glob.glob(os.path.join(
            major_to_release_dir, 'pxeboot', 'pxelinux.cfg.files',
            '*' + major_to_release))
        for pxeboot_cfg_file in pxeboot_cfg_files:
            if os.path.isfile(pxeboot_cfg_file):
                shutil.copyfile(pxeboot_cfg_file, os.path.join(var_pxeboot_dir,
                                                               'pxelinux.cfg.files',
                                                               os.path.basename(pxeboot_cfg_file)))
                LOG.info("Copied %s to %s", pxeboot_cfg_file, var_pxeboot_dir)

        # If a system_deploy entity exists, use the system_deploy entity's
        # k8s version and release info, and skip snapshot creation since
        # precheck already took and validated them.
        system_deploy = self._get_system_deploy()
        if system_deploy:
            k8s_ver = system_deploy["to_k8s_version"]
            major_to_release = utils.get_major_release_version(system_deploy["to_release"])
            # snapshot is skipped as it was taken and validated during precheck
            kwargs.setdefault("options", {})["snapshot"] = False
            LOG.info("System deploy in progress. Snapshot is skipped in deploy start.")
        else:
            k8s_ver = get_active_k8s_ver()

        feed = os.path.join(constants.FEED_DIR,
                            "rel-%s/ostree_repo" % major_to_release)
        LOG.info("k8s version %s" % k8s_ver)

        options = kwargs.get("options") or dict()
        options.update({
            "release_directory": str(Path(constants.COMPONENT_SOFTWARE_STORAGE_DIR) / to_release)
        })
        upgrade_start_cmd = [cmd_path, SW_VERSION, major_to_release, k8s_ver, postgresql_port,
                             feed, commit_id or "0", json.dumps(options)]

        # pass in keystone auth through environment variables
        # OS_AUTH_URL, OS_USERNAME, OS_PASSWORD, OS_PROJECT_NAME, OS_USER_DOMAIN_NAME,
        # OS_PROJECT_DOMAIN_NAME, OS_REGION_NAME are in env variables.
        keystone_auth = CONF.get('keystone_authtoken')
        env = {
            "OS_AUTH_URL": keystone_auth["auth_url"] + '/v3',
            "OS_USERNAME": keystone_auth["username"],
            "OS_PASSWORD": keystone_auth["password"],
            "OS_PROJECT_NAME": keystone_auth["project_name"],
            "OS_USER_DOMAIN_NAME": keystone_auth["user_domain_name"],
            "OS_PROJECT_DOMAIN_NAME": keystone_auth["project_domain_name"],
            "OS_REGION_NAME": keystone_auth["region_name"],
            "IGNORE_ERRORS": self.ignore_errors,
        }
        try:
            LOG.info("Starting subprocess %s" % ' '.join(upgrade_start_cmd))
            subprocess.Popen(upgrade_start_cmd, start_new_session=True, shell=False, env=env)
            LOG.info("Subprocess started")
            return True
        except subprocess.SubprocessError as e:
            LOG.error("Failed to start command: %s. Error %s" % (' '.join(upgrade_start_cmd), e))
            return False

    def deploy_state_changed(self, new_state):
        '''Handle 'deploy state change' event, invoked when operations complete. '''

        deploy_state = DeployState.get_instance()
        state_event = {
            DEPLOY_STATES.START_DONE: deploy_state.start_done,
            DEPLOY_STATES.START_FAILED: deploy_state.start_failed,
            DEPLOY_STATES.ACTIVATE_DONE: deploy_state.activate_done,
            DEPLOY_STATES.ACTIVATE_FAILED: deploy_state.activate_failed,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE: deploy_state.activate_rollback_done,
            DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED: deploy_state.activate_rollback_failed,
            DEPLOY_STATES.HOST_FAILED: deploy_state.deploy_host_failed
        }
        if new_state in state_event:
            state_event[new_state]()
        else:
            msg = f"Received invalid deploy state update {deploy_state}"
            LOG.error(msg)

    def host_deploy_state_changed(self, hostname, host_deploy_state):
        '''Handle 'host deploy state change' event. '''

        deploy_host_state = DeployHostState(hostname)
        state_event = {
            DEPLOY_HOST_STATES.FAILED: deploy_host_state.failed
        }
        if host_deploy_state in state_event:
            state_event[host_deploy_state]()
        else:
            msg = f"Received invalid deploy host state update {host_deploy_state}"
            LOG.error(msg)

    def add_text_tag_to_xml(self, parent, tag, text=None):
        '''Add text to tag, create it if it does not exist, and return the element'''
        element = parent.find(tag)
        if element is None:
            element = ET.SubElement(parent, tag)
        if text is not None:
            element.text = text
        return element

    def _set_original_commit(self, release_id, commit_id):
        """Persist the original commit in the product release metadata XML.

        This is called once during upload after the release branch is created.
        The original_commit value is immutable and identifies the commit that
        was produced at upload time, before any prestage operations.

        :param release_id: The product release ID (also the branch name)
        :param commit_id: The original commit checksum to persist
        """
        release = self.release_collection.get_release_by_id(release_id)
        if release is None:
            LOG.warning("Cannot set original_commit: release %s not found", release_id)
            return

        metadata_file = find_product_metadata_file(release)
        if metadata_file is None:
            LOG.warning("Cannot set original_commit: metadata file not found for %s", release_id)
            return

        tree = ET.parse(metadata_file)
        root = tree.getroot()
        self.add_text_tag_to_xml(root, constants.ORIGINAL_COMMIT_TAG, commit_id)

        ET.indent(tree, '  ')
        atomic_write_xml(tree, metadata_file)

        LOG.info("Original commit %s persisted in metadata for release %s",
                 commit_id, release_id)

    def update_ostree_commit_id(self, metadata_file, latest_commit, latest_feed_commit):
        tree = ET.parse(metadata_file)
        root = tree.getroot()

        # Get ostree tag
        contents = self.add_text_tag_to_xml(root, constants.CONTENTS_TAG)
        ostree = self.add_text_tag_to_xml(contents, constants.OSTREE_TAG)

        # Set number of commits tag value
        self.add_text_tag_to_xml(ostree, constants.NUMBER_OF_COMMITS_TAG, "1")

        # Update the base commit with the current commit
        base = self.add_text_tag_to_xml(ostree, constants.BASE_TAG)
        self.add_text_tag_to_xml(base, constants.COMMIT_TAG, latest_commit)
        self.add_text_tag_to_xml(base, constants.CHECKSUM_TAG, "")

        # Update the commit1 commit with the new commit
        commit1 = self.add_text_tag_to_xml(ostree, constants.COMMIT1_TAG)
        self.add_text_tag_to_xml(commit1, constants.COMMIT_TAG, latest_feed_commit)
        self.add_text_tag_to_xml(commit1, constants.CHECKSUM_TAG, "")

        # Save file content
        ET.indent(tree, '  ')
        atomic_write_xml(tree, metadata_file)

    def append_commit_to_metadata(self, metadata_file, new_commit_id, base_commit_id=None):
        """Append a new commit entry to a metapackage's metadata XML.

        Increments number_of_commits and adds a new <commitN> element.
        Creates <contents><ostree> structure if not present.
        Writes <base> only if not already present and base_commit_id is provided.
        Used when a metapackage is included in a new custom branch commit.
        """
        tree = ET.parse(metadata_file)
        root = tree.getroot()

        contents = root.find(constants.CONTENTS_TAG)
        if contents is None:
            contents = ET.SubElement(root, constants.CONTENTS_TAG)
        ostree = contents.find(constants.OSTREE_TAG)
        if ostree is None:
            ostree = ET.SubElement(contents, constants.OSTREE_TAG)

        # Write base only if not already present
        base_el = ostree.find(constants.BASE_TAG)
        if base_el is None and base_commit_id:
            base_el = ET.SubElement(ostree, constants.BASE_TAG)
            self.add_text_tag_to_xml(base_el, constants.COMMIT_TAG, base_commit_id)
            self.add_text_tag_to_xml(base_el, constants.CHECKSUM_TAG, "")

        num_commits_el = ostree.find(constants.NUMBER_OF_COMMITS_TAG)
        if num_commits_el is None:
            num_commits_el = ET.SubElement(ostree, constants.NUMBER_OF_COMMITS_TAG)
            num_commits_el.text = "0"

        n = int(num_commits_el.text)
        n += 1
        num_commits_el.text = str(n)

        commit_tag_name = "commit%s" % n
        new_commit_el = ET.SubElement(ostree, commit_tag_name)
        self.add_text_tag_to_xml(new_commit_el, constants.COMMIT_TAG, new_commit_id)
        self.add_text_tag_to_xml(new_commit_el, constants.CHECKSUM_TAG, "")

        ET.indent(tree, '  ')
        atomic_write_xml(tree, metadata_file)

        LOG.info("Appended commit %s to %s (now %d commits)",
                 new_commit_id[:10], metadata_file, n)

    def remove_commit_from_metadata(self, metadata_file, commit_id):
        """Remove a specific commit entry from a metapackage's metadata XML.

        The commitN entries are positional (readers iterate commit1..commitN up
        to number_of_commits), so the remaining commits are renumbered
        sequentially and number_of_commits is decremented. If the last commit
        is removed, the
        whole <contents> block is dropped so the metadata matches a release with
        no commits. No-op if the commit is not present.

        Used on prestage restore, where the prestage branch (and thus its
        appended commit) is deleted; leaving the stale commit would accumulate
        invalid entries across repeated prestage/restore cycles.
        """
        tree = ET.parse(metadata_file)
        root = tree.getroot()

        contents = root.find(constants.CONTENTS_TAG)
        ostree = contents.find(constants.OSTREE_TAG) if contents is not None else None
        if ostree is None:
            return

        num_commits_el = ostree.find(constants.NUMBER_OF_COMMITS_TAG)
        n = int(num_commits_el.text) if num_commits_el is not None and num_commits_el.text else 0

        # Collect the ordered commit elements that remain after removal
        remaining_commits = []
        removed = False
        for i in range(1, n + 1):
            commit_el = ostree.find("commit%s" % i)
            if commit_el is None:
                continue
            if not removed and commit_el.findtext(constants.COMMIT_TAG) == commit_id:
                removed = True
                continue
            remaining_commits.append((commit_el.findtext(constants.COMMIT_TAG),
                                      commit_el.findtext(constants.CHECKSUM_TAG)))

        if not removed:
            LOG.info("Commit %s not found in %s, nothing to remove",
                     commit_id[:10], metadata_file)
            return

        # Drop all existing commitN elements, then re-add the remaining commits
        # with sequential tag names so the positional invariant is preserved
        for i in range(1, n + 1):
            commit_el = ostree.find("commit%s" % i)
            if commit_el is not None:
                ostree.remove(commit_el)

        if not remaining_commits:
            # No commits left: remove the whole contents block
            root.remove(contents)
        else:
            for idx, (commit_val, checksum_val) in enumerate(remaining_commits, start=1):
                commit_el = ET.SubElement(ostree, "commit%s" % idx)
                self.add_text_tag_to_xml(commit_el, constants.COMMIT_TAG, commit_val)
                self.add_text_tag_to_xml(commit_el, constants.CHECKSUM_TAG, checksum_val or "")
            num_commits_el.text = str(len(remaining_commits))

        ET.indent(tree, '  ')
        atomic_write_xml(tree, metadata_file)
        LOG.info("Removed commit %s from %s (now %d commits)",
                 commit_id[:10], metadata_file, len(remaining_commits))

    def is_deployment_list_reboot_required(self, deployment_list):
        """Check if any deploy in deployment list is reboot required"""
        for release_id in deployment_list:
            release = self.release_collection.get_release_by_id(release_id)
            if release.reboot_required:
                return True
        return False

    def copy_patch_activate_scripts(self, release_id, activate_scripts_list):
        """Copy patch activate scripts to /etc/update.d"""

        try:
            existing_scripts = list(os.listdir(PATCH_MIGRATION_SCRIPT_DIR))

            for script in activate_scripts_list:
                full_name_file = "%s_%s" % (release_id, script)
                script_path = "%s/%s" % (root_scripts_dir, full_name_file)
                dest_script_file = "%s/%s" % (PATCH_MIGRATION_SCRIPT_DIR, script)

                # Do not copy if script already exists in folder
                if script in existing_scripts:
                    msg = "Script %s already exists in %s. Skipping copy" \
                        % (script, PATCH_MIGRATION_SCRIPT_DIR)
                    LOG.info(msg)
                    continue

                shutil.copyfile(script_path, dest_script_file)
                os.chmod(dest_script_file, 0o755)
                msg = "Creating patch activate script %s for %s" \
                    % (full_name_file, release_id)
                LOG.info(msg)
        except shutil.Error:
            msg = "Failed to copy patch activate script %s for %s" \
                % (full_name_file, release_id)
            LOG.exception(msg)
            raise SoftwareError(msg)

    def delete_all_patch_activate_scripts(self):
        """Delete all patch activate scripts in /etc/update.d"""
        if os.path.exists(PATCH_MIGRATION_SCRIPT_DIR):
            for script_name in os.listdir(PATCH_MIGRATION_SCRIPT_DIR):
                script_path = os.path.join(PATCH_MIGRATION_SCRIPT_DIR, script_name)
                try:
                    os.remove(script_path)
                    msg = "Deleted patch script: %s" % script_path
                    LOG.info(msg)
                except Exception as e:
                    msg = "Failed to delete patch script %s. Reason: %s" % (script_path, e)
                    LOG.error(msg)

    def _apply_upload_script_overrides(self, release_id, metapackages_enabled):
        """Apply patch script overrides after a successful upload.

        Checks /usr/local/usm/patch-scripts-overrides/<sw_release>/ for override
        scripts and replaces the uploaded scripts with the overrides.

        Override folder structure:
          Legacy:       <sw_release>/<script_name>
          Metapackage:  <sw_release>/<component>/<script_name>

        Target locations:
          Legacy scripts:      /opt/software/software-scripts/<release_id>_<script_name>
          Metapackage scripts: /opt/software/releases/<sw_release>/<component>/host-scripts/<script>

        :param release_id: the release id (e.g. "WRCP-25.09.200")
        :param metapackages_enabled: whether this is a metapackage-enabled release
        """
        release = self.release_collection.get_release_by_id(release_id)
        if not release:
            return

        sw_release = release.sw_release
        override_dir = os.path.join(constants.PATCH_SCRIPTS_OVERRIDES_DIR, sw_release)

        if not os.path.isdir(override_dir):
            return

        LOG.info("Checking patch script overrides for %s in %s", release_id, override_dir)

        if metapackages_enabled:
            # Metapackage release: overrides are in subfolders <component>/<script>
            # Target: /opt/software/releases/<sw_release>/<component>/host-scripts/<script>
            for component in os.listdir(override_dir):
                component_override_dir = os.path.join(override_dir, component)
                if not os.path.isdir(component_override_dir):
                    continue
                for script_name in os.listdir(component_override_dir):
                    override_file = os.path.join(component_override_dir, script_name)
                    if not os.path.isfile(override_file):
                        continue
                    target_path = os.path.join(
                        constants.COMPONENT_SOFTWARE_STORAGE_DIR,
                        sw_release, component,
                        constants.HOST_SCRIPTS_TYPE, script_name)
                    if os.path.isfile(target_path):
                        LOG.info("Overriding metapackage script: %s -> %s",
                                 override_file, target_path)
                        shutil.copy2(override_file, target_path)
                        os.chmod(target_path,
                                 os.stat(target_path).st_mode | stat.S_IXUSR)
                    else:
                        LOG.warning("Override target does not exist, skipping: %s",
                                    target_path)
        else:
            # Legacy release: overrides are files directly in the override dir
            # Target: /opt/software/software-scripts/<release_id>_<script_name>
            for script_name in os.listdir(override_dir):
                override_file = os.path.join(override_dir, script_name)
                if not os.path.isfile(override_file):
                    continue
                target_path = os.path.join(
                    root_scripts_dir, f"{release_id}_{script_name}")
                if os.path.isfile(target_path):
                    LOG.info("Overriding legacy script: %s -> %s",
                             override_file, target_path)
                    shutil.copy2(override_file, target_path)
                    os.chmod(target_path,
                             os.stat(target_path).st_mode | stat.S_IXUSR)
                else:
                    LOG.warning("Override target does not exist, skipping: %s",
                                target_path)

    def _run_start_script(self, script_name, release_id, operation):
        """Run pre_start or post_start scripts"""
        script_path = os.path.join(root_scripts_dir, f"{release_id}_{script_name}")

        if os.path.isfile(script_path):
            LOG.info("Running %s script", script_name)
            try:
                output = subprocess.check_output(
                    ["sudo", script_path, f"--operation={operation}"],
                    stderr=subprocess.STDOUT,
                    text=True
                    )
                LOG.info("%s output:\n%s" % (script_name, output.strip()))
            except subprocess.CalledProcessError as e:
                msg = "Failed to execute %s for release %s." % (script_name, release_id)
                LOG.exception(msg)
                LOG.error("Command output: %s", e.output)
                raise SoftwareError(msg)
        else:
            LOG.warning("Script %s not found", script_name)

    def cleanup_old_releases(self, target_commit, all_commits):
        index = 0
        to_delete_releases = []

        while index < len(all_commits) and target_commit != all_commits[index]:
            to_delete_release = self.release_collection.get_release_by_commit_id(all_commits[index])
            if to_delete_release:
                to_delete_releases.append(to_delete_release.id)
                LOG.info("Deleting %s not used after prestage" % to_delete_release.id)
            index += 1

        # Delete metadata and all associated release files
        self.software_release_delete_api(to_delete_releases)

    def _ensure_release_branch(self, product_rel_id, sim):
        """Recreate a product release branch if it no longer exists.

        The release branch is normally created at upload time. If it was
        deleted afterwards (by a bug, manual action, or recovery procedure),
        any operation that builds on it (deploy start, or uploading a release
        that requires it) would fail. This rebuilds it, mirroring the
        upload-time build. The rebuilt commit has a new checksum, so the
        metapackage and product metadata commit-ids are refreshed.

        The <requires> chain is walked bottom-up: a missing required branch is
        rebuilt first, so a whole chain of deleted branches self-heals. Any
        condition that prevents a rebuild (missing release record, missing deb
        packages, missing kernel-patch extra repo) is a hard error, since
        silently continuing would leave the feed inconsistent.

        :param product_rel_id: the product release id (also the branch name)
        :param sim: SoftwareInventoryManager for the release's feed
        """
        if sim.branch_exists(product_rel_id):
            return

        LOG.warning("Product release branch %s does not exist, rebuilding it",
                    product_rel_id)

        release = self.release_collection.get_release_by_id(product_rel_id)
        if release is None:
            raise SoftwareServiceError(
                f"Cannot rebuild branch for {product_rel_id}: the release is not "
                f"present, upload it before retrying")

        # Resolve the base branch (highest required release, or the currently
        # deployed commit's release when the product release has no requires)
        require_release_id = utils.get_highest_required_release(
            release.requires_release_ids)
        if require_release_id is None:
            base_commit = sim.get_deployed_commit()
            require_release_id = sim.get_release_by_commit(base_commit)
        else:
            # Ensure the required branch exists first, rebuilding the chain
            # bottom-up so the base commit is available for this release
            self._ensure_release_branch(require_release_id, sim)

        # Collect all metapackages of the product release
        mp_ids = list(release.metapackages)
        mp_data = self.release_collection.get_ordered_metapackages(
            filter_by_ids=mp_ids)
        packages = [f"meta-{mp.component}" for mp in mp_data]

        # Rebuild the branch, mirroring the upload-time build. Kernel patches
        # ship a pre-built commit in extra.tar; regular releases assemble the
        # commit from their debian metapackages
        try:
            if release.kernel_patch:
                extra_repo_path = os.path.join(
                    constants.COMPONENT_SOFTWARE_STORAGE_DIR, release.sw_release,
                    "extra", "ostree_repo")
                if not os.path.isdir(extra_repo_path):
                    raise SoftwareServiceError(
                        f"Cannot rebuild kernel patch branch {product_rel_id}: the "
                        f"shipped ostree repo is not present, re-upload the kernel patch")
                sim.create_kernel_release_branch(require_release_id, product_rel_id,
                                                 extra_repo_path)
            else:
                sim.create_sw_release_branch(require_release_id, product_rel_id,
                                             packages, self.pre_bootstrap)
        except SoftwareServiceError:
            raise
        except Exception as e:
            raise SoftwareServiceError(
                f"Failed to rebuild branch for {product_rel_id}: {str(e)}. "
                f"Re-upload the release to restore it")

        # The rebuilt commit has a new checksum; refresh the commit-ids stored
        # in the metapackage metadata and the product original_commit. Wipe the
        # existing contents first so stale commits (e.g. leftover commitN from a
        # prior prestage/custom build) don't survive; then write a fresh commit1
        commit_id = sim.get_branch_commit(product_rel_id)
        base_commit_id = sim.get_branch_commit(require_release_id)
        for mp in mp_data:
            metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP.get(mp.state)
            if not metadata_dir:
                continue
            md_file = os.path.join(str(metadata_dir), mp.metadata_filename)
            if not os.path.exists(md_file):
                continue
            self.remove_tags_from_metadata(mp, constants.CONTENTS_TAG)
            self.update_ostree_commit_id(md_file, base_commit_id, commit_id)
        self._set_original_commit(product_rel_id, commit_id)
        set_upgrade_required_patch(self.release_collection, product_rel_id, sim.sw_ver, commit_id)
        set_k8s_releases(self.release_collection, product_rel_id, sim.sw_ver, commit_id)

        self.software_sync()
        reload_release_data()
        LOG.info("Rebuilt product release branch %s at commit %s",
                 product_rel_id, commit_id)

    def check_product_release_deployable_branch(self, mp_deploy_set):
        """Check if the full product release branch matches the deployment set's commit.

        Returns True if mp_deploy_set covers all metapackages of its product release
        AND the product branch's tip commit matches the set's commit_id.
        """
        if not mp_deploy_set.is_product_release_deploy:
            return False
        mp_commit_id = mp_deploy_set.commit_id
        if not mp_commit_id:
            return False

        a_mp = mp_deploy_set.metapackages[0]
        sw_ver = utils.get_major_release_version(a_mp.sw_version)
        product_rel_id = a_mp.product
        sim = SoftwareInventoryManager(sw_ver)
        try:
            deploy_branch_commit_id = sim.get_branch_commit(product_rel_id)
        except BranchNotFound:
            deploy_branch_commit_id = None

        return deploy_branch_commit_id == mp_commit_id

    def apply_deployable_branch(self, mp_deploy_set):
        # calling this function needs to call check_product_release_deployable_branch
        # previously
        a_mp = mp_deploy_set.metapackages[0]
        product_rel_id = a_mp.product
        sw_ver = utils.get_major_release_version(a_mp.sw_version)
        sim = SoftwareInventoryManager(sw_ver)
        try:
            self._ensure_release_branch(product_rel_id, sim)
            sim.deploy(product_rel_id)
            LOG.info(f"{product_rel_id} has been set to deploy")
        except BranchNotFound:
            # somehow branch not found
            LOG.error(f"Deployable branch {product_rel_id} not found")
        except RuntimeError:
            LOG.error(f"Deploy deployable branch {product_rel_id} failed")

    def install_releases(self, deployment_list, feed_repo):
        """
        Install the debian packages, create the commit and update the metadata.
        """

        # Cannot change the legacy behavior since in DC systemcontroller will still
        # use this function during patch upload to pre-build the ostree commit-id
        # for previous releases, so the metapackage support will be separated for now
        # and the legacy behavior is preserved in the else-condition
        # TODO(heitormatsui): remove the legacy support in the future
        if isinstance(deployment_list, MetapackageDeploymentSet):
            mp_deploy_set = deployment_list

            msg = f"Starting deployment for: {mp_deploy_set}"
            LOG.info(msg)
            audit_log_info(msg)

            # Derive feed version from feed_repo path
            # feed_repo format: /var/www/pages/feed/rel-<version>/ostree_repo
            feed_sw_version = Path(feed_repo).parent.name.replace("rel-", "")

            try:
                # Create script runner for the provided metapackages
                extra_args = ["--operation=apply"]

                # Run pre-start script contained in each metapackage
                LOG.info(f"Running pre-start scripts for: {mp_deploy_set}")
                for mp in mp_deploy_set:
                    script = mp.pre_start  # Check for pre_start script in metadata
                    if script:
                        mp_script_dir = Path(mp.metapackage_dir) / constants.HOST_SCRIPTS_TYPE
                        plugin_runner.run_scripts([mp_script_dir], filter_names=[script],
                                                  extra_args=extra_args)
                reload_release_data()

                # Reload the MetapackageDeploymentSet to capture any metadata changes
                # made by pre-start scripts (e.g., kernel patch commit-id population)
                mp_deploy_set.reload()

                # Determine the target commit for this deployment set
                a_mp = mp_deploy_set.metapackages[0]
                sw_ver = utils.get_major_release_version(a_mp.sw_version)
                product_rel_id = a_mp.product

                # Pre-upgrade-deploy: installs into the from-release feed
                if mp_deploy_set.is_pre_upgrade_deploy:
                    sim = SoftwareInventoryManager(feed_sw_version)
                    # Build on the highest available release, not the feed tip:
                    # the branch must sit on top of every release prestaged so far.
                    base_release = self._highest_available_product_release(feed_sw_version)
                    base_commit = sim.get_branch_commit(base_release.id)
                    branch_name = utils.get_pud_branch_name(product_rel_id)

                    # Reuse the existing branch only when it was built on the
                    # expected base; a stale base means a newer release appeared
                    # since, so the branch is rebuilt on top of it.
                    reuse_commit = (sim.branch_exists(branch_name)
                                    and base_commit in mp_deploy_set.base_commit_id)

                    if reuse_commit:
                        LOG.info(f"Pre-upgrade-deploy branch {branch_name} is on the expected "
                                 f"base {base_commit[:10]}, reusing")
                        sim.deploy(branch_name)
                    else:
                        if sim.branch_exists(branch_name):
                            LOG.info(f"Rebuilding pre-upgrade-deploy branch {branch_name} on "
                                     f"base {base_commit[:10]}")
                        self._build_pud_branch(sim, feed_repo, product_rel_id,
                                               mp_deploy_set.metapackages, base_commit,
                                               states.DEPLOYING)
                        # Deploy the branch (resets starlingx in from-release feed)
                        sim.deploy(branch_name)
                        reload_release_data()
                else:
                    # Regular deploy path
                    sim = SoftwareInventoryManager(sw_ver)

                    # Check if the full product release branch can be used directly
                    if self.check_product_release_deployable_branch(mp_deploy_set):
                        self.apply_deployable_branch(mp_deploy_set)
                    else:
                        # Partial or cumulative deploy: compute total set
                        # Get already deployed metapackages for this product release
                        product_release = self.release_collection.get_release_by_id(product_rel_id)
                        all_product_mps = set(product_release.metapackages) if product_release else set()
                        deployed_mps = self.release_collection.get_ordered_metapackages(
                            filter_by_ids=list(all_product_mps),
                            filter_by_states=[states.DEPLOYED]
                        )
                        deployed_mp_ids = {mp.id for mp in deployed_mps} if deployed_mps else set()
                        new_mp_ids = set(mp_deploy_set.metapackage_ids)
                        total_set_ids = deployed_mp_ids | new_mp_ids

                        # Check if the total set equals the full product release
                        if total_set_ids == all_product_mps:
                            # Full product release: use product branch, rebuild it if it no longer exists
                            LOG.info(f"Total set equals full product release, using branch {product_rel_id}")
                            self._ensure_release_branch(product_rel_id, sim)
                            sim.deploy(product_rel_id)
                        else:
                            # Partial set: build custom branch from base.
                            # "<name>_<sw_release>" keeps multi-release sets distinct; mp names have no underscore
                            total_set_releases = [
                                self.release_collection.get_release_by_id(mp_id)
                                for mp_id in total_set_ids
                            ]
                            total_set_components = sorted([
                                f"{rel.component}_{rel.sw_release}"
                                for rel in total_set_releases
                                if rel
                            ])
                            branch_name = utils.get_partial_branch_name(product_rel_id, total_set_components)

                            # Get branch commit
                            try:
                                branch_commit = sim.get_branch_commit(branch_name)
                            except BranchNotFound:
                                branch_commit = None

                            # Check if this exact combination already has a commit
                            target_commit = self.release_collection.find_commit_for_metapackages(
                                list(total_set_ids))

                            if target_commit and target_commit == branch_commit:
                                LOG.info(f"Branch {branch_name} already exists with matching commit, reusing")
                                sim.deploy(branch_name)
                            else:
                                # Build new custom branch from base commit
                                # Base is the highest required release's commit (pre-metapackage state)
                                product_release_obj = self.release_collection.get_release_by_id(product_rel_id)
                                require_ids = product_release_obj.requires_release_ids if product_release_obj else []
                                base_branch = utils.get_highest_required_release(require_ids) or constants.OSTREE_REF
                                # Rebuild the base (required) branch and its
                                # chain if missing, so a partial deploy
                                # self-heals like the full-product path. The
                                # deploy branch (OSTREE_REF) is not a release
                                # and always exists, so skip it
                                if base_branch != constants.OSTREE_REF:
                                    self._ensure_release_branch(base_branch, sim)
                                base_commit = sim.get_branch_commit(base_branch)
                                # Package names use the bare component only.
                                # total_set_components carries a "_<sw_release>"
                                # suffix solely to keep the branch-name hash
                                # unique across releases; the actual metapackage
                                # is "meta-<component>" with no suffix.
                                packages = [f"meta-{rel.component}" for rel in total_set_releases if rel]

                                LOG.info(f"Building custom branch {branch_name} from base {base_commit[:10]}")
                                sim.delete_ref(branch_name)  # Clean old branch, if existing
                                sim.create_branch(base_commit, branch_name)
                                apt_utils.run_install(
                                    feed_repo,
                                    mp_deploy_set.sw_version,
                                    product_rel_id,
                                    packages,
                                    self.pre_bootstrap,
                                    branch=branch_name)

                                # Get the new commit created by run_install
                                new_commit = sim.get_branch_commit(branch_name)
                                utils.record_custom_branch(branch_name, product_rel_id,
                                                           total_set_components)

                                # Do not delete other custom branches here: a
                                # previous custom branch may be the rollback
                                # target if this deploy is aborted/deleted.
                                # Branch cleanup is owned by 'software delete'.

                                # Deploy the new branch
                                sim.deploy(branch_name)

                                # Append new commit_id to metadata for each metapackage in total_set
                                for mp_id in total_set_ids:
                                    mp_release = self.release_collection.get_release_by_id(mp_id)
                                    if mp_release:
                                        metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP.get(
                                            mp_release.state)
                                        if metadata_dir:
                                            md_file = Path(metadata_dir) / mp_release.metadata_filename
                                            self.append_commit_to_metadata(str(md_file), new_commit)
                                reload_release_data()

                # Run post-start script contained in each metapackage
                LOG.info(f"Running post-start scripts for: {mp_deploy_set}")
                for mp in mp_deploy_set:
                    script = mp.post_start  # Check for post_start script in metadata
                    if script:
                        mp_script_dir = Path(mp.metapackage_dir) / constants.HOST_SCRIPTS_TYPE
                        plugin_runner.run_scripts([mp_script_dir], filter_names=[script],
                                                  extra_args=extra_args)

                # In prepatched add tombstone
                ostree_utils.add_tombstone_commit_if_prepatched(constants.OSTREE_REF, feed_repo)

                # Update the feed ostree summary
                ostree_utils.update_repo_summary_file(feed_repo)
            except Exception as e:
                msg = f"Failed to install releases: {str(e)}"
                LOG.error(msg)
                raise SoftwareError(msg)
        else:
            try:
                for release_id in deployment_list:
                    msg = "Starting deployment for: %s" % release_id
                    LOG.info(msg)
                    audit_log_info(msg)

                    deploy_release = self._release_basic_checks(release_id)
                    self.copy_patch_activate_scripts(release_id, deploy_release.activation_scripts)

                    # Run pre_start script
                    self._run_start_script(deploy_release.pre_start, release_id, constants.APPLY)
                    # Reload release in case pre_start script made some change
                    reload_release_data()
                    deploy_release = self._release_basic_checks(release_id)

                    all_commits = ostree_utils.get_all_feed_commits(deploy_release.sw_version)
                    latest_commit = all_commits[0]
                    target_commit = deploy_release.commit_id
                    if target_commit in all_commits:
                        # This case is for node with prestaged data where ostree
                        # commits have been pulled from system controller
                        LOG.info("Commit %s already exists in feed repo for release %s"
                                 % (deploy_release.commit_id, release_id))

                        # If this is the last deployment, and it is not the latest commit in feed
                        # delete the commits until reach this, and delete metadatas
                        if release_id == deployment_list[-1] and target_commit != latest_commit:
                            self.cleanup_old_releases(target_commit, all_commits)

                            # Reset feed to last deployment release
                            self.reset_feed_commit(deploy_release)

                        continue

                    packages = [pkg.split("_")[0] for pkg in deploy_release.packages]
                    if packages is None:
                        msg = "Unable to determine packages to install"
                        LOG.error(msg)
                        raise MetadataFail(msg)

                    # Install debian package through apt-ostree
                    try:
                        apt_utils.run_install(
                            feed_repo,
                            deploy_release.sw_version,
                            release_id,
                            packages,
                            self.pre_bootstrap)
                    except APTOSTreeCommandFail:
                        msg = "Failed to install Debian packages."
                        LOG.exception(msg)
                        raise APTOSTreeCommandFail(msg)

                    # Get the latest commit after performing "apt-ostree install".
                    latest_feed_commit = \
                        ostree_utils.get_feed_latest_commit(deploy_release.sw_version)

                    deploystate = deploy_release.state
                    metadata_dir = states.RELEASE_STATE_TO_DIR_MAP[deploystate]
                    metadata_file = "%s/%s-metadata.xml" % (metadata_dir, release_id)

                    reload_release_data()
                    # NOTE(bqian) Below check an exception raise should be revisit, if applicable,
                    # should be applied to the begining of all requests.
                    if len(self.hosts) == 0:
                        msg = "service is running in incorrect state. No registered host"
                        raise InternalError(msg)

                    with self.hosts_lock:
                        self.interim_state[release_id] = list(self.hosts)

                    # Update metadata
                    tree = ET.parse(metadata_file)
                    root = tree.getroot()

                    contents = ET.SubElement(root, constants.CONTENTS_TAG)
                    ostree = ET.SubElement(contents, constants.OSTREE_TAG)
                    self.add_text_tag_to_xml(ostree, constants.NUMBER_OF_COMMITS_TAG, "1")
                    base = ET.SubElement(ostree, constants.BASE_TAG)
                    self.add_text_tag_to_xml(base, constants.COMMIT_TAG, latest_commit)
                    self.add_text_tag_to_xml(base, constants.CHECKSUM_TAG, "")
                    commit1 = ET.SubElement(ostree, constants.COMMIT1_TAG)
                    self.add_text_tag_to_xml(commit1, constants.COMMIT_TAG, latest_feed_commit)
                    self.add_text_tag_to_xml(commit1, constants.CHECKSUM_TAG, "")

                    ET.indent(tree, '  ')
                    atomic_write_xml(tree, metadata_file)

                    LOG.info("Latest feed commit: %s added to metadata file" % latest_feed_commit)

                    # Run post_start script
                    self._run_start_script(deploy_release.post_start, release_id, constants.APPLY)

                # In prepatched add tombstone
                ostree_utils.add_tombstone_commit_if_prepatched(constants.OSTREE_REF, feed_repo)

                # Update the feed ostree summary
                ostree_utils.update_repo_summary_file(feed_repo)
            except Exception as e:
                msg = "Failed to install releases. Reason: %s" % e
                LOG.error(msg)
                raise SoftwareError(msg)

    def install_releases_thread(self, metapackage_set, feed_repo, upgrade=False, **kwargs):
        """
        In a separated thread.
        Install the debian packages, create the commit and update the metadata.
        IF it's an upgrade, also run the upgrade script
        """
        def run():
            LOG.info("Installing releases on repo: %s" % feed_repo)

            try:
                # Process releases
                self.install_releases(metapackage_set, feed_repo)

                latest_feed_commit = ostree_utils.get_feed_latest_commit(SW_VERSION)
                self.send_latest_feed_commit_to_agent(latest_feed_commit)
                self.software_sync()

                # TODO(heitormatsui) adapt upgrade for full metapackage support
                if upgrade:
                    upgrade_commit_id = metapackage_set.commit_id
                    if not upgrade_commit_id:
                        raise ValueError("Couldn't determine commit-id to upgrade")
                    self.db_api_instance.update_deploy(commit_id=upgrade_commit_id)
                    if self._deploy_upgrade_start(metapackage_set.sw_release, upgrade_commit_id, **kwargs):
                        LOG.info("Finished releases %s deploy start" % metapackage_set)
                    else:
                        raise ValueError("_deploy_upgrade_start failed")
                else:
                    # move the deploy state to start-done
                    deploy_state = DeployState.get_instance()
                    deploy_state.start_done(latest_feed_commit)
                    LOG.info("Finished releases %s deploy start" % metapackage_set)

            except Exception as e:
                msg = "Deploy start applying failed: %s" % str(e)
                LOG.exception(msg)
                audit_log_info(msg)

                try:
                    # set state to failed
                    deploy_state = DeployState.get_instance()
                    deploy_state.start_failed()
                except Exception as e:
                    msg = "Unable to set deploy failed: %s" % str(e)
                    LOG.exception(msg)
                    audit_log_info(msg)

        thread = threading.Thread(target=run)
        thread.start()

    def _precheck_before_start(self, metapackages, release_version, is_patch, force=False,
                               snapshot=False, **kwargs):
        LOG.info("Running deploy precheck...")
        # TODO(mbenedit): The _deploy_precheck parameter should run on each metapackage
        # release selected to be deployed/removed. Pass the metapackage name as a required
        # parameter in _deploy_precheck and remove the optional parameter from the method.
        # TODO(heitormatsui): Merge this behavior with the common deploy precheck API behavior
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        # Run precheck for each metapackage under its OWN release version
        # directory (/opt/software/releases/<mp_release_version>). In a span
        # deploy the metapackages may belong to different release versions
        # (the target plus the lower releases being deployed with it), and each
        # release ships its own precheck script, so resolve the release version
        # per metapackage rather than assuming a single one.
        for metapackage in metapackages:
            mp_name, _ = metapackage.split("_")
            mp_data = self.release_collection.get_metapackage_release_by_id(metapackage)
            mp_release_version = mp_data.sw_release if mp_data else release_version
            precheck_result = self._deploy_precheck(mp_release_version, metapackage=mp_name,
                                                    force=force, snapshot=snapshot, patch=is_patch,
                                                    **kwargs)
            if precheck_result.get("system_healthy") is None:
                msg = constants.PRECHECK_GENERIC_FAILURE + "\n" + precheck_result.get('error')
                msg_error += f"{metapackage}:\n{msg}\n"
            elif precheck_result.get("system_healthy") is False:
                msg = constants.PRECHECK_ISSUES_DETECTED_FAILURE + "\n" + precheck_result.get('info')
                msg_error += f"{metapackage}:\n{msg}\n"
        if msg_error:
            msg_error += "Please fix above issues then retry the deploy.\n"
            return dict(info=msg_info, warning=msg_warning, error=msg_error)
        return None

    def _get_precheck_result_file_path(self, release_version):
        return os.path.join(constants.COMPONENT_SOFTWARE_STORAGE_DIR,
                            release_version, "precheck-result.json")

    def _safe_remove_precheck_result_file(self, release_version):
        precheck_result_file = self._get_precheck_result_file_path(release_version)
        if os.path.isfile(precheck_result_file):
            os.remove(precheck_result_file)

    def _save_precheck_result(self, release_version, healthy, metapackages=None):
        precheck_result_file = self._get_precheck_result_file_path(release_version)
        with open(precheck_result_file, "w") as f:
            result_dict = {"healthy": healthy,
                           "timestamp": time.time(),
                           "metapackages": metapackages}
            json.dump(result_dict, f)

    def _should_run_precheck_prior_deploy_start(self, release_version, force, is_patch,
                                                metapackages, **kwargs):
        # there is not precheck script in this state
        if self.pre_bootstrap:
            return False

        # we should be able to patch an unhealthy system ignoring the unhealthy state
        if is_patch and force:
            return False

        file_path = self._get_precheck_result_file_path(release_version)
        if not os.path.isfile(file_path):
            LOG.info("The precheck result file %s does not exist." % file_path)
            return True

        if kwargs:
            return True

        with open(file_path) as f:
            last_result = json.load(f)

        if time.time() - last_result["timestamp"] > constants.PRECHECK_RESULT_VALID_PERIOD:
            LOG.info("The precheck result expired.")
            return True

        # If previous precheck was executed against a different set
        # of metapackages then force deploy precheck to execute again
        last_result_metapackages = last_result.get("metapackages")
        if last_result_metapackages and last_result_metapackages != metapackages:
            return True

        return not last_result["healthy"]

    def _resolve_target_product_id(self, metapackage_ids):
        """Resolve the target product release id from a list of metapackage ids.

        The target is the product release of the highest-versioned metapackage
        in the list.
        """
        product_ids = set()
        for mp_id in metapackage_ids:
            mp = self.release_collection.get_metapackage_release_by_id(mp_id)
            if mp and mp.product:
                product_ids.add(mp.product)
        if not product_ids:
            return None
        return max(product_ids, key=utils.parse_release_version)

    def _get_metapackages_to_deploy(self, releases):
        # When no releases are provided, check system deploy first, and then selected metapackages
        if not releases:
            # Check if system deploy exists
            deploy_data = self.software_system_deploy_show_api()
            if deploy_data:
                release_id = deploy_data.get("to_release")
                metapackage_list = self.release_collection.get_metapackages_id_by_product_id(release_id)
            # No system deploy exists, verify selected metapackages
            else:
                metapackage_list = [mp.id for mp in
                                    self.release_collection.iterate_metapackages_by_state(
                                        states.COMPONENT_SELECTED_STATES)
                                    if not mp.is_pre_upgrade_deploy_release]
                if metapackage_list:
                    msg = (f"Metapackages previously selected for "
                           f"deployment: {', '.join(metapackage_list)}\n")
                    # Resolve target product id from the already-selected set
                    target_product_id = self._resolve_target_product_id(metapackage_list)
                    return metapackage_list, dict(info=msg, warning="", error=""), target_product_id
        # When releases are provided, attempt to select them for deployment
        else:
            metapackage_list = releases[:]

        # Attempt to select the metapackages for deployment
        selected_metapackages, select_output, target_product_id = \
            self._deploy_select(**{"releases": metapackage_list})
        select_error = select_output.get("error")

        # Raise ReleaseInvalidRequest in error case
        if select_error:
            raise ReleaseInvalidRequest(select_error)

        # Return the list of metapackages to be deployed
        return selected_metapackages, select_output, target_product_id

    def _collect_span_metapackage_ids(self, target_product_id):
        """Not-yet-deployed metapackages of the releases below the target in the
        <requires> chain. Deploying the target commit implicitly includes them,
        so this is used only for state bookkeeping, never the ostree operation.
        The target's own metapackages are excluded (handled by its deploy set).
        """
        target_release = self.release_collection.get_release_by_id(target_product_id)
        if target_release is None:
            return []

        # Filter at the metapackage level: a deployed-partial release has some
        # metapackages already DEPLOYED; re-selecting those would attempt an
        # invalid DEPLOYED -> DEPLOYING transition
        span_metapackage_ids = []
        for dep in target_release.get_all_dependencies():
            if dep.state == states.DEPLOYED:
                continue
            for mp_id in self.release_collection.get_metapackages_id_by_product_id(dep.id) or []:
                mp = self.release_collection.get_metapackage_release_by_id(mp_id)
                if mp is not None and mp.state != states.DEPLOYED:
                    span_metapackage_ids.append(mp_id)
        return span_metapackage_ids

    def _get_highest_deployed(self, metapackage_data, apply=True):
        """
        Get the highest deployed release for each provided metapackages

        :param metapackage_data: array with metapackage data
        :param apply: indicate whether applying or removing metapackages
        :return: array of tuples containing (metapackage-name, from-release, to-release)
        """
        metapackage_deploy_state = []
        highest_deployed = list(self.release_collection.iterate_metapackages())

        for mp in metapackage_data:
            hd_mp = next((m for m in highest_deployed if m.component == mp.component), None)
            base_release = hd_mp.sw_release if hd_mp else \
                self.release_collection.running_release.sw_release

            if apply:
                metapackage_deploy_state.append((mp.component, base_release, mp.sw_release))
            else:
                metapackage_deploy_state.append((mp.component, mp.sw_release, base_release))

        return metapackage_deploy_state

    @require_deploy_state([None],
                          "There is already a deployment in progress ({state.value}). "
                          "Please complete/delete the current deployment.")
    def software_deploy_start_api(self, releases: list, force: bool, **kwargs) -> dict:
        """
        Start the deployment of a product release (patch or upgrade) or
        a list of metapackages (patch), the steps include:
        - Run precheck for all metapackages
        - Transform all involved releases to deploying state
        - Start the deploy subprocess

        :param releases: the list of releases to deploy
        :param force: ignore non-critical alarms to start the deployment
        :param kwargs: optional additional parameters
        """
        pre_upgrade_deploy = kwargs.pop("pre_upgrade_deploy", False)
        if pre_upgrade_deploy:
            return self._software_pre_upgrade_deploy_start_api(
                releases, force, **kwargs)

        msg_info = ""
        msg_warning = ""
        msg_error = ""

        # Get metapackage list to deploy based on provided releases
        try:
            # TODO(heitormatsui) integrate precheck and start to use the same function
            metapackages, select_output, target_product_id = \
                self._get_metapackages_to_deploy(releases)
            msg_info += select_output["info"]
            msg_warning += select_output["warning"]
            msg_info += select_output["warning"]
        except ReleaseInvalidRequest as e:
            msg = str(e)
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Determine whether this is an apply or a remove operation up front,
        # so MetapackageDeploymentSet can always be built from the TARGET
        # release (a single release) rather than the span. For remove, the
        # selected metapackages are the removed span (multiple releases); the
        # set must not be built from them. Both apply and remove key the set
        # (sw_version, commit_id, reboot_required, product) on the target.
        target_release = self.release_collection.get_product_release_by_id(target_product_id)
        highest_release = self.release_collection.highest_release
        is_remove = (target_release is not None and highest_release is not None
                     and target_release < highest_release)

        if is_remove:
            # Build the set from the target release's own metapackages
            # (deployed), regardless of selected state.
            set_metapackage_ids = list(target_release.metapackages)
            set_filter_states = None
        else:
            # Apply: the set is the selected target metapackages
            set_metapackage_ids = metapackages
            set_filter_states = states.COMPONENT_SELECTED_STATES

        mp_data = self.release_collection.get_ordered_metapackages(
            filter_by_ids=set_metapackage_ids,
            filter_by_states=set_filter_states
        )
        try:
            mp_deploy_set = MetapackageDeploymentSet(mp_data)
        except ReleaseInvalidData as e:
            msg = str(e)
            LOG.error(msg)
            msg_error += msg
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Block deployment if product release pre-upgrade-deploy metapackages aren't deployed
        product_release = self.release_collection.get_product_release_by_id(mp_deploy_set.product)
        if product_release and product_release.pre_upgrade_deploy:
            if not product_release.are_prerequisites_deployed(pre_upgrade_deploy=True):
                msg = (f"Product release {product_release.id} has pre-upgrade-deploy "
                       f"metapackages {', '.join(product_release.pre_upgrade_deploy.keys())} that "
                       f"aren't deployed, deploy them prior to upgrading.")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Block deployment if product release required releases aren't deployed
        if product_release and product_release.requires_release_ids:
            # A required release is acceptable if it is already deployed, or if
            # it will be deployed/completed together as part of this span: it is
            # available (deployed in full by the span) or deployed-partial (its
            # remaining metapackages completed by the span). The target commit
            # is built on top of the required ones.
            span_deployable_states = [states.AVAILABLE, states.DEPLOY_SELECTED,
                                      states.DEPLOYED_PARTIAL]
            if not (product_release.are_prerequisites_deployed()
                    or product_release.requires_chain_deployable(span_deployable_states)):
                msg = (f"Product release {product_release.id} requires the following "
                       f"releases to be deployed or available: "
                       f"{', '.join(product_release.requires_release_ids)}")
                LOG.error(msg)
                msg_error += msg
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # Get running release and deployment parameters
        running_release = self.release_collection.running_release
        deploy_sw_version = mp_deploy_set.sw_version
        feed_repo = f"{constants.FEED_OSTREE_BASE_DIR}/rel-{deploy_sw_version}/ostree_repo"
        commit_id = mp_deploy_set.commit_id
        is_patch = (not utils.is_upgrade_deploy(SW_VERSION, deploy_sw_version))

        # Pre-bootstrap patch removal case
        if not self.pre_bootstrap:
            if (not is_patch) and socket.gethostname() != constants.CONTROLLER_0_HOSTNAME:
                raise SoftwareServiceError(f"Deploy start for major releases needs to be executed in "
                                           f"{constants.CONTROLLER_0_HOSTNAME} host.")

        # Set hostname in case of local install
        hostname = None
        if self.pre_bootstrap:
            hostname = constants.PREBOOTSTRAP_HOSTNAME
        elif self.install_local:
            hostname = socket.gethostname()
            valid_hostnames = [constants.CONTROLLER_0_HOSTNAME, constants.CONTROLLER_1_HOSTNAME]
            if hostname not in valid_hostnames:
                LOG.warning("Using unknown hostname for local install: %s", hostname)

        to_release = mp_deploy_set.sw_release

        # For an apply span, collect the lower releases' metapackages up front so
        # the precheck below covers the whole span (each release's own precheck
        # script runs against its own version). For a remove, the metapackages
        # list is already the removal span.
        span_metapackage_ids = []
        if not is_remove:
            span_metapackage_ids = self._collect_span_metapackage_ids(mp_deploy_set.product)
        precheck_metapackages = metapackages + span_metapackage_ids

        if kwargs.get("options"):
            kwargs["options"] = self._parse_and_sanitize_extra_options(kwargs.get("options"))
        if self._should_run_precheck_prior_deploy_start(to_release, force, is_patch,
                                                        precheck_metapackages, **kwargs):
            LOG.info("Executing software deploy precheck prior to software deploy start")
            if precheck_result := self._precheck_before_start(
                precheck_metapackages,
                to_release,
                is_patch=is_patch,
                force=force,
                snapshot=to_bool(kwargs.get("options", {}).get("snapshot", False)),
                **kwargs
            ):
                return precheck_result
        self._safe_remove_precheck_result_file(to_release)

        # Patch is when 'target major' version (yy.mm) equals 'running release' major version
        # Greater or equal is because the system may have deployed-partial a product release
        # i.e a subset but not all the metapackages from that product release have been deployed
        apply = mp_deploy_set.state == states.DEPLOY_SELECTED

        # Apply a product release
        if apply:
            msg = f"Deploy start apply operation for metapackages: {mp_deploy_set}"
            LOG.info(msg)
            audit_log_info(msg)

            # Lower span releases' metapackages: bookkeeping only (state
            # transition + deploy record); the ostree commit is the target's
            span_metapackages = [
                self.release_collection.get_metapackage_release_by_id(mp_id)
                for mp_id in span_metapackage_ids
            ]
            span_metapackages = [mp for mp in span_metapackages if mp is not None]

            # Update metapackage release states (target set + lower span releases)
            release_state = ReleaseState(
                release_ids=mp_deploy_set.metapackage_ids + span_metapackage_ids)
            release_state.start_deploy()

            # Sync release states with neighbor
            self.software_sync()

            # Save current K8s version for rollback compatibility check
            try:
                initial_kube_version = get_active_k8s_ver()
            except Exception:
                initial_kube_version = ""
            kwargs["initial_kube_version"] = initial_kube_version

            reboot_required = mp_deploy_set.reboot_required or any(
                mp.reboot_required for mp in span_metapackages)
            commit_id = None if is_patch else commit_id

            metapackage_deploy_state = self._get_highest_deployed(
                mp_deploy_set.metapackages + span_metapackages, apply=apply)

            # Capture the commit the feed is on now, before the deploy resets
            # it, to restore on abort/delete-after-start (covers a custom
            # partial-branch state, which can't be re-derived from a release id).
            # Read from the running release's feed: on an upgrade the rollback
            # commit lives in the from-release feed, not the target feed
            try:
                rollback_sw_version = utils.get_major_release_version(running_release.sw_release)
                rollback_commit_id = SoftwareInventoryManager(
                    rollback_sw_version).get_deployed_commit()
            except Exception:
                rollback_commit_id = None
            kwargs["rollback_commit_id"] = rollback_commit_id

            # Set deploy state to start, so that it can transition to start-done or start-failed
            collect_current_load_for_hosts(deploy_sw_version, hostname=hostname)
            create_deploy_hosts(hostname=hostname)
            deploy_state = DeployState.get_instance()
            deploy_state.start(running_release, mp_deploy_set.sw_release, feed_repo, commit_id,
                               reboot_required, metapackage_deploy_state, **kwargs)

            # Start applying the releases
            upgrade = not is_patch
            self.install_releases_thread(mp_deploy_set, feed_repo, upgrade, **kwargs)

            msg_info += f"{mp_deploy_set} is now starting, await for the states: " \
                        "[deploy-start-done | deploy-start-failed] in 'software deploy show'\n"
        else:
            msg = f"Deploy start remove operation for metapackages: {mp_deploy_set}"
            LOG.info(msg)
            audit_log_info(msg)

            # Running release in remove case might be a deployed-partial release
            running_release = self.release_collection.highest_release

            # The removed span (metapackages var) are the metapackages of the
            # releases above the target that get removed. These drive the
            # bookkeeping (state transition + deploy record); the target release
            # drives the ostree reset and the deploy record's to-release.
            removed_span = [self.release_collection.get_metapackage_release_by_id(mp_id)
                            for mp_id in metapackages]
            removed_span = [mp for mp in removed_span if mp is not None]

            release_state = ReleaseState(release_ids=metapackages)
            release_state.start_remove()

            reboot_required = self._removal_reboot_required(removed_span)

            # Deploy record: "from" = current deployed version, "to" = the
            # rollback target version for the component. A component only
            # present above the target has none, so use the target release
            # version as a placeholder
            target_component_versions = self._get_target_component_versions(target_product_id)
            metapackage_deploy_state = []
            for mp in removed_span:
                to_release = target_component_versions.get(mp.component,
                                                           target_release.sw_release)
                metapackage_deploy_state.append((mp.component, mp.sw_release, to_release))
            deploy_sw_release = target_release.sw_release

            collect_current_load_for_hosts(deploy_sw_version, hostname=hostname)
            create_deploy_hosts(hostname=hostname)
            deploy_state = DeployState.get_instance()
            deploy_state.start(running_release, deploy_sw_release, feed_repo, commit_id,
                               reboot_required, metapackage_deploy_state)

            try:
                # product_id is the target release we want to go back to
                product_id = target_product_id
                msg = f"Deploying product release: {product_id}"
                LOG.info(msg)
                audit_log_info(msg)

                # Create script runner for the provided metapackages
                extra_args = ["--operation=remove"]

                # Run pre-start script contained in each removed metapackage
                LOG.info(f"Running pre-start scripts for: {', '.join(metapackages)}")
                for mp in removed_span:
                    script = mp.pre_start  # Check for pre_start script in metadata
                    if script:
                        mp_script_dir = Path(mp.metapackage_dir) / constants.HOST_SCRIPTS_TYPE
                        plugin_runner.run_scripts([mp_script_dir], filter_names=[script],
                                                  extra_args=extra_args)
                reload_release_data()

                # Reset directly to the target release branch commit; being
                # chained, it already contains everything at/below the target
                sw_ver = utils.get_major_release_version(target_release.sw_version)
                sim = SoftwareInventoryManager(sw_ver)
                try:
                    target_commit = sim.get_branch_commit(target_product_id)
                except BranchNotFound:
                    LOG.error(f"Couldn't find ostree branch for rollback target "
                              f"{target_product_id}")
                    raise

                feed_repo = f"{constants.FEED_OSTREE_BASE_DIR}/rel-{deploy_sw_version}/ostree_repo"
                try:
                    # Branches are preserved on rollback (rolled-back releases
                    # stay re-deployable); cleanup is owned by 'software delete'.
                    ostree_utils.reset_ostree_repo_head(target_commit, feed_repo)
                    LOG.info(f"Reset deploy branch '{constants.OSTREE_REF}' from "
                             f"ostree feed {feed_repo} to commit {target_commit[:10]}")

                    # Update the feed ostree summary
                    ostree_utils.update_repo_summary_file(feed_repo)
                    LOG.info("Updated feed summary")
                except OSTreeCommandFail:
                    LOG.exception("Failure while deploying %s.", target_product_id)

                # NOTE(bqian): Below check an exception raise should be revisited,
                # if applicable should be applied to the begining of all requests
                if len(self.hosts) == 0:
                    msg = "Service is running in incorrect state, no registered hosts"
                    raise InternalError(msg)

                # Run post-start script contained in each removed metapackage
                LOG.info(f"Running post-start scripts for: {', '.join(metapackages)}")
                for mp in removed_span:
                    script = mp.post_start  # Check for post_start script in metadata
                    if script:
                        mp_script_dir = Path(mp.metapackage_dir) / constants.HOST_SCRIPTS_TYPE
                        plugin_runner.run_scripts([mp_script_dir], filter_names=[script],
                                                  extra_args=extra_args)

                # In prepatched add tombstone
                ostree_utils.add_tombstone_commit_if_prepatched(constants.OSTREE_REF, feed_repo)

                # Update the feed ostree summary
                ostree_utils.update_repo_summary_file(feed_repo)
                latest_feed_commit = ostree_utils.get_feed_latest_commit(deploy_sw_version)

                # There is no defined behavior for deploy start for patching releases, so
                # move the deploy state to start-done
                deploy_state = DeployState.get_instance()
                deploy_state.start_done(latest_feed_commit)

                self.send_latest_feed_commit_to_agent(latest_feed_commit)
                self.software_sync()

                msg = f"Deploy start to {product_id} completed successfully"
                LOG.info(msg)
                msg_info += msg + "\n"
            except Exception as e:
                msg = f"Deploy start removing failed: {str(e)}"
                LOG.exception(msg)
                audit_log_info(msg)
                msg_error += msg + "\n"

                # Set state to failed
                deploy_state = DeployState.get_instance()
                deploy_state.start_failed()

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def remove_tags_from_metadata(self, release, tag):
        LOG.info("Removing %s tag from %s metadata" % (tag, release.id))

        metadata_dir = states.COMPONENT_RELEASE_STATE_TO_DIR_MAP[release.state]
        metadata_path = "%s/%s" % (metadata_dir, release.metadata_filename)
        tree = ET.parse(metadata_path)
        root = tree.getroot()
        metadata_tag = root.find(tag)

        if metadata_tag is not None:
            root.remove(metadata_tag)
            ET.indent(tree, '  ')
            atomic_write_xml(tree, metadata_path)

    def execute_delete_actions(self, release_ids, descending=False):
        # TODO(heitormatsui) join activate, activate_rollback
        # and deploy_delete under the same function/structure
        deploy = self.db_api_instance.get_current_deploy()
        to_release = deploy.get("to_release")
        from_release = deploy.get("from_release")
        metapackages = deploy.get("metapackages")
        is_pre_upgrade_deploy = deploy.get("pre_upgrade_deploy", False)

        is_major_release = utils.is_upgrade_deploy(
                utils.get_major_release_version(from_release),
                utils.get_major_release_version(to_release)
            ) and not is_pre_upgrade_deploy

        if metapackages:
            # Per-metapackage delete: build scripts dict and call directly
            mp_releases = []
            for mp_id in release_ids:
                if is_pre_upgrade_deploy:
                    mp_release = self.release_collection.get_pre_upgrade_deploy_release_by_id(mp_id)
                else:
                    mp_release = self.release_collection.get_metapackage_release_by_id(mp_id)
                mp_releases.append(mp_release)
            # Order releases by version: ascending when applying forward,
            # descending when unwinding (removing/rollback)
            metapackages_scripts = self._build_metapackage_scripts(mp_releases, descending)

            delete_cmd = ["source", "/etc/platform/openrc;",
                          "/usr/bin/software-deploy-action",
                          from_release, to_release,
                          "--action", "delete",
                          "--metapackages", "'%s'" % json.dumps(metapackages_scripts)]
            if is_major_release:
                delete_cmd.append("--is_major_release")

            env = os.environ.copy()
            env["ANSIBLE_LOG_PATH"] = SOFTWARE_LOG_FILE
            token, endpoint = utils.get_endpoints_token()
            env["OS_AUTH_TOKEN"] = token
            env["SYSTEM_URL"] = re.sub('/v[1,9]$', '', endpoint)

            try:
                LOG.info("Starting subprocess %s" % ' '.join(delete_cmd))
                subprocess.Popen(' '.join(delete_cmd), start_new_session=True,
                                 shell=True, env=env)
                LOG.info("Subprocess started")
            except subprocess.SubprocessError as e:
                LOG.error("Failed to start command: %s. Error %s" % (
                    ' '.join(delete_cmd), e))
        else:
            # Legacy: use DeployPluginRunner for non-metapackage major releases
            delete_cmd = (f"/usr/bin/software-deploy-action {from_release} {to_release} "
                          "--is_major_release --action delete")
            runner = DeployPluginRunner(deploy)
            runner.execute(delete_cmd)

    @require_deploy_state([DEPLOY_STATES.HOST_ROLLBACK_DONE, DEPLOY_STATES.COMPLETED, DEPLOY_STATES.START_DONE,
                           DEPLOY_STATES.START_FAILED],
                          "Deploy must be in the following states to be able to delete: %s, %s, %s, %s" % (
                          DEPLOY_STATES.HOST_ROLLBACK_DONE.value, DEPLOY_STATES.COMPLETED.value,
                          DEPLOY_STATES.START_DONE.value, DEPLOY_STATES.START_FAILED.value))
    def software_deploy_delete_api(self) -> dict:
        """
        Delete deployment and the data generated during the deploy.

        :return: dict of info, warning and error messages
        """

        msg_info = ""
        msg_warning = ""
        msg_error = ""

        deploy = self.db_api_instance.get_current_deploy()
        to_release = deploy.get("to_release")
        from_release = deploy.get("from_release")
        pre_upgrade_deploy = deploy.get("pre_upgrade_deploy")

        deploy_state_instance = DeployState.get_instance()

        # except in early stages of the deployment, such as deploy start,
        # hosts must be unlocked and online since during delete deployment
        # a request is sent to all hosts to clear flags and temporary data
        # created during the deployment procedure
        if not self.pre_bootstrap:
            if (deploy_state_instance.get_deploy_state() not in [DEPLOY_STATES.START_DONE,
                                                                 DEPLOY_STATES.START_FAILED] and
                    not are_all_hosts_unlocked_and_online()):
                msg = f"Hosts must be {constants.ADMIN_UNLOCKED} and {constants.AVAILABILITY_ONLINE}."
                raise SoftwareServiceError(error=msg)

        is_major_release = False

        deploy_state = deploy_state_instance.get_deploy_state()
        deploying_release_state = ReleaseState(release_state=states.DEPLOYING,
                                               pre_upgrade_deploy=pre_upgrade_deploy)
        removing_release_state = ReleaseState(release_state=states.REMOVING,
                                              pre_upgrade_deploy=pre_upgrade_deploy)
        is_applying = deploying_release_state.has_release_id()

        if pre_upgrade_deploy:
            is_major_release = False
        elif deploy_state in [
                DEPLOY_STATES.START_DONE, DEPLOY_STATES.START_FAILED, DEPLOY_STATES.COMPLETED]:
            is_major_release = deploying_release_state.is_major_release_deployment() if is_applying else False
        elif deploy_state == DEPLOY_STATES.HOST_ROLLBACK_DONE:
            is_major_release = deploying_release_state.is_major_release_deployment()

        # Only major release is required to be deleted on controller-0
        # Patch deletion can take place on either controller
        if is_major_release and self.hostname != constants.CONTROLLER_0_HOSTNAME:
            raise SoftwareServiceError("Deploy delete can only be performed on controller-0.")

        if DEPLOY_STATES.COMPLETED == deploy_state:
            if is_applying:
                major_release = utils.get_major_release_version(from_release)
                # In case of a major release deployment set all the releases related to from_release to unavailable
                if is_major_release:
                    unavailable_releases = []
                    for release in self.release_collection.iterate_releases():
                        if release.sw_version == major_release:
                            unavailable_releases.append(release.id)
                    ReleaseState(release_ids=unavailable_releases).replaced()
                else:
                    # After deploy a patch, delete previous unavailable releases
                    # from current major release, if they exist (subcloud prestage case)
                    unavailable_releases = list(self.release_collection.iterate_releases_by_state(states.UNAVAILABLE))
                    if unavailable_releases:
                        for unavailable in unavailable_releases:
                            if unavailable.sw_version == major_release:
                                LOG.info("Deleting unavailable %s from current major release" % unavailable.id)

                                try:
                                    os.remove("%s/%s-metadata.xml" % (states.UNAVAILABLE_DIR, unavailable.id))
                                except OSError:
                                    LOG.error("Error when deleting %s metadata")

                        reload_release_data()

                        # Change the lowest deployed release metadata to prepatched
                        # Applied releases are all from current major release wich commits are deployed in sysroot
                        applied_releases_states = {states.DEPLOYED, states.DEPLOYING, states.COMMITTED}
                        for release in self.release_collection.iterate_releases():
                            if release.sw_version == major_release and release.state in applied_releases_states:
                                LOG.info("Changing %s metadata to prepatched" % release.id)

                                metadata_dir = constants.COMPONENT_SOFTWARE_METADATA_STORAGE_DIR
                                metadata_file = "%s/%s-metadata.xml" % (metadata_dir, release.id)

                                tree = ET.parse(metadata_file)
                                root = tree.getroot()

                                self.add_text_tag_to_xml(root, constants.PREPATCHED_ISO_TAG, "Y")
                                requires_tag = root.find(constants.REQUIRES_TAG)
                                if requires_tag is not None:
                                    root.remove(requires_tag)

                                ET.indent(tree, '  ')
                                atomic_write_xml(tree, metadata_file)

                                # Run just for the first (lowest) release
                                break

                # Set deploying releases to deployed state
                # Skip transitioning releases to deployed, system-deploy delete
                # will handle this when the system-deploy entity is cleaned up
                if not is_system_deploy_in_progress():
                    self._move_releases_from_deploying_to_deployed()

            else:
                removing_release_state.available()

        elif DEPLOY_STATES.HOST_ROLLBACK_DONE == deploy_state:
            major_release = utils.get_major_release_version(from_release)
            deploying_release_state.available()
            # A pre-upgrade-deploy may co-deploy the available releases its branch
            # was built on (regular metapackages); revert those too on rollback.
            if pre_upgrade_deploy:
                ReleaseState(release_state=states.DEPLOYING).available()

        elif deploy_state in [DEPLOY_STATES.START_DONE, DEPLOY_STATES.START_FAILED]:
            # TODO(bqian), this check is redundant. there should be no host deployed/deploying
            # when deploy in START_DONE or START_FAILED states
            hosts_states = []
            for host in self.db_api_instance.get_deploy_host():
                hosts_states.append(host.get("state"))
            if (DEPLOY_HOST_STATES.DEPLOYED.value in hosts_states or
                    DEPLOY_HOST_STATES.DEPLOYING.value in hosts_states):
                raise SoftwareServiceError(f"There are hosts already {DEPLOY_HOST_STATES.DEPLOYED.value} "
                                           f"or in {DEPLOY_HOST_STATES.DEPLOYING.value} process")

            if is_applying:
                major_release = utils.get_major_release_version(to_release)

                if is_major_release:
                    try:
                        # TODO(bqian) Move below function to a delete action
                        # A deploy can span multiple releases; search all of
                        # them for the cleanup script
                        deploying_versions = [
                            r.sw_release for r in
                            self.release_collection.iterate_releases_by_state(states.DEPLOYING)]
                        run_remove_temporary_data_script(deploying_versions or to_release)
                    except subprocess.CalledProcessError as e:
                        msg_error = "Failed to delete deploy"
                        LOG.error("%s: %s" % (msg_error, e))
                        raise SoftwareServiceError(msg_error)
                else:
                    metapackages = deploy.get("metapackages")
                    if metapackages:
                        # Reset the feed to the pre-deploy commit
                        # (rollback_commit_id), falling back to the from-release
                        # branch for older records
                        deploying_mps = self.release_collection.get_ordered_metapackages(
                            filter_by_states=[states.DEPLOYING])
                        if deploying_mps:
                            feed_repo = deploy.get("feed_repo")
                            feed_sw_version = Path(feed_repo).parent.name.replace("rel-", "")
                            from_release_deployment = \
                                self.release_collection.get_release_id_by_sw_release(from_release)
                            sim = SoftwareInventoryManager(feed_sw_version)
                            reset_commit = deploy.get("rollback_commit_id")
                            try:
                                if not reset_commit:
                                    reset_commit = sim.get_branch_commit(from_release_deployment)
                                ostree_utils.reset_ostree_repo_head(reset_commit, feed_repo)
                                ostree_utils.update_repo_summary_file(feed_repo)
                                LOG.info(f"Reset deploy branch '{constants.OSTREE_REF}' to "
                                         f"commit {reset_commit[:10]}")
                            except BranchNotFound:
                                LOG.error(f"Couldn't find ostree branch for reset target "
                                          f"{from_release_deployment}")
                                raise
                    else:
                        # Legacy path
                        deployment_list = deploying_release_state.get_release_ids()
                        for release in self.release_collection.iterate_releases():
                            if release.sw_release == from_release:
                                self.reset_feed_commit(release)

                            if release.id in deployment_list:
                                self.remove_tags_from_metadata(release, constants.CONTENTS_TAG)

                deploying_release_state.available()
                # A pre-upgrade-deploy may co-deploy the available releases its
                # branch was built on (regular metapackages); revert those too.
                if pre_upgrade_deploy:
                    ReleaseState(release_state=states.DEPLOYING).available()
            else:
                msg_error = "Delete is not supported while removing a release"
                LOG.error(msg_error)
                raise SoftwareServiceError(msg_error)

        if os.path.isfile(INSTALL_LOCAL_FLAG):
            # Remove install local flag if enabled
            try:
                os.remove(INSTALL_LOCAL_FLAG)
            except Exception:
                msg_error = "Failed to clear install-local mode flag"
                LOG.error(msg_error)
                raise SoftwareServiceError(msg_error)
            LOG.info("Software deployment in local installation mode is stopped")

        if is_major_release:
            if SW_VERSION == major_release:
                msg_error = (
                    f"Deploy {major_release} can't be deleted as it is still the "
                    "current running software. An error may have occurred during the deploy.")
                LOG.error(msg_error)
                raise SoftwareServiceError(msg_error)

            # Send message to agents cleanup their ostree environment
            # if the deployment has completed or rolled-back successfully
            finished_deploy_states = [DEPLOY_STATES.COMPLETED, DEPLOY_STATES.HOST_ROLLBACK_DONE]
            if deploy_state in finished_deploy_states:
                cleanup_req = SoftwareMessageDeployDeleteCleanupReq()
                cleanup_req.major_release = utils.get_major_release_version(to_release)
                cleanup_req.encode()
                self.socket_lock.acquire()
                cleanup_req.send(self.sock_out)
                self.socket_lock.release()
                deploy_state_update_req = SoftwareMessageDeployStateUpdate()
                deploy_state_update_req.send(self.sock_out)

            self.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_CLEANUP_DEPLOYMENT_DATA,
                                       fm_constants.FM_ALARM_STATE_CLEAR,
                                       "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, constants.CONTROLLER_FLOATING_HOSTNAME))

        release_ids = []
        descending = False
        if deploying_release_state.has_release_id():
            release_ids = deploying_release_state.get_release_ids()
        elif removing_release_state.has_release_id():
            release_ids = removing_release_state.get_release_ids()
            # Removing unwinds the span, so run higher releases first
            descending = True
        self.execute_delete_actions(release_ids=release_ids, descending=descending)

        msg_info += "Deploy deleted with success\n"
        self.db_api_instance.delete_deploy_host_all()
        self.db_api_instance.delete_deploy()

        LOG.info("Deploy is deleted")
        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _move_releases_from_deploying_to_deployed(self):
        """
        Transition the releases/metapackages of the current deploy from the
        DEPLOYING state to DEPLOYED.

        The two sets are queried separately because pre-upgrade-deploy
        metapackages are keyed in a dedicated collection to avoid ID collisions
        with regular releases. Both may be populated at once: a
        pre-upgrade-deploy may co-deploy the available releases its branch was
        built on (regular metapackages), so each set that has releases is
        transitioned.
        """
        # Regular deploy: ReleaseState(DEPLOYING) collects both legacy releases
        # and regular metapackages in the DEPLOYING state.
        deploying_release_state = ReleaseState(release_state=states.DEPLOYING)

        # Pre-upgrade-deploy: dedicated collection lookup to avoid ID collision
        # with the generic lookup.
        pre_upgrade_deploying = ReleaseState(release_state=states.DEPLOYING,
                                             pre_upgrade_deploy=True)

        if not (deploying_release_state.has_release_id()
                or pre_upgrade_deploying.has_release_id()):
            raise SoftwareServiceError(
                error="No releases in the deploying state to transition to "
                      "deployed.")

        if deploying_release_state.has_release_id():
            deploying_release_state.deploy_completed()
        if pre_upgrade_deploying.has_release_id():
            pre_upgrade_deploying.deploy_completed()

    def _deploy_complete(self):
        is_all_hosts_in_deployed_state = all(host_state.get("state") == DEPLOY_HOST_STATES.DEPLOYED.value
                                             for host_state in self.db_api_instance.get_deploy_host())
        if not is_all_hosts_in_deployed_state:
            raise SoftwareServiceError(f"Complete not allowed because there are hosts not"
                                       f" in {DEPLOY_HOST_STATES.DEPLOYED.value} state.")
        return True

    @require_deploy_state([DEPLOY_STATES.ACTIVATE_DONE],
                          "Deploy must be in %s state to be able to complete." % DEPLOY_STATES.ACTIVATE_DONE.value)
    def software_deploy_complete_api(self) -> dict:
        """
        Completes a deployment associated with the release
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        deploy_state = DeployState.get_instance()

        if self._deploy_complete():
            deploy_state.completed()
            msg_info += "Deployment has been completed\n"
            try:
                # the sysinv evaluate_apps_reapply function needs to
                # be triggered after the deploy complete.
                trigger_evaluate_apps_reapply({"type": "usm-upgrade-complete"})
            except Exception as e:
                LOG.error("The attempt to trigger the evaluate apps reapply \
                    failed with message: %s", e)

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    @staticmethod
    def _build_metapackage_scripts(mp_releases, descending=False):
        """Build the metapackage scripts payload for software-deploy-action.

        Keyed by release version, then component, so that different releases
        sharing the same component do not overwrite each other:
            {sw_release: {component: [scripts], ...}, ...}
        Releases are ordered by version (ascending, or descending when
        unwinding a span); dict/json iteration preserves that order.
        """
        ordered = sorted(mp_releases,
                         key=lambda r: utils.parse_release_version(r.sw_release),
                         reverse=descending)
        scripts = {}
        for mp_release in ordered:
            scripts.setdefault(mp_release.sw_release, {})[mp_release.path_component] = \
                mp_release.activation_scripts
        return scripts

    def _activate(self, action="activate", snapshot_restored=False):
        # TODO(heitormatsui) join activate, activate_rollback
        # and deploy_delete under the same function/structure
        deploy = self.db_api_instance.get_deploy_all()
        if deploy:
            deploy = deploy[0]
        else:
            msg = "Deployment is missing unexpectedly"
            raise InvalidOperation(msg)

        cmd_path = "/usr/bin/software-deploy-action"
        from_release = deploy.get("from_release")
        to_release = deploy.get("to_release")
        pre_upgrade_deploy = deploy.get("pre_upgrade_deploy", False)

        if self.pre_bootstrap:
            activate_cmd = [cmd_path, from_release, to_release]
        else:
            activate_cmd = ["source", "/etc/platform/openrc;", cmd_path, from_release, to_release]

        is_major_release = utils.is_upgrade_deploy(
                utils.get_major_release_version(from_release),
                utils.get_major_release_version(to_release)
            ) and not pre_upgrade_deploy

        if is_major_release:
            activate_cmd.append('--is_major_release')

        activate_cmd.append(f"--action {action}")

        deploying_release_state = ReleaseState(release_state=states.DEPLOYING,
                                               pre_upgrade_deploy=pre_upgrade_deploy)
        if not deploying_release_state.has_release_id():
            deploying_release_state = ReleaseState(release_state=states.REMOVING,
                                                   pre_upgrade_deploy=pre_upgrade_deploy)

        metapackages = deploy.get("metapackages")
        if metapackages:
            # (id, resolver) pairs so each id is looked up in its own collection.
            # A pre-upgrade-deploy also activates the available releases its
            # branch was built on (regular metapackages), so their activation
            # scripts run too.
            resolve_pud = self.release_collection.get_pre_upgrade_deploy_release_by_id
            resolve_regular = self.release_collection.get_metapackage_release_by_id
            mp_entries = [(mp_id, resolve_pud if pre_upgrade_deploy else resolve_regular)
                          for mp_id in deploying_release_state.get_release_ids()]
            if pre_upgrade_deploy:
                span_state = ReleaseState(release_state=states.DEPLOYING)
                if not span_state.has_release_id():
                    span_state = ReleaseState(release_state=states.REMOVING)
                mp_entries += [(mp_id, resolve_regular)
                               for mp_id in span_state.get_release_ids()]

            mp_releases = []
            for mp_id, resolve in mp_entries:
                mp_release = resolve(mp_id)
                if not mp_release:
                    raise SoftwareServiceError(error=f"Metapackage {mp_id} not found")
                mp_releases.append(mp_release)
            # Order releases by version: ascending when applying forward
            # (activate), descending when rolling back (activate-rollback)
            descending = action == "activate-rollback"
            metapackages_scripts = self._build_metapackage_scripts(mp_releases, descending)
            activate_cmd.append("--metapackages '%s'" % json.dumps(metapackages_scripts))

        env = os.environ.copy()
        env["ANSIBLE_LOG_PATH"] = SOFTWARE_LOG_FILE
        if not self.pre_bootstrap:
            token, endpoint = utils.get_endpoints_token()
            env["OS_AUTH_TOKEN"] = token
            env["SYSTEM_URL"] = re.sub('/v[1,9]$', '', endpoint)  # remove ending /v1

        env["IGNORE_ERRORS"] = self.ignore_errors
        # When the activate-rollback is driven by a successful LVM snapshot
        # restore, signal the plugin framework so it filters the plugins down
        # to the ones relevant to the post-snapshot-restore scenario and lets
        # them recognize the situation.
        env["LVM_SNAPSHOT_RESTORED"] = "TRUE" if snapshot_restored else "FALSE"
        try:
            LOG.info("Starting subprocess %s" % ' '.join(activate_cmd))
            subprocess.Popen(' '.join(activate_cmd), start_new_session=True, shell=True, env=env)
            LOG.info("Subprocess started")
        except subprocess.SubprocessError as e:
            LOG.error("Failed to start command: %s. Error %s" % (' '.join(activate_cmd), e))
            return False

        return True

    def _check_pre_activate(self):
        if not self.pre_bootstrap:
            if not are_all_hosts_unlocked_and_online():
                msg = f"Hosts must be {constants.ADMIN_UNLOCKED} and {constants.AVAILABILITY_ONLINE}."
                raise SoftwareServiceError(error=msg)
        # check current deployment, deploy to all hosts have completed,
        # the deploy state is host-done, or
        # activate-failed' as reattempt from a previous failed activate
        deploy_state = DeployState.get_deploy_state()
        if deploy_state not in [DEPLOY_STATES.HOST_DONE, DEPLOY_STATES.ACTIVATE_FAILED]:
            msg = "Must complete deploying all hosts before activating the deployment"
            raise InvalidOperation(msg)

        deploy_hosts = self.db_api_instance.get_deploy_host()
        invalid_hosts = []
        for deploy_host in deploy_hosts:
            if deploy_host['state'] not in [states.DEPLOYED]:
                invalid_hosts.append(deploy_host)

        if len(invalid_hosts) > 0:
            msg = "All hosts must have completed deployment before activating the deployment"
            for invalid_host in invalid_hosts:
                msg += "%s: %s\n" % (invalid_host["hostname"], invalid_host["state"])
            raise InvalidOperation(msg)

    @require_deploy_state([DEPLOY_STATES.ACTIVATE, DEPLOY_STATES.ACTIVATE_DONE, DEPLOY_STATES.ACTIVATE_FAILED,
                          DEPLOY_STATES.COMPLETED, DEPLOY_STATES.HOST, DEPLOY_STATES.HOST_DONE,
                          DEPLOY_STATES.HOST_FAILED],
                          "Deploy must be in the following states to be able to abort: %s, %s, %s, %s, %s, %s, %s" %
                          (DEPLOY_STATES.ACTIVATE.value, DEPLOY_STATES.ACTIVATE_DONE.value,
                           DEPLOY_STATES.ACTIVATE_FAILED.value, DEPLOY_STATES.COMPLETED.value, DEPLOY_STATES.HOST.value,
                           DEPLOY_STATES.HOST_DONE.value, DEPLOY_STATES.HOST_FAILED.value))
    def software_deploy_abort_api(self) -> dict:
        """
        Aborts the deployment associated with the release
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        deploy = self.db_api_instance.get_current_deploy()

        # Block rollback if K8s was upgraded after platform deploy
        # Skip if system-deploy is active (LVM snapshot rollback handles K8s)
        initial_kube = deploy.get("initial_kube_version", "")
        if initial_kube and not is_system_deploy_in_progress():
            try:
                current_kube = get_active_k8s_ver()
                if current_kube != initial_kube:
                    raise SoftwareServiceError(
                        error=(
                            f"Cannot rollback: Kubernetes was upgraded from "
                            f"{initial_kube} to {current_kube}. Platform "
                            f"rollback is not supported after a successful "
                            f"Kubernetes upgrade."
                        )
                    )
            except SoftwareServiceError:
                raise
            except Exception:
                pass
        from_release = deploy.get("from_release")
        to_release = deploy.get("to_release")
        metapackages = deploy.get("metapackages")
        pre_upgrade_deploy = deploy.get("pre_upgrade_deploy", False)
        rollback_commit_id = deploy.get("rollback_commit_id")
        from_release_deployment = self.release_collection.get_release_id_by_sw_release(from_release)
        to_release_deployment = self.release_collection.get_release_id_by_sw_release(to_release)

        try:
            is_major_release = ReleaseState(release_state=states.DEPLOYING).is_major_release_deployment()
        except AttributeError:
            release = self.release_collection.get_release_by_id(to_release_deployment)
            is_major_release = ReleaseState(release_ids=[release.id]).is_major_release_deployment()

        is_major_release = is_major_release and not pre_upgrade_deploy

        if not is_major_release:
            removing_release_state = ReleaseState(release_state=states.REMOVING)
            is_removing = removing_release_state.has_release_id()

            if is_removing:
                raise SoftwareServiceError("Abort operation is not supported in patch removal")

            if metapackages:
                # Reset the feed to the pre-deploy commit (rollback_commit_id),
                # falling back to the from-release branch for older records
                feed_repo = deploy.get("feed_repo")
                feed_sw_version = Path(feed_repo).parent.name.replace("rel-", "")

                sim = SoftwareInventoryManager(feed_sw_version)
                commit_id = rollback_commit_id
                if not commit_id:
                    try:
                        commit_id = sim.get_branch_commit(from_release_deployment)
                    except BranchNotFound:
                        LOG.error(f"Couldn't find ostree branch for rollback target "
                                  f"{from_release_deployment}")
                        raise

                ostree_utils.reset_ostree_repo_head(commit_id, feed_repo)
                LOG.info(f"Reset deploy branch '{constants.OSTREE_REF}' from "
                         f"ostree feed {feed_repo} to commit {commit_id[:10]}")
                ostree_utils.update_repo_summary_file(feed_repo)

                latest_feed_commit = ostree_utils.get_feed_latest_commit(feed_sw_version)
                self.send_latest_feed_commit_to_agent(latest_feed_commit)
                self.software_sync()
            else:
                # Legacy path
                from_deployment = self.release_collection.get_release_by_id(from_release_deployment)
                self.reset_feed_commit(from_deployment)

                self.send_latest_feed_commit_to_agent(from_deployment.commit_id)
                self.software_sync()

                # Values for deploy_state.abort()
                major_from_release = utils.get_major_release_version(from_release)
                feed_repo = "%s/rel-%s/ostree_repo" % (constants.FEED_OSTREE_BASE_DIR, major_from_release)
                commit_id = from_deployment.commit_id
        else:
            # Rollback deploys the from-release feed commit before the upgrade
            major_from_release = utils.get_major_release_version(from_release)
            feed_repo = "%s/rel-%s/ostree_repo" % (constants.FEED_OSTREE_BASE_DIR, major_from_release)

            # Use rollback_commit_id from the deployment data, if available
            # It won't be available when upgrading from stx.12 or older
            if rollback_commit_id:
                commit_id = rollback_commit_id
            else:
                # Legacy fallback for records without rollback_commit_id: derive
                # the target from the from-release, then correct for a
                # pre-upgrade-deploy commit below. rollback_commit_id already
                # captures the exact pre-deploy commit (partial/PUD included)
                deploy_release = self._release_basic_checks(from_release_deployment)
                commit_id = deploy_release.commit_id

                # TODO(lbonatti): remove this condition when commit-id is built into GA metadata.
                if is_major_release and commit_id in [constants.COMMIT_DEFAULT_VALUE, None]:
                    commit_id = ostree_utils.get_feed_latest_commit(deploy_release.sw_version)

                # If the to-release has pre-upgrade-deploy metapackages deployed on the
                # from-release feed, the rollback target must be the pre-upgrade-deploy
                # commit (not the base from-release commit) since that's what hosts are running
                to_release_product = self.release_collection.get_release_by_id(to_release_deployment)
                if (to_release_product and to_release_product.pre_upgrade_deploy
                        and to_release_product.has_pre_upgrade_deploy_deployed):
                    pud_ids = self.release_collection.get_pre_upgrade_deploy_id_by_product_id(
                        to_release_deployment)
                    if pud_ids:
                        pud_release = self.release_collection.get_pre_upgrade_deploy_release_by_id(pud_ids[0])
                        if pud_release and pud_release.commit_id:
                            LOG.info(f"Using pre-upgrade-deploy commit {pud_release.commit_id} "
                                     f"as rollback target (from {to_release_deployment})")
                            commit_id = pud_release.commit_id

        # Clear 900.022 alarm if raised
        self.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_CLEANUP_DEPLOYMENT_DATA,
                                   fm_constants.FM_ALARM_STATE_CLEAR,
                                   "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, constants.CONTROLLER_FLOATING_HOSTNAME))

        # Update the deployment
        deploy_state = DeployState.get_instance()
        deploy_state.abort(feed_repo, commit_id)

        # Update the host deployment
        deploy_host = self.db_api_instance.get_deploy_host()
        for host in deploy_host:
            hostname = host.get("hostname")
            deploy_host_state = DeployHostState(hostname)
            deploy_host_state.abort()

        msg_info += "Deployment has been aborted\n"
        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    @require_deploy_state([DEPLOY_STATES.HOST_DONE, DEPLOY_STATES.ACTIVATE_FAILED],
                          "Activate deployment only when current deployment state is {require_states}")
    def software_deploy_activate_api(self) -> dict:
        """
        Activates the deployment associated with the release
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        self._check_pre_activate()

        deploy_state = DeployState.get_instance()
        deploy_state.activate()

        try:
            self._activate()
            msg_info = ("Deploy activate has started, await for the states "
                        f"[{DEPLOY_STATES.ACTIVATE_DONE.value} | {DEPLOY_STATES.ACTIVATE_FAILED.value}] "
                        "in 'software deploy show'\n")
        except Exception:
            deploy_state.activate_failed()
            raise

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _restore_system_deploy_snapshots(self, system_deploy_id):
        """
        Restore system state using LVM snapshots and backups created during system-deploy init.
        This is an idempotent function, so it can be called multiple times.
        system_deploy_id: ID of the system-deploy entity
        """
        # 1. Restore /etc/kubernetes/manifests from /etc/kubernetes/manifests.bkp
        k8s_dir = constants.KUBERNETES_MANIFESTS_DIR
        k8s_bkp = constants.KUBERNETES_MANIFESTS_BKP
        if os.path.isdir(k8s_bkp):
            try:
                if os.path.isdir(k8s_dir):
                    shutil.rmtree(k8s_dir)
                shutil.copytree(k8s_bkp, k8s_dir)
                LOG.info("Restored %s from %s", k8s_dir, k8s_bkp)
            except OSError as e:
                raise SoftwareServiceError(
                    "Failed to restore kubernetes manifests (a manual intervention may fix it): %s" % e)
        else:
            LOG.warning("%s does not exist, skipping kubernetes restore", k8s_bkp)

        # 2. Restore /etc/containerd/config.toml from backup
        containerd_cfg = constants.CONTAINERD_CONFIG_TOML
        containerd_cfg_bkp = constants.CONTAINERD_CONFIG_TOML_BKP
        if os.path.isfile(containerd_cfg_bkp):
            try:
                shutil.copy2(containerd_cfg_bkp, containerd_cfg)
                LOG.info("Restored %s from %s", containerd_cfg, containerd_cfg_bkp)
            except OSError as e:
                raise SoftwareServiceError(
                    "Failed to restore containerd config (a manual intervention may fix it): %s" % e)
        else:
            LOG.warning("%s does not exist, skipping containerd config restore", containerd_cfg_bkp)

        # 3. Restore LVM snapshots
        lvm_manager = lvm_snapshot.LVMSnapshotManager()
        if not lvm_manager.restore_snapshots(expected_tag_id=system_deploy_id):
            raise SoftwareServiceError(
                "LVM snapshot restore failed or tag mismatch for system-deploy ID %s" % system_deploy_id)
        LOG.info("LVM snapshots restored successfully")

    def _activate_rollback(self):
        deploy = self.db_api_instance.get_current_deploy()
        if not deploy:
            msg = "Deployment is missing unexpectedly"
            raise InvalidOperation(msg)

        # The snapshot_restored indicator is persisted as an internal deploy
        # value. Once a snapshot restore has succeeded it stays True across
        # activate-rollback reattempts, so a reattempt after a plugin failure
        # keeps running the plugins filtered for the post-snapshot-restore
        # scenario rather than falling back to the full (normal) plugin set.
        snapshot_restored = to_bool(deploy.get("snapshot_restored"))

        # Check if LVM snapshots are enabled and try to restore them
        # TODO(heitormatsui): we don't really need to verify the system mode
        #  as LVM snapshots will only be allowed if the system is AIO-SX
        if not snapshot_restored:
            system_mode = utils.get_platform_conf("system_mode")
            if system_mode == constants.SYSTEM_MODE_SIMPLEX:
                options = deploy.get("options", {})
                enabled_lvm_snapshots = to_bool(options.get("snapshot"))
                if enabled_lvm_snapshots:
                    LOG.info("LVM snapshots are enabled")
                    manager = lvm_snapshot.LVMSnapshotManager()
                    success = manager.restore_snapshots()
                    if success:
                        # The LVM snapshot restore brings the filesystem back
                        # to the pre-upgrade state, but it does not fully
                        # restore all k8s applications (e.g. rook-ceph).
                        # Persist the indicator and run the activate-rollback
                        # plugins in the same execution order, letting the
                        # plugin framework filter out the plugins made redundant
                        # by the snapshot restore and keep only the ones that
                        # opt in to the post-snapshot-restore scenario.
                        LOG.info("LVM snapshots were restored, running activate-rollback "
                                 "plugins filtered for the post-snapshot-restore scenario")
                        snapshot_restored = True
                        self.db_api_instance.update_deploy(snapshot_restored=True)
                    else:
                        LOG.warning("Failure restoring LVM snapshots, falling back "
                                    "to standard activate-rollback procedure")

        self._activate(action="activate-rollback", snapshot_restored=snapshot_restored)

    def _activate_rollback_after_snapshot_restore(self):
        """Run the activate-rollback plugins after a system-deploy snapshot restore.

        The restore brings the filesystem back but does not fully restore every
        k8s application, so the plugins must still run, filtered for the
        post-snapshot-restore scenario (snapshot_restored=True). The scripts
        report activate-rollback-done or activate-rollback-failed when they
        finish, so the deploy state is not moved to done here.

        The indicator is persisted on the deploy record first, so a reattempt
        after a plugin failure never falls back to the full plugin set.

        :raises SoftwareServiceError: if the plugins could not be started
        """
        self.db_api_instance.update_deploy(snapshot_restored=True)
        LOG.info("System deploy snapshots were restored, running activate-rollback "
                 "plugins filtered for the post-snapshot-restore scenario")
        if not self._activate(action="activate-rollback", snapshot_restored=True):
            raise SoftwareServiceError(
                "Failed to start the activate-rollback scripts after the snapshot restore")

    @require_deploy_state([DEPLOY_STATES.ACTIVATE_ROLLBACK_PENDING, DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED],
                          "Activate-rollback deployment only when current deployment state is {require_states}")
    def software_deploy_activate_rollback_api(self) -> dict:
        """
        Rolls back activates the deployment associated with the release
        :return: dict of info, warning and error messages
        """
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        deploy_state = DeployState.get_instance()
        deploy_state.activate_rollback()

        system_deploy = self._get_system_deploy()
        if system_deploy:
            system_deploy_id = system_deploy.get("id")
            deploy = self.db_api_instance.get_current_deploy()
            # Set once a restore has succeeded, and kept across reattempts, so a
            # retry after a plugin failure does not restore again and can never
            # fall back to the full plugin set on an already restored system
            restored = bool(deploy) and to_bool(deploy.get("snapshot_restored"))
            if restored:
                LOG.info("system-deploy snapshots were already restored, skipping the restore")
            else:
                LOG.info("system-deploy entity found (ID: %s), trying to restore through snapshots",
                         system_deploy_id)
                try:
                    self._restore_system_deploy_snapshots(system_deploy_id)
                    restored = True
                except Exception as e:
                    msg = "Failed to restore system deploy: %s" % str(e)
                    if system_deploy.get("to_k8s_version"):
                        deploy_state.activate_rollback_failed()
                        LOG.exception(msg)
                        msg_error += msg + "\n"
                        return dict(info=msg_info, warning=msg_warning, error=msg_error)
                    LOG.warning(msg)
                    LOG.info("Falling-back to normal activate-rollback procedure, since there is no K8s upgrade")

            if restored:
                msg_info += "System deploy snapshots and backups restored\n"
                # Kept outside the restore try block: a failure to start the
                # plugins must fail the rollback, not fall back to the normal
                # (unfiltered) procedure below
                try:
                    self._activate_rollback_after_snapshot_restore()
                except Exception:
                    deploy_state.activate_rollback_failed()
                    raise
                msg_info += ("Deploy activate-rollback has started, await for the states "
                             f"[{DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE.value} | "
                             f"{DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED.value}] "
                             "in 'software deploy show'\n")
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        try:
            self._activate_rollback()
            msg_info = ("Deploy activate-rollback has started, await for the states "
                        f"[{DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE.value} | "
                        f"{DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED.value}] "
                        "in 'software deploy show'\n")
        except Exception:
            deploy_state.activate_rollback_failed()
            raise

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def _is_product_deploy(self, metapackages):
        """
        Return if product release is being fully deployed, i.e. if all
        its metapackages are being deployed in a single operation
        :param metapackages: list of metapackages being deployed
        :return: True if is a full product release deployment, False otherwise
        """
        product = self.release_collection.get_product_release_by_metapackage_id(metapackages[0])
        if not product:
            return False
        product_metapackages = self.release_collection.get_metapackages_id_by_product_id(product.id)
        return all(mp in metapackages for mp in product_metapackages)

    def software_deploy_show_api(self, from_release=None, to_release=None):
        # Retrieve deploy state from db
        if from_release and to_release:
            deploy_data = self.db_api_instance.get_deploy(from_release, to_release)
            if not deploy_data:
                return deploy_data
            release_deployment = deploy_data["to_release"]
        else:
            # Retrieve deploy state from db in list format
            deploy_data = self.db_api_instance.get_deploy_all()
            if not deploy_data:
                return deploy_data
            release_deployment = deploy_data[0]["to_release"]

        # Verify if deployment is for a full or partial product release
        dd = deploy_data
        if isinstance(deploy_data, list):
            dd = deploy_data[0]
        # Deploy data metapackages returns as: [<metapackage-name>, <from-release>, <to-release>]
        if "metapackages" in dd:
            metapackages = []
            for mp in dd["metapackages"]:
                mp_name, _, to_version = mp
                metapackages.append(f"{mp_name}_{to_version}")
            product_deploy = self._is_product_deploy(metapackages)
            dd.update({"product_deploy": product_deploy})

        # Ensure pre_upgrade_deploy is in the response
        # TODO(heitormatsui): remove after stx-14
        if "pre_upgrade_deploy" not in dd:
            dd["pre_upgrade_deploy"] = False

        # Get release additional data
        release_id = self.release_collection.get_release_id_by_sw_release(release_deployment)
        release = self._release_basic_checks(release_id)
        release_info = self._get_release_additional_info(release)

        # Removes RR info as it already exists in software.json.
        release_info.pop('reboot_required')
        # Removes from_release and to_release as it already exists in software.json.
        release_info.pop('from_release')
        release_info.pop('to_release')

        if isinstance(deploy_data, list):
            deploy_data[0].update(release_info)
        else:
            deploy_data.update(release_info)
        return deploy_data

    def _deploy_host(self, hostname, force, async_req=False, rollback=False):
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        deploy_host = self.db_api_instance.get_deploy_host_by_hostname(hostname)
        if deploy_host is None:
            raise HostNotFound(hostname)

        try:
            ip = utils.gethostbyname(hostname)
        except socket.gaierror:
            msg_error += "Host %s not found\n" % hostname
            return dict(info=msg_info, warning=msg_warning, error=msg_error)

        # NOTE(bqian) Get IP address to fulfill the need of patching structure.
        # need to review the design
        # ensure ip is in table as in some cases the host is aged out from the hosts table
        if ip not in self.hosts:
            # NOTE(bqian) the host ip is missing from the hosts list, but deploy should still
            # be able to continue. get_deploy_host_by_hostname will further verify the host
            # from a host list provided by hosts inventory.
            # eventually self maintained hosts list should be obsoleted, replaced with
            # deploy-host-list provided by hosts inventory. But before that, log a warning
            # message and create the entity
            LOG.warning(f'{ip} is added to self.hosts list from deploy-host api')
            self.hosts[ip] = AgentNeighbour(ip)

        # check if host agent is reachable via message
        self.hosts[ip].is_alive = False
        check_alive_req = SoftwareMessageCheckAgentAliveReq()
        check_alive_req.ip = ip
        self.socket_lock.acquire()
        check_alive_req.send(self.sock_out)
        self.socket_lock.release()
        time.sleep(5)  # sleep 5 seconds for agent to reply
        if not self.hosts[ip].is_alive:
            raise HostAgentUnreachable(hostname)

        is_major_release = self.check_upgrade_in_progress()

        deploy = self.db_api_instance.get_deploy_all()[0]
        # Determine reboot required from deployment info
        self.allow_insvc_patching = True
        is_reboot_req = deploy.get(constants.REBOOT_REQUIRED, False)
        if is_reboot_req:
            self.allow_insvc_patching = False

        # for rr patch in pre bootstrap
        if self.pre_bootstrap:
            self.allow_insvc_patching = True

        commit_id = deploy.get("commit_id")
        if not self.install_local:
            deploy_host_validations(
                hostname,
                is_major_release=is_major_release,
                rollback=rollback
            )
        deploy_state = DeployState.get_instance()
        deploy_host_state = DeployHostState(hostname)
        deploy_state.deploy_host()
        deploy_host_state.deploy_started()

        # if in a 'deploy host' reentrant scenario, i.e. retrying after
        # a failure, then clear the failure alarm before retrying
        entity_instance_id = "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, hostname)
        self.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_DEPLOY_HOST_FAILURE,
                                   fm_constants.FM_ALARM_STATE_CLEAR,
                                   entity_instance_id)

        system_deploy = self._get_system_deploy()
        if rollback and system_deploy:
            system_deploy_id = system_deploy.get("id")
            LOG.info("system-deploy entity found (ID: %s), trying to restore snapshots before host-rollback",
                     system_deploy_id)
            try:
                self._restore_system_deploy_snapshots(system_deploy_id)
                msg = "System-deploy snapshots and backups restored, continuing to rollback the host"
                msg_info += msg + "\n"
                LOG.info(msg)
            except Exception as e:
                msg = "Failed to restore system-deploy snapshots: %s" % str(e)
                if system_deploy.get("to_k8s_version"):
                    LOG.exception(msg)
                    deploy_host_state.deploy_failed()
                    raise
                LOG.warning(msg)
                LOG.info("Falling-back to normal host-rollback procedure, since there is no K8s upgrade")

        msg = "Running software deploy host for %s (%s), force=%s, async_req=%s" % (
            hostname, ip, force, async_req)
        LOG.info(msg)
        audit_log_info(msg)

        if not is_major_release:
            if self.allow_insvc_patching:
                LOG.info("Allowing in-service patching")
                force = True
            self.copy_install_scripts()

        # Check if there is a major release deployment in progress
        # and set agent request parameters accordingly
        major_release = None
        additional_data = {}
        if is_major_release:
            upgrade_release = self.get_software_upgrade()
            major_release = upgrade_release["to_release"]
            force = False
            async_req = False
            msg = "Running major release deployment, major_release=%s, force=%s, async_req=%s, commit_id=%s" % (
                major_release, force, async_req, commit_id)
            msg_info += msg + "\n"
            LOG.info(msg)
            try:
                copy_pxeboot_update_file(major_release, rollback=rollback)
                copy_pxeboot_cfg_files(major_release)
            except Exception:
                LOG.error("Fail to start deploy host")
                deploy_host_state.deploy_failed()
                raise

        system_deploy = self._get_system_deploy()
        if system_deploy:
            additional_data["to_kubelet_version"] = system_deploy["to_k8s_version"]

        # Pass cgroup_v2_enabled to agent hooks so the standby
        # controller doesn't need direct DB access.
        # Default to 'true' if param not set (v2 is default for 26.10).
        if is_major_release:
            params = get_service_parameter(
                service='platform', section='config',
                name='cgroup_v2_enabled')
            if params:
                additional_data["cgroup_v2_enabled"] = params[0]['value']
                LOG.info("cgroup_v2_enabled=%s from service parameter"
                         % params[0]['value'])
            else:
                additional_data["cgroup_v2_enabled"] = "true"
                LOG.info("cgroup_v2_enabled not found in service parameters, "
                         "defaulting to 'true'")

        metapackages = self.release_collection.get_ordered_metapackages(
            filter_by_states=[states.DEPLOYING, states.REMOVING], tuple_format=True)
        if not metapackages:
            LOG.warning("No metapackages found in deploying/removing state during deploy host")

        self.hosts_lock.acquire()
        self.hosts[ip].install_pending = True
        self.hosts[ip].install_status = False
        self.hosts[ip].install_reject_reason = None
        self.hosts_lock.release()

        installreq = PatchMessageAgentInstallReq(additional_data)
        installreq.ip = ip
        installreq.force = force
        installreq.major_release = major_release
        installreq.metapackages = metapackages
        installreq.commit_id = commit_id
        installreq.encode()
        self.socket_lock.acquire()
        installreq.send(self.sock_out)
        self.socket_lock.release()

        if async_req:
            # async_req install requested, so return now
            msg = "Host deployment request sent to %s." % self.hosts[ip].hostname
            msg_info += msg + "\n"
            LOG.info("host-install async_req: %s", msg)
            # TODO(bqian) update deploy state to deploy-host

        # Now we wait, up to ten mins. future enhancement: Wait on a condition
        resp_rx = False
        max_time = time.time() + 600
        success = True
        # NOTE(bqian) loop below blocks REST API service (slow thread)
        # Consider remove.
        while time.time() < max_time:
            self.hosts_lock.acquire()
            if ip not in self.hosts:
                # The host aged out while we were waiting
                self.hosts_lock.release()
                success = False
                msg = "Agent expired while waiting: %s" % ip
                msg_error += msg + "\n"
                LOG.error("Error in host-install: %s", msg)
                break

            if not self.hosts[ip].install_pending:
                # We got a response
                resp_rx = True
                if self.hosts[ip].install_status:
                    msg = "Host deployment was successful on %s." % self.hosts[ip].hostname
                    msg_info += msg + "\n"
                    LOG.info("host-install: %s", msg)
                elif self.hosts[ip].install_reject_reason:
                    msg = "Host deployment rejected by %s. %s" % (
                        self.hosts[ip].hostname,
                        self.hosts[ip].install_reject_reason)
                    msg_error += msg + "\n"
                    LOG.error("Error in host-install: %s", msg)
                    success = False
                else:
                    msg = "Host deployment failed on %s." % self.hosts[ip].hostname
                    msg_error += msg + "\n"
                    LOG.error("Error in host-install: %s", msg)
                    success = False

                self.hosts_lock.release()
                break

            self.hosts_lock.release()

            time.sleep(0.5)

        if not resp_rx:
            msg = "Timeout occurred while waiting response from %s." % ip
            msg_error += msg + "\n"
            LOG.error("Error in host-install: %s", msg)
            success = False

        if not success:
            deploy_host_state.deploy_failed()
            raise SoftwareError(msg_error)

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    @require_deploy_state([DEPLOY_STATES.START_DONE, DEPLOY_STATES.HOST, DEPLOY_STATES.HOST_FAILED],
                          "Current deployment ({state.value}) is not ready to deploy host")
    def software_deploy_host_api(self, hostname, force, async_req=False):
        return self._deploy_host(hostname, force, async_req)

    @require_deploy_state([DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE,
                           DEPLOY_STATES.HOST_ROLLBACK, DEPLOY_STATES.HOST_ROLLBACK_FAILED],
                          "Current deployment ({state.value}) is not ready to rollback host")
    def software_deploy_host_rollback_api(self, hostname, force, async_req=False):
        return self._deploy_host(hostname, force, async_req, rollback=True)

    def drop_host(self, host_ip, sync_nbr=True):
        msg_info = ""
        msg_warning = ""
        msg_error = ""

        ip = host_ip

        self.hosts_lock.acquire()
        # If not in hosts table, maybe a hostname was used instead
        if host_ip not in self.hosts:
            try:
                # Because the host may be getting dropped due to deletion,
                # we may be unable to do a hostname lookup. Instead, we'll
                # iterate through the table here.
                for host in list(self.hosts):
                    if host_ip == self.hosts[host].hostname:
                        ip = host
                        break

                if ip not in self.hosts:
                    # Translated successfully, but IP isn't in the table.
                    # Raise an exception to drop out to the failure handling
                    raise SoftwareError("Host IP (%s) not in table" % ip)
            except Exception:
                self.hosts_lock.release()
                msg = "Unknown host specified: %s" % host_ip
                msg_error += msg + "\n"
                LOG.error("Error in drop-host: %s", msg)
                return dict(info=msg_info, warning=msg_warning, error=msg_error)

        msg = "Running drop-host for %s (%s)" % (host_ip, ip)
        LOG.info(msg)
        audit_log_info(msg)

        del self.hosts[ip]
        for patch_id in list(self.interim_state):
            if ip in self.interim_state[patch_id]:
                self.interim_state[patch_id].remove(ip)

        self.hosts_lock.release()

        if sync_nbr:
            sync_msg = PatchMessageDropHostReq()
            sync_msg.ip = ip
            self.socket_lock.acquire()
            sync_msg.send(self.sock_out)
            self.socket_lock.release()

        return dict(info=msg_info, warning=msg_warning, error=msg_error)

    def check_releases_state(self, release_ids, state):
        """check all releases to be in the specified state"""
        all_matched = True

        for release_id in release_ids:
            release = self.release_collection.get_release_by_id(release_id)
            if release is None:
                all_matched = False
                break

            if release.state != state:
                all_matched = False
                break
        return all_matched

    def is_available(self, release_ids):
        return self.check_releases_state(release_ids, states.AVAILABLE)

    def is_deployed(self, release_ids):
        return self.check_releases_state(release_ids, states.DEPLOYED)

    def is_committed(self, release_ids):
        return self.check_releases_state(release_ids, states.COMMITTED)

    # NOTE(bqian) report_app_dependencies function not being called?
    # which means self.app_dependencies will always be empty and file
    # app_dependency_filename will never exist?
    def report_app_dependencies(self, patch_ids, **kwargs):
        """
        Handle report of application dependencies
        """
        if "app" not in kwargs:
            raise ReleaseInvalidRequest

        appname = kwargs.get("app")

        LOG.info("Handling app dependencies report: app=%s, patch_ids=%s",
                 appname, ','.join(patch_ids))

        if len(patch_ids) == 0:
            if appname in self.app_dependencies:
                del self.app_dependencies[appname]
        else:
            self.app_dependencies[appname] = patch_ids

        try:
            tmpfile, tmpfname = tempfile.mkstemp(
                prefix=app_dependency_basename,
                dir=constants.SOFTWARE_STORAGE_DIR)

            os.write(tmpfile, json.dumps(self.app_dependencies).encode())
            os.close(tmpfile)

            os.rename(tmpfname, app_dependency_filename)
        except Exception:
            LOG.exception("Failed in report_app_dependencies")
            raise SoftwareFail("Internal failure")

        return True

    # NOTE(bqian) unused function query_app_dependencies
    def query_app_dependencies(self):
        """
        Query application dependencies
        """
        data = self.app_dependencies

        return dict(data)

    def is_host_next_to_be_deployed_api(self, hostname):
        is_major_release = ReleaseState(release_state=states.DEPLOYING).is_major_release_deployment()
        deploy_state = DeployState.get_deploy_state()
        # If there's no deploy in progress return False
        if deploy_state is None:
            return False
        is_rollback_action = deploy_state in [DEPLOY_STATES.HOST_ROLLBACK, DEPLOY_STATES.ACTIVATE_ROLLBACK_PENDING,
                                              DEPLOY_STATES.HOST_ROLLBACK_FAILED, DEPLOY_STATES.ACTIVATE_ROLLBACK_DONE,
                                              DEPLOY_STATES.ACTIVATE_ROLLBACK_FAILED]
        try:
            validate_host_deploy_order(hostname, is_major_release, is_rollback_action)
            return True
        except SoftwareServiceError:
            return False
        except Exception as err:
            msg_error = "Error to check deploy order"
            LOG.exception("%s: %s" % (msg_error, err))
            return False

    def deploy_host_list(self):
        deploy_hosts = self.db_api_instance.get_deploy_host()
        deploy = self.db_api_instance.get_deploy_all()
        if not deploy:
            return []
        deploy = deploy[0]

        deploy_host_list = []
        for host in deploy_hosts:
            state = host.get("state")
            deploy_host = {
                "hostname": host.get("hostname"),
                "software_release": deploy.get("from_release"),
                "target_release": deploy.get("to_release") if state else None,
                "reboot_required": deploy.get("reboot_required") if state else None,
                "pre_upgrade_deploy": deploy.get("pre_upgrade_deploy", False),
                "host_state": state
            }
            deploy_host_list.append(deploy_host)
        return deploy_host_list

    def manage_software_alarm(self, alarm_id, alarm_state, entity_instance_id, **kwargs):
        try:
            if alarm_id not in constants.SOFTWARE_ALARMS:
                raise Exception("Unknown software alarm '%s'." % alarm_id)

            # deal with the alarm clear scenario
            if alarm_state == fm_constants.FM_ALARM_STATE_CLEAR:
                LOG.info("Clearing alarm: %s for %s" % (alarm_id, entity_instance_id))
                self.fm_api.clear_fault(alarm_id, entity_instance_id)
                return

            # if not clear alarm scenario, create the alarm
            alarm_data = constants.SOFTWARE_ALARMS.get(alarm_id)
            # update the alarm_data if it is present in kwargs
            if kwargs:
                for data in alarm_data:
                    if data in kwargs.keys():
                        alarm_data[data] = kwargs[data]

            alarm = fm_api.Fault(
                alarm_id=alarm_id,
                alarm_state=alarm_state,
                entity_type_id=alarm_data.get("entity_type_id"),
                entity_instance_id=entity_instance_id,
                severity=alarm_data.get("severity"),
                reason_text=alarm_data.get("reason_text"),
                alarm_type=alarm_data.get("alarm_type"),
                probable_cause=alarm_data.get("probable_cause"),
                proposed_repair_action=alarm_data.get("proposed_repair_action"),
                service_affecting=alarm_data.get("service_affecting"),
            )
            LOG.info("Raising alarm: %s for %s" % (alarm_id, entity_instance_id))
            self.fm_api.set_fault(alarm)
        except Exception as e:
            LOG.exception("Failed to manage alarm %s with action %s: %s" % (
                alarm_id, alarm_state, str(e)
            ))

    def get_out_of_sync_alarm(self):
        """Get the out-of-sync alarm instance from fm_api"""
        return self.fm_api.get_fault(fm_constants.FM_ALARM_ID_SW_UPGRADE_DEPLOY_STATE_OUT_OF_SYNC,
                                     constants.ALARM_INSTANCE_ID_OUT_OF_SYNC)

    def create_clean_up_deployment_alarm(self, target_state):
        """
        Creates the 900.022 alarm to warn the user to clean up the deployment data remaining for the specified release
        version.

        """
        if target_state in [DEPLOY_STATES.COMPLETED, DEPLOY_STATES.HOST_ROLLBACK_DONE]:
            is_major_release = ReleaseState(release_state=states.DEPLOYING).is_major_release_deployment()
            # Do not create in case of patch release.
            if not is_major_release:
                return
            reason_text = constants.SOFTWARE_ALARMS[fm_constants.FM_ALARM_ID_USM_CLEANUP_DEPLOYMENT_DATA]["reason_text"]
            self.manage_software_alarm(fm_constants.FM_ALARM_ID_USM_CLEANUP_DEPLOYMENT_DATA,
                                       fm_constants.FM_ALARM_STATE_SET,
                                       "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST, constants.CONTROLLER_FLOATING_HOSTNAME),
                                       reason_text=reason_text)

    def handle_deploy_state_out_of_sync_alarm(self):
        """
        Handle the deploy state out of sync alarm.
        If deploy state is in sync, clear the alarm.
        If not, raise the alarm.
        """
        is_in_sync = is_deploy_state_in_sync()

        try:

            has_out_of_sync_alarm = self.get_out_of_sync_alarm()

            if has_out_of_sync_alarm and is_in_sync:
                # There was an out of sync alarm raised, but local software.json is in sync,
                # we clear the alarm
                self.manage_software_alarm(
                    alarm_id=fm_constants.FM_ALARM_ID_SW_UPGRADE_DEPLOY_STATE_OUT_OF_SYNC,
                    alarm_state=fm_constants.FM_ALARM_STATE_CLEAR,
                    entity_instance_id=constants.ALARM_INSTANCE_ID_OUT_OF_SYNC
                )
                LOG.info("Deploy state became in sync, clearing the deploy out of sync alarm")
            elif (not has_out_of_sync_alarm) and (not is_in_sync):
                # There was no out of sync alarm raised, but local software.json is not in sync,
                # we raise the alarm
                self.manage_software_alarm(
                    alarm_id=fm_constants.FM_ALARM_ID_SW_UPGRADE_DEPLOY_STATE_OUT_OF_SYNC,
                    alarm_state=fm_constants.FM_ALARM_STATE_SET,
                    entity_instance_id=constants.ALARM_INSTANCE_ID_OUT_OF_SYNC
                )
                LOG.info("Deploy state became out of sync, raising the deploy out of sync alarm")
            else:
                if has_out_of_sync_alarm:
                    LOG.info("Deploy state out of sync alarm already raised")
                if not is_in_sync:
                    LOG.info("Deploy state is out of sync")

        except Exception as ex:
            LOG.exception("Failed in handling deploy state sync. Error: %s" % str(ex))

    def _get_software_upgrade(self):
        """
        Get the current software upgrade from/to versions and state
        :return: dict of from_release, to_release and state
        """

        all_deploy = self.db_api_instance.get_deploy_all()

        if not all_deploy:
            return None

        deploy = all_deploy[0]
        from_maj_min_release = utils.get_major_release_version(deploy.get("from_release"))
        to_maj_min_release = utils.get_major_release_version(deploy.get("to_release"))
        state = deploy.get("state")
        pre_upgrade_deploy = deploy.get("pre_upgrade_deploy", False)

        return {
            "from_release": from_maj_min_release,
            "to_release": to_maj_min_release,
            "state": state,
            "pre_upgrade_deploy": pre_upgrade_deploy,
        }

    def check_upgrade_in_progress(self):
        """
        Check if major release upgrade is in progress
        """
        _upgrade_in_progress = False
        upgrade_release = self._get_software_upgrade()
        if not upgrade_release:
            return _upgrade_in_progress

        # Pre-upgrade-deploy is always a patch operation, not an upgrade
        if upgrade_release.get("pre_upgrade_deploy"):
            return False

        from_release = version.Version(upgrade_release["from_release"])
        to_release = version.Version(upgrade_release["to_release"])
        if (from_release.major != to_release.major) or (from_release.minor != to_release.minor):
            _upgrade_in_progress = True
        return _upgrade_in_progress

    def get_software_upgrade(self):
        return self._get_software_upgrade()

    def get_all_software_host_upgrade(self):
        """
        Get all software host upgrade from/to versions and state
        :return: list of dict of hostname, current_sw_version, target_sw_version and host_state
        """
        deploy = self._get_software_upgrade()
        deploy_hosts = self.db_api_instance.get_deploy_host()

        if deploy is None or deploy_hosts is None:
            return None

        from_maj_min_release = deploy.get("from_release")
        to_maj_min_release = deploy.get("to_release")

        all_host_upgrades = []
        for deploy_host in deploy_hosts:
            all_host_upgrades.append({
                "hostname": deploy_host.get("hostname"),
                "current_sw_version": to_maj_min_release if deploy_host.get(
                    "state") == states.DEPLOYED else from_maj_min_release,
                "target_sw_version": to_maj_min_release,
                "host_state": deploy_host.get("state")
            })

        return all_host_upgrades

    def get_one_software_host_upgrade(self, hostname):
        """
        Get the given software host upgrade from/to versions and state
        :param hostname: hostname
        :return: array of dict of hostname, current_sw_version, target_sw_version and host_state
        """

        all_host_upgrades = self.get_all_software_host_upgrade()

        if not all_host_upgrades:
            return None

        for host_upgrade in all_host_upgrades:
            if host_upgrade.get("hostname") == hostname:
                return [host_upgrade]

        return None

    def is_host_active_controller(self):
        """
        Check if current host is active controller by checking if floating ip is assigned
        to the host
        :return: True if it is active controller, False otherwise
        """
        if not os.path.exists(INITIAL_CONFIG_COMPLETE_FLAG):
            return False

        floating_mgmt_ip = utils.gethostbyname(constants.CONTROLLER_FLOATING_HOSTNAME)
        if not floating_mgmt_ip:
            return False

        ip_family = utils.get_management_family()
        mgmt_iface = cfg.get_mgmt_iface()

        host_mgmt_ip_list = utils.get_iface_ip(mgmt_iface, ip_family)
        return floating_mgmt_ip in host_mgmt_ip_list if host_mgmt_ip_list else False

    def set_interruption_fail_state(self):
        """
        Set the host failed state after an interruption based on current deployment state
        """
        deploy = DeployState.get_instance()
        deploy_state = deploy.get_deploy_state()
        if (self.is_host_active_controller() and
                os.path.exists(INITIAL_CONFIG_COMPLETE_FLAG) and
                deploy_state in INTERRUPTION_RECOVERY_STATES):
            LOG.info("Failing stale deployment in '%s' state", deploy_state.value)
            if deploy_state == DEPLOY_STATES.START:
                deploy.start_failed()
            elif deploy_state == DEPLOY_STATES.ACTIVATE:
                deploy.activate_failed()
            elif deploy_state == DEPLOY_STATES.ACTIVATE_ROLLBACK:
                deploy.activate_rollback_failed()
            elif deploy_state in [DEPLOY_STATES.HOST, DEPLOY_STATES.HOST_ROLLBACK]:
                for host in self.db_api_instance.get_deploy_host():
                    hostname = host["hostname"]
                    deploy_host = DeployHostState(hostname)
                    if deploy_host.get_deploy_host_state() in [
                        DEPLOY_HOST_STATES.DEPLOYING,
                        DEPLOY_HOST_STATES.ROLLBACK_DEPLOYING
                    ]:
                        LOG.info("Failing stale host deployment for %s", hostname)
                        deploy_host.deploy_failed()


class PatchControllerApiThread(threading.Thread):
    def __init__(self):
        threading.Thread.__init__(self)
        self.wsgi = None
        self.name = "PatchControllerApiThread"

    def run(self):
        global thread_death

        host = "127.0.0.1"
        port = cfg.api_port

        try:
            # In order to support IPv6, server_class.address_family must be
            # set to the correct address family.  Because the unauthenticated
            # API always uses IPv4 for the loopback address, the address_family
            # variable cannot be set directly in the WSGIServer class, so a
            # local subclass needs to be created for the call to make_server,
            # where the correct address_family can be specified.
            class server_class(simple_server.WSGIServer):
                pass

            server_class.address_family = socket.AF_INET
            self.wsgi = simple_server.make_server(
                host, port,
                app.VersionSelectorApplication(),
                server_class=server_class)

            self.wsgi.timeout = api_socket_timeout
            global keep_running
            while keep_running and not thread_death.is_set():
                try:
                    self.wsgi.handle_request()
                except socket.timeout:
                    # Idle timeout: just loop to re-check keep_running/thread_death
                    pass
                except Exception as ex:
                    LOG.exception("%s: error during request processing: %s", self.name, ex)
                    thread_death.set()
                    break

        except Exception as ex:
            # Log all exceptions
            LOG.exception("%s: error: %s" % (self.name, str(ex)))
            thread_death.set()
        finally:
            if self.wsgi:
                try:
                    # release the port immediately after the thread exits
                    self.wsgi.server_close()
                except Exception:
                    pass

    def kill(self):
        # Must run from other thread
        if self.wsgi is not None:
            self.wsgi.shutdown()


class PatchControllerAuthApiThread(threading.Thread):
    def __init__(self, port):
        threading.Thread.__init__(self)
        # LOG.info ("Initializing Authenticated API thread")
        self.wsgi = None
        self.port = port
        self.name = f"PatchControllerAuthApiThread_{port}"

    def run(self):
        global thread_death
        global keep_running
        host = CONF.auth_api_bind_ip
        if host is None:
            host = utils.get_versioned_address_all()
        try:
            # Can only launch authenticated server post-config
            while not os.path.exists(VOLATILE_CONTROLLER_CONFIG_COMPLETE):
                if thread_death.is_set() or not keep_running:
                    LOG.info("%s exiting before config complete (shutdown signaled).", self.name)
                    return
                LOG.info("Authorized API: Waiting for controller config complete.")
                time.sleep(5)

            LOG.info("Authorized API: Initializing")

            # In order to support IPv6, server_class.address_family must be
            # set to the correct address family.  Because the unauthenticated
            # API always uses IPv4 for the loopback address, the address_family
            # variable cannot be set directly in the WSGIServer class, so a
            # local subclass needs to be created for the call to make_server,
            # where the correct address_family can be specified.
            class server_class(simple_server.WSGIServer):
                pass

            server_class.address_family = utils.get_management_family()
            self.wsgi = simple_server.make_server(
                host, self.port,
                auth_app.VersionSelectorApplication(),
                server_class=server_class)

            self.wsgi.timeout = api_socket_timeout

            while keep_running and not thread_death.is_set():
                try:
                    self.wsgi.handle_request()
                except socket.timeout:
                    # Idle timeout: just loop to re-check keep_running/thread_death
                    pass
                except Exception as ex:
                    LOG.exception("%s: error during request processing: %s", self.name, ex)
                    thread_death.set()
                    break

        except Exception as ex:
            # Log all exceptions
            LOG.exception("%s: error: %s" % (self.name, str(ex)))
            thread_death.set()
        finally:
            if self.wsgi:
                try:
                    # release the port immediately after the thread exits
                    self.wsgi.server_close()
                except Exception:
                    pass

    def kill(self):
        # Must run from other thread
        if self.wsgi is not None:
            self.wsgi.shutdown()

        LOG.info("%s exits as requested", self.name)
        global thread_death
        thread_death.set()


class PatchControllerMainThread(threading.Thread):
    def __init__(self):
        threading.Thread.__init__(self)
        # LOG.info ("Initializing Main thread")
        self.name = "PatchControllerMainThread"

    def run(self):
        global sc
        global thread_death

        # TODO(jvazhapp) Fix following temporary workaround
        # for eventlet issue resulting in error message:
        # 'Resolver configuration could not be read or
        # specified no nameservers eventlet fix version'
        with open('/etc/resolv.conf', 'a+') as f:
            f.seek(0)
            data = f.read()
            if "nameserver" not in data:
                f.writelines("nameserver 8.8.8.8")

        # Send periodic messages to the agents
        # We only can use one inverval
        SEND_MSG_INTERVAL_IN_SECONDS = 30.0

        sc.ignore_errors = os.environ.get('IGNORE_ERRORS', 'False')
        LOG.info("IGNORE_ERRORS execution flag is set: %s", sc.ignore_errors)

        LOG.info("software-controller-daemon is starting")

        LOG.info("%s is active controller: %s", sc.hostname, sc.is_host_active_controller())

        sc.set_interruption_fail_state()

        try:
            if sc.pre_bootstrap and cfg.get_mgmt_ip():
                sc.pre_bootstrap = False

            if sc.pre_bootstrap or os.path.isfile(INSTALL_LOCAL_FLAG):
                sc.install_local = True
            else:
                sc.install_local = False

            sock_in = sc.setup_socket()

            while sock_in is None:
                # Check every thirty seconds?
                # Once we've got a conf file, tied into packstack,
                # we'll get restarted when the file is updated,
                # and this should be unnecessary.
                time.sleep(30)
                sock_in = sc.setup_socket()

            # Ok, now we've got our socket. Let's start with a hello!
            sc.socket_lock.acquire()

            hello = PatchMessageHello()
            hello.send(sc.sock_out)

            hello_agent = PatchMessageHelloAgent()
            hello_agent.send(sc.sock_out)

            sc.socket_lock.release()

            # Send hello every thirty seconds
            hello_timeout = time.time() + SEND_MSG_INTERVAL_IN_SECONDS
            # Send deploy state update every thirty seconds
            deploy_state_update_timeout = time.time() + SEND_MSG_INTERVAL_IN_SECONDS
            remaining = int(SEND_MSG_INTERVAL_IN_SECONDS)

            agent_query_conns = []

            while True:
                # Check to see if any other thread has died
                if thread_death.is_set():
                    LOG.info("%s exits as thread death is detected.", self.name)
                    return

                # Check for in-service patch restart flag
                if os.path.exists(insvc_patch_restart_controller):
                    LOG.info("In-service patch restart flag detected. Exiting.")
                    global keep_running
                    keep_running = False
                    os.remove(insvc_patch_restart_controller)
                    thread_death.set()
                    return

                # If bootstrap is completed re-initialize sockets
                if sc.pre_bootstrap and cfg.get_mgmt_ip():
                    sc.pre_bootstrap = False

                    sock_in = sc.setup_socket()
                    while sock_in is None:
                        time.sleep(30)
                        sock_in = sc.setup_socket()

                    sc.socket_lock.acquire()

                    hello = PatchMessageHello()
                    hello.send(sc.sock_out)

                    hello_agent = PatchMessageHelloAgent()
                    hello_agent.send(sc.sock_out)

                    sc.socket_lock.release()
                    for s in agent_query_conns.copy():
                        agent_query_conns.remove(s)
                        s.shutdown(socket.SHUT_RDWR)
                        s.close()

                local_mode = sc.pre_bootstrap or os.path.isfile(INSTALL_LOCAL_FLAG)
                if local_mode and not sc.install_local:
                    sc.install_local = True
                elif not local_mode and sc.install_local:
                    sc.install_local = False

                inputs = [sc.sock_in] + agent_query_conns
                outputs = []

                rlist, wlist, xlist = select.select(
                    inputs, outputs, inputs, SEND_MSG_INTERVAL_IN_SECONDS)

                if (len(rlist) == 0 and
                        len(wlist) == 0 and
                        len(xlist) == 0):
                    # Timeout hit
                    sc.audit_socket()

                for s in rlist:
                    data = ''
                    addr = None
                    msg = None

                    if s == sc.sock_in:
                        # Receive from UDP
                        sc.socket_lock.acquire()
                        data, addr = s.recvfrom(65535)
                        sc.socket_lock.release()
                    else:
                        # Receive from TCP
                        while True:
                            try:
                                packet = s.recv(1024)
                            except socket.error:
                                LOG.exception("Socket error on recv")
                                data = ''
                                break

                            if packet:
                                data += packet.decode()

                                if data == '':
                                    break
                                try:
                                    json.loads(data)
                                    break
                                except ValueError:
                                    # Message is incomplete
                                    continue
                            else:
                                LOG.info('End of TCP message received')
                                break

                        if data == '':
                            # Connection dropped
                            agent_query_conns.remove(s)
                            s.close()
                            continue

                        # Get the TCP endpoint address
                        addr = s.getpeername()

                    try:
                        msgdata = json.loads(data)
                    except json.JSONDecodeError:
                        LOG.error("Failed to decode message from %s, "
                                  "discarding: %s", addr, data[:200])
                        continue

                    # For now, discard any messages that are not msgversion==1
                    if 'msgversion' in msgdata and msgdata['msgversion'] != 1:
                        continue

                    if 'msgtype' in msgdata:
                        if msgdata['msgtype'] == messages.PATCHMSG_HELLO:
                            msg = PatchMessageHello()
                        elif msgdata['msgtype'] == messages.PATCHMSG_HELLO_ACK:
                            msg = PatchMessageHelloAck()
                        elif msgdata['msgtype'] == messages.PATCHMSG_SYNC_REQ:
                            msg = PatchMessageSyncReq()
                        elif msgdata['msgtype'] == messages.PATCHMSG_SYNC_COMPLETE:
                            msg = PatchMessageSyncComplete()
                        elif msgdata['msgtype'] == messages.PATCHMSG_HELLO_AGENT_ACK:
                            msg = PatchMessageHelloAgentAck()
                        elif msgdata['msgtype'] == messages.PATCHMSG_QUERY_DETAILED_RESP:
                            msg = PatchMessageQueryDetailedResp()
                        elif msgdata['msgtype'] == messages.PATCHMSG_AGENT_INSTALL_RESP:
                            msg = PatchMessageAgentInstallResp()
                        elif msgdata['msgtype'] == messages.PATCHMSG_DROP_HOST_REQ:
                            msg = PatchMessageDropHostReq()
                        elif msgdata['msgtype'] == messages.PATCHMSG_DEPLOY_STATE_UPDATE:
                            msg = SoftwareMessageDeployStateUpdate()
                        elif msgdata['msgtype'] == messages.PATCHMSG_DEPLOY_STATE_UPDATE_ACK:
                            msg = SoftwareMessageDeployStateUpdateAck()
                        elif msgdata['msgtype'] == messages.PATCHMSG_DEPLOY_STATE_CHANGED:
                            msg = SWMessageDeployStateChanged()
                        elif msgdata['msgtype'] == messages.PATCHMSG_DEPLOY_DELETE_CLEANUP_RESP:
                            msg = SoftwareMessageDeployDeleteCleanupResp()
                        elif msgdata['msgtype'] == messages.PATCHMSG_CHECK_AGENT_ALIVE_RESP:
                            msg = SoftwareMessageCheckAgentAliveResp()
                        elif msgdata['msgtype'] == messages.PATCHMSG_RELEASE_STATE_UPDATE:
                            msg = SoftwareMessageReleaseStateUpdate()

                    if msg is None:
                        msg = messages.PatchMessage()

                    msg.decode(msgdata)
                    if s == sc.sock_in:
                        msg.handle(sc.sock_out, addr)
                    else:
                        msg.handle(s, addr)

                    # We can drop the connection after a query response
                    if msg.msgtype == messages.PATCHMSG_QUERY_DETAILED_RESP and s != sc.sock_in:
                        agent_query_conns.remove(s)
                        s.shutdown(socket.SHUT_RDWR)
                        s.close()

                while len(stale_hosts) > 0 and len(agent_query_conns) <= 5:
                    ip = stale_hosts.pop()
                    try:
                        agent_sock = socket.create_connection((ip, cfg.agent_port))
                        query = PatchMessageQueryDetailed()
                        query.send(agent_sock)
                        agent_query_conns.append(agent_sock)
                    except Exception:
                        # Put it back on the list
                        stale_hosts.append(ip)

                remaining = int(hello_timeout - time.time())
                if remaining <= 0 or remaining > int(SEND_MSG_INTERVAL_IN_SECONDS):
                    hello_timeout = time.time() + SEND_MSG_INTERVAL_IN_SECONDS
                    remaining = int(SEND_MSG_INTERVAL_IN_SECONDS)

                    sc.socket_lock.acquire()

                    hello = PatchMessageHello()
                    hello.send(sc.sock_out)

                    hello_agent = PatchMessageHelloAgent()
                    hello_agent.send(sc.sock_out)

                    sc.socket_lock.release()

                    # Age out neighbours
                    sc.controller_neighbours_lock.acquire()
                    nbrs = list(sc.controller_neighbours)
                    for n in nbrs:
                        # Age out controllers after 2 minutes
                        if sc.controller_neighbours[n].get_age() >= 120:
                            LOG.info("Aging out controller %s from table", n)
                            del sc.controller_neighbours[n]
                    sc.controller_neighbours_lock.release()

                    sc.hosts_lock.acquire()
                    nbrs = list(sc.hosts)
                    for n in nbrs:
                        # Age out hosts after 1 hour
                        if sc.hosts[n].get_age() >= 3600:
                            LOG.info("Aging out host %s from table", n)
                            del sc.hosts[n]
                            for patch_id in list(sc.interim_state):
                                if n in sc.interim_state[patch_id]:
                                    sc.interim_state[patch_id].remove(n)

                    sc.hosts_lock.release()

                deploy_state_update_remaining = int(deploy_state_update_timeout - time.time())
                # Only send the deploy state update from the active controller
                if deploy_state_update_remaining <= 0 or deploy_state_update_remaining > int(
                        SEND_MSG_INTERVAL_IN_SECONDS):
                    deploy_state_update_timeout = time.time() + SEND_MSG_INTERVAL_IN_SECONDS
                    deploy_state_update_remaining = int(
                        SEND_MSG_INTERVAL_IN_SECONDS)

                    if not is_simplex():
                        # Get out-of-sync alarm to request peer sync even if no deployment in progress
                        out_of_sync_alarm_fault = sc.get_out_of_sync_alarm()

                        # data sync always start only from the active controller
                        if utils.is_active_controller():
                            if out_of_sync_alarm_fault or is_deployment_in_progress():
                                sc.socket_lock.acquire()
                                try:
                                    deploy_state_update = SoftwareMessageDeployStateUpdate()
                                    deploy_state_update.send(sc.sock_out)
                                except Exception as e:
                                    LOG.exception("Failed to send deploy state update. Error: %s", str(e))
                                finally:
                                    sc.socket_lock.release()

                            if not sc.pre_bootstrap:
                                sc.handle_deploy_state_out_of_sync_alarm()

        except Exception as ex:
            # Log all exceptions
            LOG.exception("%s: error occurred during request processing: %s" % (self.name, str(ex)))
            thread_death.set()


def main():
    software_conf = constants.SOFTWARE_CONFIG_FILE_LOCAL

    pkg_feed = ('"http://controller:8080/updates/debian/rel-%s/ %s updates"'
                % (constants.STARLINGX_RELEASE, constants.DEBIAN_RELEASE))

    config = configparser.ConfigParser()
    config.read(software_conf)
    config.set("runtime", "package_feed", pkg_feed)
    with open(software_conf, "w+") as configfile:
        config.write(configfile)

    # The following call to CONF is to ensure the oslo config
    # has been called to specify a valid config dir.
    # Otherwise oslo_policy will fail when it looks for its files.
    CONF(
        (),  # Required to load an anonymous configuration
        default_config_files=['/etc/software/software.conf', ]
    )

    cfg.read_config()

    configure_logging()

    # daemon.pidlockfile.write_pid_to_pidfile(pidfile_path)

    global thread_death
    thread_death = threading.Event()

    # Set the TMPDIR environment variable to /scratch so that any modules
    # that create directories with tempfile will not use /tmp
    os.environ['TMPDIR'] = '/scratch'

    global sc
    sc = PatchController()

    LOG.info("launching")
    api_thread = PatchControllerApiThread()
    auth_api_thread = PatchControllerAuthApiThread(CONF.auth_api_port)
    auth_api_alt_thread = PatchControllerAuthApiThread(CONF.auth_api_alt_port)
    main_thread = PatchControllerMainThread()

    api_thread.start()
    auth_api_thread.start()
    auth_api_alt_thread.start()
    main_thread.start()

    thread_death.wait()
    global keep_running
    keep_running = False

    api_thread.join()
    auth_api_thread.join()
    auth_api_alt_thread.join()
    main_thread.join()
