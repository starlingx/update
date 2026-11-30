"""
Copyright (c) 2023-2026 Wind River Systems, Inc.

SPDX-License-Identifier: Apache-2.0

"""
import os

try:
    # The tsconfig module is only available at runtime
    import tsconfig.tsconfig as tsc

    INITIAL_CONFIG_COMPLETE_FLAG = os.path.join(
        tsc.PLATFORM_CONF_PATH, ".initial_config_complete")
except Exception:
    pass

from fm_api import constants as fm_constants
from tsconfig.tsconfig import SW_VERSION

# Network
ADDRESS_VERSION_IPV4 = 4
ADDRESS_VERSION_IPV6 = 6
LOOPBACK_INTERFACE_NAME = "lo"

# Availability and administrative
AVAILABILITY_ONLINE = 'online'
AVAILABILITY_AVAILABLE = 'available'
AVAILABILITY_DEGRADED = 'degraded'
ADMIN_LOCKED = 'locked'
ADMIN_UNLOCKED = 'unlocked'

# Hostnames
CONTROLLER_FLOATING_HOSTNAME = "controller"
CONTROLLER_0_HOSTNAME = '%s-0' % CONTROLLER_FLOATING_HOSTNAME
CONTROLLER_1_HOSTNAME = '%s-1' % CONTROLLER_FLOATING_HOSTNAME
PREBOOTSTRAP_HOSTNAME = 'localhost'

# Personalities
CONTROLLER = 'controller'
STORAGE = 'storage'
WORKER = 'worker'

# Region names
DISTRIBUTED_CLOUD_ROLE_SYSTEMCONTROLLER = 'systemcontroller'
DISTRIBUTED_CLOUD_ROLE_SUBCLOUD = 'subcloud'
SYSTEM_CONTROLLER_REGION = 'SystemController'

# DC
DC_VAULT_DIR = "/opt/dc-vault"
DC_VAULT_PLAYBOOK_DIR = "%s/playbooks" % DC_VAULT_DIR
DC_VAULT_LOADS_DIR = "%s/loads" % DC_VAULT_DIR

# Certificate
ENABLE_DEV_CERTIFICATE_PATCH_IDENTIFIER = 'ENABLE_DEV_CERTIFICATE'

# Software paths
SOFTWARE_STORAGE_DIR = "/opt/software"
SOFTWARE_METADATA_STORAGE_DIR = "%s/metadata" % SOFTWARE_STORAGE_DIR
SOFTWARE_CONFIG_FILE_LOCAL = "/etc/software/software.conf"
SOFTWARE_DEPLOY_FOLDER = "software-deploy"
SOFTWARE_JSON_FILE = "%s/software.json" % SOFTWARE_STORAGE_DIR
SYNCED_SOFTWARE_JSON_FILE = "%s/synced/software.json" % SOFTWARE_STORAGE_DIR
SYSTEM_DEPLOY_JSON_FILE = "%s/system_deploy.json" % SOFTWARE_STORAGE_DIR
SOFTWARE_SCRIPTS_DIR = "/opt/software/software-scripts"

# Component software paths
COMPONENT_SOFTWARE_STORAGE_DIR = "/opt/software/releases"
COMPONENT_SOFTWARE_METADATA_STORAGE_DIR = "%s/metadata" % COMPONENT_SOFTWARE_STORAGE_DIR
COMPONENT_SOFTWARE_JSON_FILE = "%s/software.json" % COMPONENT_SOFTWARE_STORAGE_DIR
COMPONENT_SYNCED_SOFTWARE_JSON_FILE = "%s/synced/software.json" % COMPONENT_SOFTWARE_STORAGE_DIR
# Decoder map from each hashed custom branch name to its component set, so a
# branch hash can be traced back to the metapackages it covers. An auditing
# aid; the names are deterministic and can always be recomputed from a
# component set.
CUSTOM_BRANCH_AUDIT_FILE = "%s/custom_branches.json" % SOFTWARE_STORAGE_DIR

# Deploy precheck return codes
RC_SUCCESS = 0
RC_UNHEALTHY = 3

# Script names
AGENT_HOOKS_SCRIPT = "agent_hooks.py"
DEPLOY_PRECHECK_SCRIPT = "deploy-precheck"
UPGRADE_UTILS_SCRIPT = "upgrade_utils.py"
DEPLOY_START_SCRIPT = "deploy-start"
REMOVE_TEMPORARY_DATA_SCRIPT = "remove-temporary-data"
MAJOR_RELEASE_UPLOAD_SCRIPT = "major-release-upload"
USM_LOAD_IMPORT_SCRIPT = "usm_load_import"
PATCH_SCRIPTS_STAGING_DIR = "/var/www/pages/updates/software-scripts"
PATCH_SCRIPTS_OVERRIDES_DIR = "/usr/local/usm/patch-scripts-overrides"
HOST_PRE_INSTALL_SCRIPT = "pre-install.sh"
HOST_POST_INSTALL_SCRIPT = "post-install.sh"

# Component script variables
HOST_SCRIPTS_TYPE = "host-scripts"
SUPPORT_SCRIPTS_TYPE = "support-scripts"
UPGRADE_SCRIPTS_TYPE = "upgrade-scripts"

# Status
STATUS_DEVELOPEMENT = 'DEV'
STATUS_OBSOLETE = 'OBS'
STATUS_RELEASED = 'REL'

# Patch status
PATCH_AGENT_STATE_IDLE = "idle"
PATCH_AGENT_STATE_INSTALLING = "installing"
PATCH_AGENT_STATE_INSTALL_FAILED = "install-failed"
PATCH_AGENT_STATE_INSTALL_REJECTED = "install-rejected"

# Patch
CHECKOUT_FOLDER = "checked_out_commit"
APPLY = "apply"
REMOVE = "remove"

# Feed
DEBIAN_RELEASE = "trixie"
DEBIAN_ORIGIN = "updates"
# os-release file used to detect the running system's Debian codename
OS_RELEASE_FILE = "/usr/lib/os-release"
FEED_DIR = "/var/www/pages/feed/"
FEED_OSTREE_BASE_DIR = "/var/www/pages/feed"
FEED_OSTREE_URL = "http://controller:8080/feed"
PACKAGE_FEED_DIR = "/var/www/pages/updates/debian"
UPGRADE_FEED_DIR = FEED_DIR
OSTREE_LOCK = "/run/.ostree_lock"

# Kickstart/miniboot
# Source path pattern inside the ostree deployment where the deb package installs kickstart files
# Full path: /var/www/pages/feed/rel-<version>/kickstart/
KICKSTART_FEED_SUBDIR = "kickstart"

# Ostree
OSTREE_BASE_DEPLOYMENT_DIR = "/ostree/deploy/debian/deploy/"
OSTREE_REF = "starlingx"
OSTREE_REMOTE = "debian"
OSTREE_AUX_REMOTE = "controller-feed"
OSTREE_AUX_REMOTE_PATH = "/ostree/repo"
OSTREE_HISTORY_NOT_FETCHED = "<< History beyond this commit not fetched >>"
OSTREE_REPO = 'ostree_repo'
SYSROOT_OSTREE_REF = "debian:starlingx"
OSTREE_CONFIG = "config"
OSTREE_GPG_VERIFY = "gpg-verify"
OSTREE_ACTIVE_DEPLOYMENT_TAG = "'* '"

# Sysroot
SYSROOT_OSTREE = "/sysroot/ostree/repo"
STAGING_DIR = "/sysroot/upgrade"
ROOT_DIR = "%s/sysroot" % STAGING_DIR

ETCD_PATH = "/opt/etcd"
ETCD_DIR_NAME = "db"
PLATFORM_PATH = "/opt/platform"
PLAYBOOKS_PATH = "/usr/share/ansible/stx-ansible/playbooks"
POSTGRES_PATH = "/var/lib/postgresql"
RABBIT_PATH = '/var/lib/rabbitmq'
TMP_DIR = "/tmp"

# EFI/Grub path
EFI_PATH = "/boot/efi/EFI/BOOT"
EFI_FILES_TO_COPY = ["bootx64.efi", "bootx64-nosig.efi", "grubx64.efi", "LockDown.efi", "LockDown.efi.sig",
                     "mmx64.efi", "grub.cfg"]
EFI_BKP_PATH = "/boot/efi/EFI/BOOT_BKP"
EFI_NEW_PATH = "/boot/efi/EFI/BOOT_NEW"
OSTREE_EFI_PATH = "/usr/lib/ostree-boot/efi/EFI/BOOT"
GRUB_CFG_PATH = "/var/pxeboot/pxelinux.cfg.files/grub.cfg.stx"

# Upgrade dirs
ARMADA = "armada"
CONFIG = "config"
DEPLOY = "deploy"
FLUXCD = "fluxcd"
HELM = "helm"
KEYRING = ".keyring"
PUPPET = "puppet"
SYSINV = "sysinv"
UPGRADE = "upgrade"
VIM = "nfv/vim"
DEPLOY_CLEANUP_FOLDERS_NAME = [ARMADA, CONFIG, DEPLOY, FLUXCD, HELM, KEYRING, PUPPET, SYSINV, VIM]

# Semantic
SEMANTIC_PREAPPLY = 'pre-apply'
SEMANTIC_PREREMOVE = 'pre-remove'
SEMANTIC_ACTIONS = [SEMANTIC_PREAPPLY, SEMANTIC_PREREMOVE]
SEMANTICS_DIR = "%s/semantics" % SOFTWARE_STORAGE_DIR

# Upload
ISO_EXTENSION = ".iso"
SIG_EXTENSION = ".sig"
PATCH_EXTENSION = ".patch"
SUPPORTED_UPLOAD_FILE_EXT = [ISO_EXTENSION, SIG_EXTENSION, PATCH_EXTENSION]
SCRATCH_DIR = "/scratch"
PRE_START_SCRIPT = "pre_start"
POST_START_SCRIPT = "post_start"
PRE_INSTALL_SCRIPT = "pre_install"
POST_INSTALL_SCRIPT = "post_install"
ACTIVATION_SCRIPTS = "activation_scripts"
PATCH_SCRIPTS = [PRE_START_SCRIPT, POST_START_SCRIPT, PRE_INSTALL_SCRIPT, POST_INSTALL_SCRIPT]

# Release
LOWEST_MAJOR_RELEASE_FOR_PATCH_SUPPORT = "24.09"
MAJOR_RELEASE = "%s.0"
RELEASE_GA_NAME = "starlingx-%s"
RELEASE_PREFIX = "rel"
STARLINGX_RELEASE = SW_VERSION
UNKNOWN_SOFTWARE_VERSION = "0.0.0"
PRE_UPGRADE_DEPLOY = "pre-upgrade-deploy"
PRESTAGE_SUFFIX = "prestage"
PUD_BRANCH_SUFFIX = "pud"

# Precheck constants
LICENSE_FILE = "/etc/platform/.license"
VERIFY_LICENSE_BINARY = "/usr/bin/verify-license"
VERSIONED_SCRIPTS_DIR = "%s/rel-%%s/bin/" % SOFTWARE_STORAGE_DIR
SUPPORT_SCRIPTS_DIR = "support-scripts"
PRECHECK_GENERIC_FAILURE = "Failed to perform deploy precheck. Internal error has occurred."
PRECHECK_ISSUES_DETECTED_FAILURE = ("The following issues have been detected, "
                                    "which prevents deploying the release.")
SYSTEM_HEALTHY = 'system_healthy'

WORKER_SUMMARY_DIR = "%s/summary" % SOFTWARE_STORAGE_DIR
WORKER_DATETIME_FORMAT = "%Y%m%dT%H%M%S%f"

# Sync
ALARM_INSTANCE_ID_OUT_OF_SYNC = "%s=%s" % (fm_constants.FM_ENTITY_TYPE_HOST,
                                           CONTROLLER_FLOATING_HOSTNAME)
LAST_IN_SYNC = "last_in_sync"
TIMEOUT_SYNC_API_CALL = 120

# System type/mode
SYSTEM_TYPE_ALL_IN_ONE = "All-in-one"
SYSTEM_MODE_SIMPLEX = "simplex"
SYSTEM_MODE_DUPLEX = "duplex"

# Software alarms
SOFTWARE_ALARMS = {
    fm_constants.FM_ALARM_ID_SW_UPGRADE_DEPLOY_STATE_OUT_OF_SYNC: {
        "entity_type_id": fm_constants.FM_ENTITY_TYPE_HOST,
        "severity": fm_constants.FM_ALARM_SEVERITY_MAJOR,
        "reason_text": "Software deployment data is out of sync",
        "alarm_type": fm_constants.FM_ALARM_TYPE_11,
        "probable_cause": fm_constants.ALARM_PROBABLE_CAUSE_65,
        "proposed_repair_action": "Wait for deployment to complete",
        "service_affecting": False,
    },
    fm_constants.FM_ALARM_ID_USM_DEPLOY_HOST_SUCCESS_RR: {
        "entity_type_id": fm_constants.FM_ENTITY_TYPE_HOST,
        "severity": fm_constants.FM_ALARM_SEVERITY_WARNING,
        "reason_text": ("Deploy host completed, unlock the host to apply "
                        "the new software release"),
        "alarm_type": fm_constants.FM_ALARM_TYPE_11,
        "probable_cause": fm_constants.ALARM_PROBABLE_CAUSE_65,
        "proposed_repair_action": "Unlock host",
        "service_affecting": True,
    },
    fm_constants.FM_ALARM_ID_USM_DEPLOY_HOST_FAILURE: {
        "entity_type_id": fm_constants.FM_ENTITY_TYPE_HOST,
        "severity": fm_constants.FM_ALARM_SEVERITY_MAJOR,
        "reason_text": "Deploy host failed, check logs for errors",
        "alarm_type": fm_constants.FM_ALARM_TYPE_11,
        "probable_cause": fm_constants.ALARM_PROBABLE_CAUSE_65,
        "proposed_repair_action": ("Check the logs for errors, fix the issues manually "
                                   "and retry"),
        "service_affecting": True,
    },
    fm_constants.FM_ALARM_ID_USM_CLEANUP_DEPLOYMENT_DATA: {
        "entity_type_id": fm_constants.FM_ENTITY_TYPE_HOST,
        "severity": fm_constants.FM_ALARM_SEVERITY_WARNING,
        "reason_text": "Deployment finished, delete to clean up the remaining deployment data",
        "alarm_type": fm_constants.FM_ALARM_TYPE_11,
        "probable_cause": fm_constants.ALARM_PROBABLE_CAUSE_65,
        "proposed_repair_action": "Delete deployment",
        "service_affecting": False
    }
}

# Metadata
BASE_TAG = "base"
CHECKSUM_TAG = "checksum"
CONTENTS_TAG = "contents"
COMMIT_DEFAULT_VALUE = "xxxBASECOMMITxxx"
COMMIT_TAG = "commit"
COMMIT1_TAG = "commit1"
NUMBER_OF_COMMITS_TAG = "number_of_commits"
OSTREE_TAG = "ostree"
PREPATCHED_ISO_TAG = "prepatched_iso"
REQUIRES_TAG = "requires"
ORIGINAL_COMMIT_TAG = "original_commit"
UPGRADE_REQUIRED_PATCH_TAG = "upgrade_required_patch"
# Upgrade metadata (supported_upgrades) inside an ostree commit
UPGRADE_METADATA_OSTREE_PATH = "/usr/rootdirs/opt/upgrades/metadata.xml"
# Directory inside an ostree commit holding one sub-dir per supported k8s version
K8S_VERSIONS_OSTREE_PATH = "/usr/local/kubernetes"
K8S_RELEASES_TAG = "k8s_releases"
K8S_RELEASE_TAG = "k8s_release"
METAPACKAGES_TAG = "metapackages"
PRE_UPGRADE_DEPLOY_TAG = "pre_upgrade_deploy"

# Flags
INSTALL_LOCAL_FLAG = "/opt/software/.install_local"
REBOOT_REQUIRED = "reboot_required"
USM_UPGRADE_IN_PROGRESS_FLAG = os.path.join(tsc.PLATFORM_CONF_PATH, ".usm_upgrade_in_progress")
UPGRADE_DO_NOT_USE_FQDN_FLAG = os.path.join(tsc.PLATFORM_CONF_PATH, ".upgrade_do_not_use_fqdn")

# Host software agent
MAX_OSTREE_DEPLOY_RETRIES = 5

# Precheck timeout
PRECHECK_RESULT_VALID_PERIOD = 300

# Logging
LOG_DEFAULT_FORMAT = ('%(asctime)s.%(msecs)03d USM - %(exec)s [%(process)s:%(thread)d]: '
                      '%(filename)s(%(lineno)s): %(levelname)s: %(message)s')
SOFTWARE_API_SUPPRESS_PATTERNS = [
    r"GET /v1/deploy/software_upgrade",
]
SOFTWARE_API_MAX_LENGTH = 240

# Reserved_words
RESERVED_WORDS_SET = {"OS_AUTH_TOKEN", "OS_AUTH_TYPE", "OS_AUTH_URL", "OS_ENDPOINT_TYPE", "OS_IDENTITY_API_VERSION",
                      "OS_INTERFACE", "OS_PASSWORD", "OS_PROJECT_DOMAIN_ID", "OS_PROJECT_DOMAIN_NAME", "OS_PROJECT_ID",
                      "OS_PROJECT_NAME", "OS_REGION_NAME", "OS_SERVICE_TOKEN", "OS_USERNAME", "OS_USER_DOMAIN_NAME",
                      "OS_SERVICE_TYPE", "OS_TENANT_ID", "OS_TENANT_NAME", "OS_USER_DOMAIN_ID", "STX_AUTH_TYPE",
                      "SYSTEM_API_VERSION", "SYSTEM_URL"}

# Mount bind
READ_ONLY_PERMISSION = "ro,noatime"
READ_WRITE_PERMISSION = "rw,noatime"
ETC = "/etc"
USR = "/usr"
USR_ETC = "/usr/etc"

# Software-agent
BEFORE_REBOOT = "before-reboot"
AFTER_REBOOT = "after-reboot"

# Combined Platform and K8s rollback
CONTAINERD_CONFIG_TOML = "/etc/containerd/config.toml"
CONTAINERD_CONFIG_TOML_BKP = "%s.bkp" % CONTAINERD_CONFIG_TOML
KUBERNETES_MANIFESTS_DIR = "/etc/kubernetes/manifests"
KUBERNETES_MANIFESTS_BKP = "%s.bkp" % KUBERNETES_MANIFESTS_DIR
K8S_CONTROL_PLANE_BACKUPS_DIR = "/opt/backups/k8s-control-plane"
