#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
import io
import os
import re
import subprocess
import tarfile
import xml.etree.ElementTree as ElementTree

from software_client import constants
from software_client.exc import ReleaseFileError

ISOINFO_TIMEOUT = 120  # seconds
PATCH_METADATA_TAR = "metadata.tar"
PATCH_METADATA_XML = "metadata.xml"
PATCH_SOFTWARE_TAR = "software.tar"
# Metadata in a metapackage .deb, e.g. ./usr/local/share/metapackages/27.03.1/infra/metadata.xml
METAPACKAGE_METADATA_PATTERN = re.compile(r'(^|/)metapackages/[^/]+/[^/]+/metadata\.xml$')


class _MetapackageError(Exception):
    """A metapackage .deb of a patch cannot be read"""


def _isoinfo(iso_path, *args):
    """Run isoinfo on an ISO (Rock Ridge names) and return its output"""
    try:
        return subprocess.check_output(["isoinfo", "-R", "-i", iso_path] + list(args),
                                       stderr=subprocess.PIPE, timeout=ISOINFO_TIMEOUT)
    except FileNotFoundError:
        raise ReleaseFileError("isoinfo command not found")
    except subprocess.CalledProcessError as e:
        raise ReleaseFileError("isoinfo failed for %s: %s"
                               % (iso_path, e.stderr.decode(errors="replace").strip()))
    except subprocess.TimeoutExpired:
        raise ReleaseFileError("isoinfo timed out for %s" % iso_path)


def _parse_xml(xml, path):
    try:
        return ElementTree.fromstring(xml)
    except ElementTree.ParseError as e:
        raise ReleaseFileError("Invalid release metadata in %s: %s" % (path, e))


def _sw_version_key(xml, path):
    """Sort key for product metadata: its sw_version as a tuple of ints"""
    sw_version = _parse_xml(xml, path).findtext("sw_version") or ""
    try:
        return tuple(int(n) for n in sw_version.split("."))
    except ValueError:
        raise ReleaseFileError("Invalid sw_version '%s' in %s" % (sw_version, path))


def _read_iso_metadata(iso_path):
    """
    Read the release metadata of an ISO without mounting it
    :param iso_path: ISO file
    :return: (metadata xml, True if it is release metadata, with the release id,
        or False for the build metadata of a pre-USM ISO)
    """
    files = _isoinfo(iso_path, "-f").decode(errors="replace").splitlines()
    # Product metadata, e.g. /upgrades/starlingx-26.10.100-metadata.xml
    product_files = [f for f in files if re.match(r'^/upgrades/[a-zA-Z]+-[\d.]+-metadata\.xml$', f)]
    if product_files:
        metadata = [_isoinfo(iso_path, "-x", f) for f in product_files]
        if len(metadata) == 1:
            return metadata[0], True
        # Use the highest sw_version
        return max(metadata, key=lambda xml: _sw_version_key(xml, iso_path)), True
    # Pre-USM ISO: only upgrades/metadata.xml, with the major release
    if "/upgrades/metadata.xml" in files:
        return _isoinfo(iso_path, "-x", "/upgrades/metadata.xml"), False
    raise ReleaseFileError("No release metadata found in /upgrades/ of %s" % iso_path)


def _read_deb_metadata(deb):
    """Read the metapackage metadata.xml of a .deb (an ar archive), or None"""
    if not deb.startswith(b"!<arch>\n"):
        raise _MetapackageError("not an ar archive")
    offset = 8
    while offset + 60 <= len(deb):
        # 60 byte member header: name at 0, size at 48, data padded to an even size
        name = deb[offset:offset + 16].strip().decode(errors="replace")
        try:
            size = int(deb[offset + 48:offset + 58])
        except ValueError:
            raise _MetapackageError("invalid header of %s" % name)
        offset += 60
        if name.startswith("data.tar"):
            try:
                with tarfile.open(fileobj=io.BytesIO(deb[offset:offset + size])) as data:
                    for item in data:
                        if item.isfile() and METAPACKAGE_METADATA_PATTERN.search(item.name):
                            return data.extractfile(item).read()
            except tarfile.TarError as e:
                # e.g. a data.tar.zst, which tarfile does not read
                raise _MetapackageError("cannot read %s: %s" % (name, e))
            return None
        offset += size + size % 2
    return None


def _read_metapackages(software_tar):
    """
    Read the metadata of the metapackages of software.tar, by metapackage name.
    A .deb that cannot be read gives a _MetapackageError instead of its metadata:
    it is only an error if the reboot required rule needs that metapackage.
    """
    metapackages = {}
    with tarfile.open(fileobj=software_tar, mode="r|*") as software:
        for member in software:
            name = os.path.basename(member.name)
            # Same naming as the software package: meta-<metapackage>_<version>.deb
            if name.startswith("meta-") and name.endswith(".deb"):
                try:
                    metadata = _read_deb_metadata(software.extractfile(member).read())
                except _MetapackageError as e:
                    metadata = _MetapackageError("%s: %s" % (name, e))
                if metadata:
                    metapackages[name[5:].split("_")[0]] = metadata
    return metapackages


# The reboot required rule is the one of SWRelease.reboot_required in the
# software package (RR of software list), with the same functions


def _is_product_release(root):
    """A product release has metapackages, as SWRelease.is_product_release"""
    return root.find("metapackages") is not None


def _legacy_based_rr(root):
    """Reboot required of a legacy release, as SWRelease._legacy_based_rr"""
    return root.findtext("reboot_required") == "Y"


def _metapackage_based_rr(root, metapackages, path):
    """Reboot required of a product release, as SWRelease._metapackage_based_rr"""
    rr_values = []
    for name in (pkg.text for pkg in root.findall("metapackages/pkg")):
        metapackage = metapackages.get(name)
        if isinstance(metapackage, _MetapackageError):
            raise ReleaseFileError("Cannot read the metapackages of %s: %s" % (path, metapackage))
        metapackage = _parse_xml(metapackage, path) if metapackage else None
        # A metapackage without reboot_required is not taken into account
        if metapackage is not None and metapackage.find("reboot_required") is not None:
            rr_values.append(metapackage.findtext("reboot_required"))
    # No metapackage data to decide on, default to reboot required
    if not rr_values:
        return True
    # Reboot required if any metapackage requires it
    return "Y" in rr_values


def _reboot_required(root, metapackages, path):
    """Whether a patch requires a reboot, as SWRelease.reboot_required"""
    if _is_product_release(root):
        return _metapackage_based_rr(root, metapackages, path)
    return _legacy_based_rr(root)


def _read_patch_metadata(patch_path):
    """
    Read the release metadata of a patch, without extracting it to disk
    :param patch_path: patch file
    :return: (metadata xml, True if the patch requires a reboot)
    """
    # Stream the archive once: metadata.tar and software.tar can come in any
    # order. The reading stops after the release metadata of a legacy patch,
    # or after both for a product release, so a large extra.tar after them,
    # as in the kernel patches, is not read.
    metadata = root = metapackages = None
    try:
        with tarfile.open(patch_path, "r|*") as patch:
            for member in patch:
                name = os.path.normpath(member.name)
                if name == PATCH_METADATA_TAR:
                    with tarfile.open(fileobj=patch.extractfile(member), mode="r|*") as metadata_tar:
                        for item in metadata_tar:
                            if os.path.normpath(item.name) == PATCH_METADATA_XML:
                                metadata = metadata_tar.extractfile(item).read()
                                root = _parse_xml(metadata, patch_path)
                                break
                    if root is None:
                        break
                elif name == PATCH_SOFTWARE_TAR:
                    metapackages = _read_metapackages(patch.extractfile(member))
                if root is not None and (not _is_product_release(root) or metapackages is not None):
                    break
    except tarfile.TarError as e:
        raise ReleaseFileError("Invalid patch file %s: %s" % (patch_path, e))
    except OSError as e:
        raise ReleaseFileError("Cannot read patch file %s: %s" % (patch_path, e))
    if root is None:
        raise ReleaseFileError("metadata.xml not found in %s" % patch_path)
    if metapackages is None and _is_product_release(root):
        raise ReleaseFileError("software.tar not found in %s" % patch_path)
    return metadata, _reboot_required(root, metapackages, patch_path)


def get_release_info(path):
    """
    Get the release info of a local ISO or patch file.
    This only reads the metadata. It does not verify the file signature,
    so do not use the result to decide that the file is valid.
    :param path: ISO or patch file
    :return: dict with file, type, release_id, sw_version, prepatched_iso
        and reboot_required
    """
    if not os.path.isfile(path):
        raise ReleaseFileError("File not found: %s" % path)

    ext = os.path.splitext(path)[1].lower()
    if ext == constants.ISO_EXTENSION:
        file_type = "iso"
        metadata, has_release_metadata = _read_iso_metadata(path)
        # As in software list: a release uploaded from an ISO requires a reboot
        reboot_required = True
    elif ext == constants.PATCH_EXTENSION:
        file_type = "patch"
        metadata, reboot_required = _read_patch_metadata(path)
        # The release metadata of a patch always has the release id
        has_release_metadata = True
    else:
        raise ReleaseFileError("Unsupported file type: %s" % path)

    root = _parse_xml(metadata, path)

    if not has_release_metadata:
        sw_version = root.findtext("version")
        if not sw_version:
            raise ReleaseFileError("No version in /upgrades/metadata.xml of %s" % path)
        # The major release (MM.mm) is the GA release MM.mm.0
        if re.match(r'^\d+\.\d+$', sw_version):
            sw_version += ".0"
        return {"file": path, "type": file_type, "release_id": constants.RELEASE_GA_NAME % sw_version,
                "sw_version": sw_version, "prepatched_iso": None, "reboot_required": reboot_required}

    release_id = root.findtext("id")
    if not release_id:
        raise ReleaseFileError("No release id in the metadata of %s" % path)

    # A missing prepatched_iso tag means False
    prepatched_iso = None
    if file_type == "iso":
        prepatched_iso = root.findtext(constants.PREPATCHED_ISO_TAG) == "Y"

    return {"file": path, "type": file_type, "release_id": release_id,
            "sw_version": root.findtext("sw_version"), "prepatched_iso": prepatched_iso,
            "reboot_required": reboot_required}


def get_release_info_list(paths):
    """
    Get the release info of several ISO and patch files. .sig files are skipped.
    :param paths: list of files
    :return: list of dicts, with {"file", "error"} for a file that cannot be read
    """
    results = []
    for path in paths:
        if path.lower().endswith(constants.SIG_EXTENSION):
            continue
        try:
            results.append(get_release_info(path))
        except ReleaseFileError as e:
            results.append({"file": path, "error": str(e)})
    return results
