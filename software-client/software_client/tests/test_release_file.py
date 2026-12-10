#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
import contextlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from software_client import release_file
from software_client import software_release_id
from software_client.exc import ReleaseFileError

PREPATCHED_ISO_XML = b"""<product>
  <id>starlingx-26.10.100</id>
  <sw_version>26.10.100</sw_version>
  <prepatched_iso>Y</prepatched_iso>
</product>"""

GA_ISO_XML = b"""<product>
  <id>starlingx-27.03.0</id>
  <sw_version>27.03.0</sw_version>
  <prepatched_iso>N</prepatched_iso>
</product>"""

LEGACY_ISO_XML = b"""<patch>
  <id>starlingx-26.03.200</id>
  <sw_version>26.03.200</sw_version>
  <prepatched_iso>Y</prepatched_iso></patch>"""

BUILD_XML = b"<build><version>26.10</version></build>"

PATCH_XML = b"""<product>
  <id>starlingx-26.10.100</id>
  <sw_version>26.10.100</sw_version>
</product>"""


def make_tar(files, mode="w"):
    """Content of a tar archive with the files of a {name: content} dict"""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode=mode) as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def make_deb(name, metadata_xml, data=None, data_name="data.tar.xz"):
    """A metapackage .deb in the real layout: an ar archive with data.tar.xz"""
    path = "./usr/local/share/metapackages/27.03.1/%s/metadata.xml" % name
    if data is None:
        data = make_tar({path: metadata_xml} if metadata_xml else {}, "w:xz")
    deb = b"!<arch>\n"
    for member, content in (("debian-binary", b"2.0\n"), ("control.tar.xz", make_tar({}, "w:xz")),
                            (data_name, data)):
        deb += ("%-16s%-12s%-6s%-6s%-8s%-10s`\n" % (member, 0, 0, 0, 644, len(content))).encode()
        deb += content + b"\n" * (len(content) % 2)
    return deb


def product_patch_xml(metapackages, extra_content=""):
    """Release metadata of a product release patch, as built by patch-builder"""
    return ("<product><id>starlingx-27.03.1</id><sw_version>27.03.1</sw_version>"
            "<metapackages>%s</metapackages><extra_content>%s</extra_content></product>"
            % ("".join("<pkg>%s</pkg>" % mp for mp in metapackages), extra_content)).encode()


def metapackage_xml(reboot_required, deployable):
    return ("<metapackage><reboot_required>%s</reboot_required><deployable>%s</deployable>"
            "</metapackage>" % (reboot_required, deployable)).encode()


def make_patch(path, metadata_xml=PATCH_XML, extra=b"", metapackages=None, debs=None, order=None):
    """Build a patch in the real layout: a gzip tar with software.tar, metadata.tar
    and, for a kernel patch, extra.tar. metapackages is a {name: metadata xml} dict.
    """
    debs = dict(debs or {}, **{"meta-%s_27.03.1_all.deb" % mp: make_deb(mp, xml)
                               for mp, xml in (metapackages or {}).items()})
    debs["sysinv_1.0-1_all.deb"] = b"not a metapackage"
    members = {"software.tar": make_tar(debs), "extra.tar": extra,
               "metadata.tar": make_tar({"metadata.xml": metadata_xml} if metadata_xml is not None else {})}
    order = order or ["software.tar", "metadata.tar"] + (["extra.tar"] if extra else [])
    with open(path, "wb") as f:
        f.write(make_tar({name: members[name] for name in order}, "w:gz"))


class TestReleaseFile(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir)

    def _file(self, name, content=b""):
        path = os.path.join(self.tmpdir, name)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def _patch(self, name="starlingx-26.10.100.patch", **kwargs):
        path = os.path.join(self.tmpdir, name)
        make_patch(path, **kwargs)
        return path

    def _iso(self, files):
        """An ISO file whose isoinfo output is mocked from {path: content}"""
        def isoinfo(_iso_path, *args):
            if "-f" in args:
                return "\n".join(files).encode()
            return files[args[args.index("-x") + 1]]
        patcher = mock.patch.object(release_file, "_isoinfo", side_effect=isoinfo)
        patcher.start()
        self.addCleanup(patcher.stop)
        return self._file("test.iso")

    # ISO

    def test_prepatched_iso(self):
        iso = self._iso({"/upgrades/starlingx-26.10.100-metadata.xml": PREPATCHED_ISO_XML,
                         "/upgrades/metadata.xml": BUILD_XML})
        self.assertEqual({"file": iso, "type": "iso", "release_id": "starlingx-26.10.100",
                          "sw_version": "26.10.100", "prepatched_iso": True, "reboot_required": True},
                         release_file.get_release_info(iso))

    def test_ga_iso(self):
        iso = self._iso({"/upgrades/starlingx-27.03.0-metadata.xml": GA_ISO_XML})
        info = release_file.get_release_info(iso)
        # A release uploaded from an ISO requires a reboot, as in software list
        self.assertEqual((False, True), (info["prepatched_iso"], info["reboot_required"]))

    def test_legacy_iso(self):
        iso = self._iso({"/upgrades/starlingx-26.03.200-metadata.xml": LEGACY_ISO_XML})
        info = release_file.get_release_info(iso)
        self.assertEqual(("starlingx-26.03.200", True), (info["release_id"], info["prepatched_iso"]))

    def test_iso_without_prepatched_tag(self):
        iso = self._iso({"/upgrades/starlingx-27.03.0-metadata.xml":
                         b"<product><id>starlingx-27.03.0</id></product>"})
        self.assertIs(False, release_file.get_release_info(iso)["prepatched_iso"])

    def test_iso_with_several_product_files(self):
        # The highest sw_version is used
        iso = self._iso({"/upgrades/starlingx-26.10.0-metadata.xml":
                         b"<product><id>starlingx-26.10.0</id><sw_version>26.10.0</sw_version></product>",
                         "/upgrades/starlingx-26.10.100-metadata.xml": PREPATCHED_ISO_XML,
                         "/upgrades/starlingx-26.10.20-metadata.xml":
                         b"<product><id>starlingx-26.10.20</id><sw_version>26.10.20</sw_version></product>"})
        self.assertEqual("starlingx-26.10.100", release_file.get_release_info(iso)["release_id"])

    def test_pre_usm_iso(self):
        iso = self._iso({"/upgrades/metadata.xml": BUILD_XML})
        self.assertEqual({"file": iso, "type": "iso", "release_id": "starlingx-26.10.0",
                          "sw_version": "26.10.0", "prepatched_iso": None, "reboot_required": True},
                         release_file.get_release_info(iso))

    def test_iso_without_release_metadata(self):
        # A metapackage metadata file is not a product metadata file
        iso = self._iso({"/upgrades/infra_27.03.0-metadata.xml": GA_ISO_XML})
        self.assertRaisesRegex(ReleaseFileError, "No release metadata",
                               release_file.get_release_info, iso)

    def test_isoinfo_errors(self):
        iso = self._file("test.iso")
        for error, message in ((FileNotFoundError, "isoinfo command not found"),
                               (subprocess.CalledProcessError(1, "isoinfo", stderr=b"bad iso"), "bad iso"),
                               (subprocess.TimeoutExpired("isoinfo", 1), "timed out")):
            with self.subTest(message=message), \
                    mock.patch.object(release_file.subprocess, "check_output", side_effect=error):
                self.assertRaisesRegex(ReleaseFileError, message, release_file.get_release_info, iso)

    # Patch

    def test_patch(self):
        patch = self._patch()
        self.assertEqual({"file": patch, "type": "patch", "release_id": "starlingx-26.10.100",
                          "sw_version": "26.10.100", "prepatched_iso": None, "reboot_required": False},
                         release_file.get_release_info(patch))

    def test_patch_read_stops_at_metadata_tar(self):
        # A legacy or product patch cut off inside its last extra.tar is still read
        for metadata_xml, expected in ((PATCH_XML, ("starlingx-26.10.100", False)),
                                       (product_patch_xml(["infra"]), ("starlingx-27.03.1", False))):
            with self.subTest(expected=expected):
                patch = self._patch(metadata_xml=metadata_xml, extra=os.urandom(2 * 1024 * 1024),
                                    metapackages={"infra": metapackage_xml("N", "Y")})
                with open(patch, "r+b") as f:
                    f.truncate(os.path.getsize(patch) // 2)
                info = release_file.get_release_info(patch)
                self.assertEqual(expected, (info["release_id"], info["reboot_required"]))

    def test_patch_without_metadata_xml(self):
        self.assertRaisesRegex(ReleaseFileError, "metadata.xml not found",
                               release_file.get_release_info, self._patch(metadata_xml=None))

    @unittest.skipIf(os.geteuid() == 0, "root can read files with mode 000")
    def test_patch_unreadable(self):
        patch = self._patch("unreadable.patch")
        os.chmod(patch, 0)
        self.addCleanup(os.chmod, patch, 0o644)
        results = release_file.get_release_info_list([patch, self._patch()])
        self.assertIn("Cannot read patch file", results[0]["error"])
        self.assertEqual("starlingx-26.10.100", results[1]["release_id"])

    def test_patch_not_a_tar(self):
        self.assertRaisesRegex(ReleaseFileError, "Invalid patch file",
                               release_file.get_release_info, self._file("x.patch", b"not a tar"))

    # Reboot required, same rule as software list (ReleaseData.reboot_required)

    def _reboot_required(self, metadata_xml, **kwargs):
        patch = self._patch(metadata_xml=metadata_xml, **kwargs)
        return release_file.get_release_info(patch)["reboot_required"]

    def test_reboot_required_of_product_patch(self):
        no_rr, rr, not_deployable = metapackage_xml("N", "Y"), metapackage_xml("Y", "Y"), metapackage_xml("N", "N")
        for case, metapackages, expected in (
                ("a metapackage requires a reboot", {"infra": no_rr, "base": rr}, True),
                ("no reboot and one deployable", {"infra": no_rr, "base": not_deployable}, False),
                # deployable does not tell whether a reboot is required
                ("no reboot and no metapackage deployable", {"infra": not_deployable}, False),
                ("no metapackage with reboot_required",
                 {"infra": b"<metapackage><deployable>Y</deployable></metapackage>"}, True),
                ("metapackage without metadata skipped", {"infra": no_rr, "base": None}, False),
                ("metapackage without reboot_required skipped",
                 {"infra": no_rr, "base": b"<metapackage><deployable>N</deployable></metapackage>"}, False)):
            for order in (None, ["metadata.tar", "software.tar"]):
                with self.subTest(case=case, order=order):
                    self.assertIs(expected, self._reboot_required(
                        product_patch_xml(sorted(metapackages)), metapackages=metapackages, order=order))
        # A metapackage not listed in the release metadata is ignored
        self.assertIs(False, self._reboot_required(product_patch_xml(["infra"]),
                                                   metapackages={"infra": no_rr, "other": rr}))

    def test_reboot_required_of_kernel_and_legacy_patch(self):
        legacy = b"<patch><id>starlingx-24.09.100</id><sw_version>24.09.100</sw_version>%s</patch>"
        kernel = {"base": metapackage_xml("Y", "N")}
        for case, kwargs, expected in (
                # A kernel patch is a product release: its metapackages require a reboot
                ("kernel patch",
                 {"metadata_xml": product_patch_xml(["base"], "<item>ostree_repo</item>"),
                  "metapackages": kernel, "extra": b"kernel"}, True),
                ("kernel patch, extra.tar first",
                 {"metadata_xml": product_patch_xml(["base"], "<item>ostree_repo</item>"),
                  "metapackages": kernel, "extra": b"kernel",
                  "order": ["extra.tar", "metadata.tar", "software.tar"]}, True),
                # extra_content can hold any content, e.g. a script of an in-service patch
                ("in-service patch with extra content",
                 {"metadata_xml": product_patch_xml(["infra"], "<item>01-restart-services.py</item>"),
                  "metapackages": {"infra": metapackage_xml("N", "Y")}, "extra": b"script"}, False),
                ("legacy patch, reboot required", {"metadata_xml": legacy % b"<reboot_required>Y</reboot_required>"},
                 True),
                # As SWRelease._legacy_based_rr: only "Y" requires a reboot
                ("legacy patch, no reboot_required tag", {"metadata_xml": legacy % b""}, False),
                ("legacy patch, empty reboot_required", {"metadata_xml": legacy % b"<reboot_required/>"}, False),
                ("legacy patch, lowercase reboot_required",
                 {"metadata_xml": legacy % b"<reboot_required>y</reboot_required>"}, False),
                ("legacy patch, in-service, with extra content",
                 {"metadata_xml": legacy % b"<reboot_required>N</reboot_required>"
                                           b"<extra_content><item>01-restart-services.py</item></extra_content>",
                  "extra": b"script"}, False)):
            with self.subTest(case=case):
                self.assertIs(expected, self._reboot_required(**kwargs))

    def test_reboot_required_errors(self):
        product = product_patch_xml(["infra"])
        zst_deb = make_deb("infra", None, data=b"zstd data", data_name="data.tar.zst")
        for kwargs, message in (({"order": ["metadata.tar"]}, "software.tar not found"),
                                ({"debs": {"meta-infra_27.03.1_all.deb": b"not a deb"}},
                                 "metapackages of .*meta-infra_27.03.1_all.deb: not an ar archive"),
                                ({"debs": {"meta-infra_27.03.1_all.deb": zst_deb}}, "cannot read data.tar.zst"),
                                ({"metapackages": {"infra": b"<metapackage>"}}, "Invalid release metadata")):
            with self.subTest(message=message):
                self.assertRaisesRegex(ReleaseFileError, message, release_file.get_release_info,
                                       self._patch(metadata_xml=product, **kwargs))

    def test_metapackages_not_needed_are_not_checked(self):
        # software.tar is read before the release metadata, so a metapackage
        # .deb that cannot be read is only an error if the rule needs it
        legacy = b"<patch><id>starlingx-24.09.100</id><reboot_required>N</reboot_required></patch>"
        bad_deb = {"meta-infra_27.03.1_all.deb": b"not a deb"}
        listed = {"metapackages": {"base": metapackage_xml("N", "Y")}}
        for case, kwargs, expected in (
                ("legacy patch, corrupt metapackage", {"metadata_xml": legacy, "debs": bad_deb}, False),
                ("product patch, corrupt metapackage not listed",
                 dict(listed, metadata_xml=product_patch_xml(["base"]), debs=bad_deb), False)):
            with self.subTest(case=case):
                self.assertIs(expected, self._reboot_required(**kwargs))

    # Invalid input

    def test_invalid_metadata(self):
        for xml, message in ((b"<product><id>", "Invalid release metadata"),
                             (b"<product></product>", "No release id")):
            with self.subTest(message=message):
                self.assertRaisesRegex(ReleaseFileError, message,
                                       release_file.get_release_info, self._patch(metadata_xml=xml))

    def test_invalid_file(self):
        for path, message in ((os.path.join(self.tmpdir, "missing.iso"), "File not found"),
                              (self._file("x.txt"), "Unsupported file type")):
            with self.subTest(message=message):
                self.assertRaisesRegex(ReleaseFileError, message, release_file.get_release_info, path)

    # Several files and CLI

    def test_release_info_list(self):
        missing = os.path.join(self.tmpdir, "missing.iso")
        results = release_file.get_release_info_list([missing, self._file("x.sig"), self._patch()])
        self.assertEqual(2, len(results))
        self.assertIn("File not found", results[0]["error"])
        self.assertEqual("starlingx-26.10.100", results[1]["release_id"])

    def test_cli(self):
        for files, rc in (([self._patch()], 0),
                          ([os.path.join(self.tmpdir, "missing.patch"), self._patch()], 1)):
            with self.subTest(rc=rc):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(rc, software_release_id.main(files))
                self.assertEqual(release_file.get_release_info_list(files), json.loads(out.getvalue()))
