import importlib.util
import os
from pathlib import Path
import tempfile
import struct
import tarfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("package", Path(__file__).with_name("package.py"))
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PackagingTests(unittest.TestCase):
    def test_hybrid_build_settings_need_no_native_toolchain(self):
        with patch.dict(os.environ, {"CC": "/missing-c-compiler", "PKG_CONFIG": "/missing-pkg-config"}):
            for arch in ("amd64", "arm64"):
                try:
                    flags, env = package.build_settings(arch, "hybrid")
                except OSError as error:
                    self.fail("hybrid still requires a native build tool: " + str(error))
                self.assertEqual(env["CGO_ENABLED"], "0")
                self.assertEqual(env["GOARCH"], arch)
                self.assertEqual(flags, ["-tags=goboguard_mlkem"])
                info = package.build_information(arch, "hybrid", flags, env)
                self.assertEqual(info["mlkem_provider"], "crypto/mlkem")
                self.assertNotIn("openssl", info)

    def test_documentation_images_are_packaged_without_local_notes(self):
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            root = Path(work, "source")
            for part in ("scripts", "config", "systemd", "LICENSES",
                         "docs/images", "docs/superpowers/specs"):
                (root / part).mkdir(parents=True)
            for name, contents in {
                "version.go": 'const Version = "0.2.0"\n',
                "README.md": "[Operations](docs/operations.md)\n",
                "LICENSE": "test license\n",
                "scripts/goboguard-quick": "#!/bin/bash\n",
                "scripts/goboguard-config": "#!/usr/bin/env python3\n",
                "systemd/goboguard@.service": "[Service]\n",
                "docs/operations.md": "![Graph](images/hybrid-throughput.png)\n",
                "docs/superpowers/specs/private.md": "local-only notes\n",
            }.items():
                (root / name).write_text(contents)
            image = b"\x89PNG\r\n\x1a\nfixture"
            (root / "docs/images/hybrid-throughput.png").write_bytes(image)
            args = ["package.py", "--output-dir", str(Path(work, "output"))]
            with patch.object(package, "ROOT", root), patch.object(package.sys, "argv", args), patch.object(package, "build_settings", return_value=([], {})), patch.object(package, "build_information", return_value={}), patch.object(package, "verify_executable"), patch.object(package.subprocess, "run"):
                package.main()
            path = next(Path(work, "output").glob("*.tar.gz"))
            with tarfile.open(path) as archive:
                names = archive.getnames()
                self.assertIn("goboguard/docs/operations.md", names)
                self.assertIn("goboguard/bin/goboguard-config", names)
                self.assertIn("goboguard/docs/images/hybrid-throughput.png", names)
                self.assertEqual(archive.extractfile("goboguard/docs/images/hybrid-throughput.png").read(), image)
                self.assertFalse(any(package.protected_path(name) for name in names))
            self.assertTrue(path.with_name(path.name + ".sha256").is_file())

    def test_hybrid_publication_uses_archive_name(self):
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            args = ["package.py", "--key-exchange", "hybrid", "--output-dir", work]
            with patch.object(package.sys, "argv", args), patch.object(package, "build_settings", return_value=([], {})), patch.object(package, "build_information", return_value={"key_exchange": "hybrid"}), patch.object(package, "verify_executable"), patch.object(package.subprocess, "run"):
                package.main()
            archives = list(Path(work).glob("goboguard_*_linux_amd64_hybrid.tar.gz"))
            self.assertEqual(len(archives), 1)
            expected = archives[0]
            self.assertTrue(expected.with_name(expected.name + ".sha256").is_file())
            self.assertEqual({p.name for p in Path(work).iterdir()}, {expected.name, expected.name + ".sha256"})
            with tarfile.open(expected) as archive:
                for name in ("wg0.conf.example", "goboguard.conf.example"):
                    self.assertEqual(archive.getmember("goboguard/config/" + name).mode, 0o640)
                self.assertTrue(all(m.mode == 0o750 for m in archive.getmembers() if m.isdir()))
                for name in ("configuration.md", "operations.md", "how-it-works.md",
                             "images/hybrid-throughput.png"):
                    self.assertIn("goboguard/docs/" + name, archive.getnames())

    def test_compiled_modes_and_static_elf(self):
        self.assertNotEqual(package.archive_name("0.2.0", "amd64", "classic"), package.archive_name("0.2.0", "amd64", "hybrid"))
        classic, classic_env = package.build_settings("amd64", "classic")
        self.assertEqual(classic_env["CGO_ENABLED"], "0")
        self.assertIn("-tags=", classic)
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            path = Path(work, "binary")
            elf = bytearray(120)
            elf[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<H", elf, 18, 62)
            struct.pack_into("<Q", elf, 32, 64)
            struct.pack_into("<HH", elf, 54, 56, 1)
            path.write_bytes(elf)
            package.verify_executable(path, "amd64")
            with self.assertRaises(ValueError):
                package.verify_executable(path, "arm64")
            for segment in (2, 3):
                struct.pack_into("<I", elf, 64, segment)
                path.write_bytes(elf)
                with self.assertRaises(ValueError):
                    package.verify_executable(path, "amd64")

    def test_directory_arguments_and_overwrite_refusal(self):
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            original = Path.cwd()
            os.chdir(work)
            try:
                for name in ("relative", "existing", "absolute"):
                    path = Path(work, name)
                    if name == "existing":
                        path.mkdir()
                    for suffix in ("", "/", "///"):
                        for value in (name, str(path)):
                            self.assertEqual(package.output_directory(value + suffix), path)
                source = Path(work, "source")
                source.write_bytes(b"distribution")
                target = Path(work, "relative", "goboguard.tar.gz")
                info = package.publish(source, target)
                self.assertTrue(os.path.samestat(info, target.stat()))
                with self.assertRaises(FileExistsError):
                    package.publish(source, target)
                self.assertEqual(target.read_bytes(), b"distribution")
                link = Path(work, "link")
                link.symlink_to(Path(work, "existing"))
                for value in (str(link), str(link) + "/", str(link) + "/child///"):
                    with self.assertRaises(ValueError):
                        package.output_directory(value)
                self.assertEqual(package.output_directory("/"), Path("/"))
            finally:
                os.chdir(original)

    def test_archive_root_and_sidecar(self):
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            work = Path(work)
            root = work / "goboguard"
            root.mkdir()
            (root / "README.md").write_text("test distribution\n")
            archive = work / "goboguard.tar.gz"
            package.archive_tree(root, archive)
            self.assertTrue(package.verify_archive(archive))
            sidecar = package.checksum(archive)
            self.assertTrue(sidecar.read_text().endswith("  goboguard.tar.gz\n"))

    def test_local_agent_files_cannot_be_distributed(self):
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            work = Path(work)
            root = work / "goboguard"
            root.mkdir()
            (root / "AGENTS.md").write_text("local instructions")
            with self.assertRaises(ValueError):
                package.archive_tree(root, work / "invalid.tar.gz")


if __name__ == "__main__":
    unittest.main()
