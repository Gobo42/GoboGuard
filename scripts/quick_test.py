import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class QuickTests(unittest.TestCase):
    def test_group_readable_profiles_and_private_legacy_profiles_parse(self):
        source = Path(__file__).with_name("goboguard-quick").read_text()
        functions = source.split("# ~~ function override insertion point ~~")[0]
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            work = Path(work)
            config = work / "wgtest.conf"
            config.write_text("[Interface]\nPrivateKey = fixture\nAddress = 10.66.0.1/24\n")
            script = work / "parse.bash"
            # Isolate file-mode policy without requiring a root test process.
            script.write_text(functions + '\nstat() { if [[ $1 == -c && $2 == %u ]]; then echo 0; else command stat "$@"; fi; }\nparse_options "$1"\n')
            for mode, valid in ((0o640, True), (0o600, True), (0o660, False),
                                (0o650, False), (0o644, False)):
                config.chmod(mode)
                result = subprocess.run(["bash", str(script), str(config)], capture_output=True)
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    def test_save_writes_group_readable_configuration(self):
        source = Path(__file__).with_name("goboguard-quick").read_text()
        functions = source.split("# ~~ function override insertion point ~~")[0]
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            work = Path(work)
            config = work / "wgtest.conf"
            config.write_text("[Interface]\nPrivateKey = fixture\n")
            config.chmod(0o640)
            script = work / "save.bash"
            script.write_text(functions + '\nip() { echo "wgtest  UP  10.66.0.1/24"; }\nresolvconf() { return 0; }\nwg() { printf "[Interface]\\nPrivateKey = fixture\\n"; }\nINTERFACE=wgtest\nCONFIG_FILE="$1"\nsave_config\n')
            subprocess.run(["bash", str(script), str(config)], check=True, capture_output=True)
            self.assertEqual(config.stat().st_mode & 0o777, 0o640)
            self.assertIn("Address = 10.66.0.1/24", config.read_text())

    def test_forced_userspace_and_failed_preflight(self):
        source = Path(__file__).with_name("goboguard-quick").read_text()
        functions = source.split("# ~~ function override insertion point ~~")[0]
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            work = Path(work)
            log = work / "commands"
            stub = work / "daemon"
            stub.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$TEST_LOG"\n[[ $1 != --check-config ]]\n')
            stub.chmod(0o755)
            functions = functions.replace("/usr/local/bin/goboguard", str(stub))
            script = work / "test.bash"
            script.write_text(functions + '\nINTERFACE=wgtest\nadd_if\n')
            env = dict(os.environ, TEST_LOG=str(log), TMPDIR="/build/tmp")
            subprocess.run(["bash", str(script)], env=env, check=True, capture_output=True)
            self.assertEqual(log.read_text().splitlines(), ["wgtest"])
            # No host network commands are executed in this harness.
            script.write_text(functions + '\nINTERFACE=wgtest\nCONFIG_FILE=fixture\nip() { return 1; }\ncmd_up\n')
            result = subprocess.run(["bash", str(script)], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ["wgtest", "--check-config fixture"])

    def test_down_refuses_unowned_interface(self):
        source = Path(__file__).with_name("goboguard-quick").read_text()
        functions = source.split("# ~~ function override insertion point ~~")[0]
        with tempfile.TemporaryDirectory(dir="/build/tmp") as work:
            script = Path(work) / "test.bash"
            marker = Path(work) / "missing"
            functions = functions.replace('/run/goboguard/$INTERFACE.pid', str(marker))
            script.write_text(functions + '\nINTERFACE=wgtest\nip() { echo unsafe-network-change; }\ncmd_down\n')
            result = subprocess.run(["bash", str(script)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"unsafe-network-change", result.stdout)


if __name__ == "__main__":
    unittest.main()
