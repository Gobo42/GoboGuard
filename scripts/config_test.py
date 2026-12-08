import importlib.machinery
import importlib.util
import ipaddress
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("goboguard-config")


def module():
    loader = importlib.machinery.SourceFileLoader("config_generator", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    result = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = result
    loader.exec_module(result)
    return result


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir="/build/tmp")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)

    def run_tool(self, *args, ok=True):
        result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.work,
                                stdin=subprocess.DEVNULL, text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
        return result

    def write(self, name, text):
        path = self.work / name
        path.write_text(text)
        path.chmod(0o600)
        return path

    def bootstrap(self, address="10.66.0.1/24"):
        self.run_tool("--non-interactive", "--server-address", address)
        return self.work / "server.conf"

    def make_pair(self, address="10.66.0.1/24"):
        server = self.bootstrap(address)
        original = server.read_bytes()
        self.run_tool("--endpoint", "vpn.example.net:443", "--non-interactive")
        self.assertTrue(server.read_bytes().startswith(original))
        return server, self.work / "client.conf"

    def test_bootstrap_allocate_next_client_and_noop(self):
        server, client = self.make_pair()
        self.assertIn("Address = 10.66.0.2/32", client.read_text())
        self.assertEqual(server.stat().st_mode & 0o777, 0o640)
        self.assertEqual(client.stat().st_mode & 0o777, 0o640)
        before = (server.read_bytes(), client.read_bytes(), server.stat().st_ino, client.stat().st_ino)
        self.run_tool()
        self.assertEqual(before, (server.read_bytes(), client.read_bytes(), server.stat().st_ino, client.stat().st_ino))
        client.rename(self.work / "first-client.conf")
        self.run_tool("--endpoint", "vpn.example.net:443")
        self.assertIn("Address = 10.66.0.3/32", client.read_text())
        self.assertEqual(server.read_text().count("[Peer]"), 2)

    def test_new_server_appends_without_replacing_client_identity_or_peers(self):
        server, client = self.make_pair()
        original = client.read_bytes()
        server.rename(self.work / "first-server.conf")
        self.run_tool("--server-address", "10.66.0.3/24", "--endpoint", "second.example.net:444", "--listen-port", "444")
        self.assertTrue(client.read_bytes().startswith(original))
        self.assertEqual(client.read_text().count("[Peer]"), 2)
        self.assertIn("AllowedIPs = 10.66.0.3/32", client.read_text())
        self.run_tool()

    def test_missing_script_answers_and_invalid_answers_leave_files_unchanged(self):
        server = self.bootstrap()
        before = server.read_bytes()
        for args in ((), ("--endpoint", "bad host:443"), ("--endpoint", "vpn.test:0"),
                     ("--endpoint", "vpn.test:65536"), ("--endpoint", "999.999.999.999:443"),
                     ("--endpoint", "vpn.test:443\nPostUp = bad")):
            self.run_tool(*args, ok=False)
            self.assertEqual(server.read_bytes(), before)
            self.assertFalse((self.work / "client.conf").exists())

    def test_existing_client_route_or_endpoint_conflicts_refuse_without_changes(self):
        server, client = self.make_pair()
        server.unlink()
        before = client.read_bytes()
        for address, endpoint in (("10.66.0.1/24", "second.test:443"),
                                  ("10.66.0.3/24", "vpn.example.net:443"),
                                  ("10.77.0.1/24", "second.test:443")):
            self.run_tool("--server-address", address, "--endpoint", endpoint, ok=False)
            self.assertEqual(client.read_bytes(), before)
            self.assertFalse(server.exists())

    def test_tampered_pair_is_not_repaired_or_rotated(self):
        server, client = self.make_pair()
        client.write_text(client.read_text().replace("AllowedIPs = 10.66.0.1/32", "AllowedIPs = 10.77.0.1/32"))
        before = (server.read_bytes(), client.read_bytes())
        self.run_tool(ok=False)
        self.assertEqual(before, (server.read_bytes(), client.read_bytes()))

    def test_comments_hooks_crlf_and_repeated_addresses_are_preserved(self):
        server = self.bootstrap()
        text = server.read_text().replace("MTU = 1500", "MTU = 1500\nAddress = 2001:db8::1/64\nPostUp = touch SHOULD_NOT_EXIST # retained\n# Comment retained")
        server.write_bytes(text.replace("\n", "\r\n").encode())
        before = server.read_bytes()
        self.run_tool("--server-address", "10.66.0.1/24", "--endpoint", "vpn.test:443")
        self.assertTrue(server.read_bytes().startswith(before))
        self.assertFalse((self.work / "SHOULD_NOT_EXIST").exists())

    def test_ipv6_and_point_to_point_prefixes(self):
        self.make_pair("2001:db8::1/64")
        self.assertIn("Address = 2001:db8::2/128", (self.work / "client.conf").read_text())
        (self.work / "client.conf").unlink()
        (self.work / "server.conf").unlink()
        self.make_pair("10.66.0.0/31")
        self.assertIn("Address = 10.66.0.1/32", (self.work / "client.conf").read_text())

    def test_allocator_skips_ranges_and_exhaustion(self):
        tool = module()
        prefix = ipaddress.ip_interface("10.66.0.1/24")
        self.assertEqual(str(tool.allocate(prefix, [ipaddress.ip_address("10.66.0.1")],
                                            [ipaddress.ip_network("10.66.0.0/25")])), "10.66.0.128")
        with self.assertRaises(ValueError):
            tool.allocate(prefix, [], [prefix.network])
        v6 = ipaddress.ip_interface("2001:db8::1/32")
        self.assertEqual(str(tool.allocate(v6, [v6.ip], [ipaddress.ip_network("2001:db8::/33")])), "2001:db8:8000::")

    def test_symlink_hardlink_and_nonregular_refusal(self):
        server = self.bootstrap()
        original = server.read_bytes()
        saved = self.work / "saved.conf"
        server.rename(saved)
        server.symlink_to(saved)
        self.run_tool(ok=False)
        server.unlink()
        os.link(saved, server)
        self.run_tool(ok=False)
        server.unlink()
        server.mkdir()
        self.run_tool(ok=False)
        self.assertEqual(saved.read_bytes(), original)

    def test_interactive_answers_and_cancellation(self):
        tool = module()
        original_cwd = Path.cwd()
        self.addCleanup(os.chdir, original_cwd)
        os.chdir(self.work)
        tool.main([])
        before = Path("server.conf").read_bytes()
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", side_effect=EOFError):
            with self.assertRaises(EOFError):
                tool.main([])
        self.assertEqual(Path("server.conf").read_bytes(), before)
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", side_effect=["vpn.example.net", ""]):
            tool.main([])
        self.assertTrue(Path("client.conf").exists())

    def test_publication_failure_restores_original_and_removes_new_file(self):
        tool = module()
        self.bootstrap()
        original_cwd = Path.cwd()
        self.addCleanup(os.chdir, original_cwd)
        os.chdir(self.work)
        before = Path("server.conf").read_bytes()
        replace = os.replace
        count = 0

        def fail_once(source, target):
            nonlocal count
            count += 1
            if count == 1:
                raise OSError("injected publication failure")
            return replace(source, target)

        with patch.object(tool.os, "replace", side_effect=fail_once):
            with self.assertRaises(OSError):
                tool.main(["--endpoint", "vpn.test:443"])
        self.assertEqual(Path("server.conf").read_bytes(), before)
        self.assertFalse(Path("client.conf").exists())
        self.assertEqual({p.name for p in self.work.iterdir()}, {"server.conf"})

    def test_concurrent_scripted_runs_do_not_add_duplicate_peers(self):
        self.bootstrap()
        command = [sys.executable, str(SCRIPT), "--endpoint", "vpn.test:443", "--non-interactive"]
        children = [subprocess.Popen(command, cwd=self.work, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(3)]
        for child in children:
            child.communicate(timeout=20)
        self.assertTrue(any(child.returncode == 0 for child in children))
        self.assertEqual((self.work / "server.conf").read_text().count("[Peer]"), 1)
        self.run_tool()

    def test_failure_after_replacement_rolls_back_and_failed_restore_keeps_recovery(self):
        tool = module()
        server = self.bootstrap()
        original_cwd = Path.cwd()
        self.addCleanup(os.chdir, original_cwd)
        os.chdir(self.work)
        before = server.read_bytes()
        fsync, replace = os.fsync, os.replace

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("injected directory sync failure")
            return fsync(fd)

        with patch.object(tool.os, "fsync", side_effect=fail_directory):
            with self.assertRaises(OSError):
                tool.main(["--endpoint", "vpn.test:443"])
        self.assertEqual(server.read_bytes(), before)
        self.assertFalse(Path("client.conf").exists())
        count = 0

        def fail_restore(source, target):
            nonlocal count
            count += 1
            if count > 1:
                raise OSError("injected restoration failure")
            return replace(source, target)

        with patch.object(tool.os, "fsync", side_effect=fail_directory), patch.object(tool.os, "replace", side_effect=fail_restore):
            with self.assertRaises(OSError):
                tool.main(["--endpoint", "vpn.test:443"])
        recovery = list(self.work.glob(".goboguard-config-*"))
        self.assertEqual(len(recovery), 1)
        self.assertEqual(recovery[0].read_bytes(), before)
        self.assertEqual(recovery[0].stat().st_mode & 0o777, 0o640)

    def test_changed_source_is_preserved_and_no_partial_pair_is_published(self):
        tool = module()
        server = self.bootstrap()
        original_cwd = Path.cwd()
        self.addCleanup(os.chdir, original_cwd)
        os.chdir(self.work)
        before = server.read_bytes() + b"# changed by another editor\n"

        def concurrent_edit(*args):
            server.write_bytes(before)
            return "vpn.test:443"

        with patch.object(tool, "get_endpoint", side_effect=concurrent_edit):
            with self.assertRaises(ValueError):
                tool.main([])
        self.assertEqual(server.read_bytes(), before)
        self.assertFalse(Path("client.conf").exists())

    def test_unusable_keys_and_malformed_settings_do_not_leak_credentials(self):
        server = self.bootstrap()
        original = server.read_text()
        secret = next(line.split("=", 1)[1].strip() for line in original.splitlines() if line.startswith("PrivateKey"))
        for text in (original.replace("MTU = 1500", "MTU = -1"),
                     original.replace("MTU = 1500", "MTU = 1500\nSaveConfig = typo"),
                     original.replace("MTU = 1500", "MTU = 1500\nTable = typo"),
                     original.replace("MTU = 1500", "MTU = 1500\nFwMark = typo"),
                     original.replace(secret, "not-a-key")):
            server.write_text(text)
            result = self.run_tool("--endpoint", "vpn.test:443", ok=False)
            self.assertNotIn(secret, result.stderr + result.stdout)
            self.assertEqual(server.read_text(), text)

    def test_staging_modes_and_shared_working_directory_are_accepted(self):
        self.work.chmod(0o770)
        server = self.bootstrap()
        for mode in (0o644, 0o664, 0o755):
            server.chmod(mode)
            self.run_tool("--endpoint", "vpn.test:443", "--non-interactive")
            client = self.work / "client.conf"
            self.assertEqual(server.stat().st_mode & 0o777, 0o640)
            self.assertEqual(client.stat().st_mode & 0o777, 0o640)
            client.chmod(mode)
            self.run_tool()
            client.rename(self.work / (str(mode) + "-client.conf"))

    def test_staging_replacement_does_not_attempt_to_preserve_foreign_ownership(self):
        tool = module()
        self.bootstrap()
        original_cwd = Path.cwd()
        self.addCleanup(os.chdir, original_cwd)
        os.chdir(self.work)
        with patch.object(tool.os, "fchown", side_effect=AssertionError("must not change ownership")):
            tool.main(["--endpoint", "vpn.test:443"])
        self.assertTrue(Path("client.conf").exists())

    def test_missing_server_settings_can_be_supplied_and_ipv6_endpoint_is_written(self):
        server = self.bootstrap()
        before = server.read_text()
        server.write_text("\n".join(line for line in before.split("\n")
                                     if not line.startswith(("Address =", "ListenPort ="))))
        self.run_tool("--server-address", "10.66.0.1/24", "--listen-port", "444",
                      "--endpoint", "[2001:db8::123]:8443")
        self.assertIn("ListenPort = 444", server.read_text())
        self.assertIn("Endpoint = [2001:db8::123]:8443", (self.work / "client.conf").read_text())
        self.run_tool()

    def test_new_server_scripts_can_use_the_default_listening_port(self):
        server, client = self.make_pair()
        server.unlink()
        self.run_tool("--non-interactive", "--server-address", "10.66.0.3/24",
                      "--endpoint", "second.test:443")
        self.assertIn("ListenPort = 443", server.read_text())


if __name__ == "__main__":
    unittest.main()
