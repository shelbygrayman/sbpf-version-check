import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_sbpf_check import fixture

SCRIPT = Path(__file__).with_name("sbpf_check.py").resolve()


@unittest.skipIf(sys.version_info < (3, 11), "Anchor mode needs tomllib")
class AnchorReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.deploy = self.root/"target/deploy"
        self.deploy.mkdir(parents=True)
        self.manifest = self.root/"Anchor.toml"
        self.configure('vault = "11111111111111111111111111111111"')

    def configure(self, entries):
        self.manifest.write_text("[programs.mainnet]\n"+entries+"\n", encoding="utf-8")

    def call(self, *args):
        run = subprocess.run([sys.executable, SCRIPT, "--json", *args],
                             capture_output=True, text=True)
        return run.returncode, json.loads(run.stdout)

    def anchor(self):
        return self.call("--anchor", self.manifest, "--cluster", "mainnet")

    def test_omitted_program_that_directory_passes(self):
        (self.deploy/"unrelated.so").write_bytes(fixture())
        self.assertEqual(self.call(self.deploy)[0], 0)
        code, rows = self.anchor()
        self.assertEqual((code,rows[0]["program"],rows[0]["status"]), (2,"vault","missing"))

    def test_all_present_and_cluster_filter(self):
        (self.deploy/"vault.so").write_bytes(fixture())
        with self.manifest.open("a") as f:
            f.write('[programs.devnet]\nunused="11111111111111111111111111111111"\n')
        self.assertEqual(self.anchor()[0], 0)
        self.assertEqual(self.call("--anchor",self.manifest,"--cluster","devnet")[0],2)

    def test_custom_binary_path(self):
        self.configure('vault = { address = "example", path = "custom build.so" }')
        (self.root/"custom build.so").write_bytes(fixture(1))
        code, rows = self.anchor()
        self.assertEqual((code,rows[0]["status"]), (1,"legacy"))

    def test_expected_binary_is_a_directory(self):
        (self.deploy/"vault.so").mkdir()
        (self.deploy/"vault.so"/"decoy.so").write_bytes(fixture())
        self.assertEqual(self.anchor()[1][0]["status"],"input-error")

    def test_config_errors_fail_with_json(self):
        for invalid in ["[programs.mainnet]","[bad","programs = 9","[unrelated]"]:
            with self.subTest(invalid=invalid):
                self.manifest.write_text(invalid)
                code, rows=self.anchor()
                self.assertEqual((code,rows[0]["status"]),(2,"input-error"))

    def test_all_rows_and_precedence(self):
        self.configure('vault="example"\nrouter="example"')
        (self.deploy/"vault.so").write_bytes(fixture(2))
        code, rows = self.anchor()
        self.assertEqual(code,2)
        self.assertEqual([r["status"] for r in rows],["missing","legacy"])

    def test_duplicate_output(self):
        self.configure('router="example"\nvault={address="example",path="target/deploy/router.so"}')
        (self.deploy/"router.so").write_bytes(fixture())
        self.assertEqual(self.anchor()[1][1]["status"],"input-error")

    def test_invalid_program_entry(self):
        self.configure('router={path="x.so"}')
        self.assertEqual(self.anchor()[1][0]["status"],"input-error")
