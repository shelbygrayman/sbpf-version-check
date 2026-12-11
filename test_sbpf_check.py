from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from sbpf_check import inspect, scan


def fixture(flag=3, arch=247):
    raw = bytearray(128)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI",raw,16,3,arch,1)
    struct.pack_into("<Q",raw,32,64)
    struct.pack_into("<IHHH",raw,48,flag,64,56,1)
    return raw


class VersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.so = self.root/"sample.so"

    def test_flags(self):
        for flag,status in [(0,"legacy"),(1,"legacy"),(2,"legacy"),(3,"v3-flag"),(4,"unknown-flag"),(32,"unknown-flag")]:
            self.so.write_bytes(fixture(flag))
            self.assertEqual(inspect(self.so)["status"],status)

    def test_old_machine(self):
        self.so.write_bytes(fixture(0,263))
        self.assertEqual(inspect(self.so)["flags"],"0x0")

    def test_foreign(self):
        self.so.write_bytes(fixture(3,62))
        self.assertEqual(scan([self.so])[0]["status"],"input-error")

    def test_partial(self):
        for length in [0,4,63,64,119]:
            self.so.write_bytes(fixture()[:length])
            self.assertEqual(scan([self.so])[0]["status"],"input-error")

    def test_endian(self):
        data=fixture()
        data[5]=2
        self.so.write_bytes(data)
        with self.assertRaises(ValueError): inspect(self.so)

    def test_empty(self):
        self.assertEqual(scan([self.root])[0]["status"],"input-error")

    def test_mixed_and_overlapping_paths(self):
        self.so.write_bytes(fixture())
        sub=self.root/"old"
        sub.mkdir()
        (sub/"other.so").write_bytes(fixture(2))
        (sub/"keypair.json").write_text("ignored")
        self.assertEqual(sorted(r["status"] for r in scan([self.root,self.so])),["legacy","v3-flag"])

    def test_exit_codes(self):
        script = Path(__file__).with_name("sbpf_check.py")
        for data,code in [(fixture(),0),(fixture(1),1),(fixture(5),1),(b"",2)]:
            self.so.write_bytes(data)
            run=subprocess.run([sys.executable,str(script),"--json",str(self.so)],capture_output=True)
            self.assertEqual(run.returncode,code)
        self.assertEqual(scan([self.root/"missing.so"])[0]["status"],"input-error")
