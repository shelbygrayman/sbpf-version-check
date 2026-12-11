"""Cross-check four pinned upstream ELFs against GNU readelf; time both batch commands."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter
from urllib.request import urlopen

FILES = {
    "relative_call.so": ("359c7878f0e721d5af1ab6c20a5f024431bcc4c5c1ca6281cd21a3169bc11116",3),
    "relative_call_sbpfv0.so": ("3122910a10488425d6ab3b4a79aae67e85c0c9d792866913028886374bae00af",0),
    "rodata_section.so": ("319b670216f94b7f1be15bf65e3e50a7ec7c22d93f734361794d5bc6551ca5dc",3),
    "rodata_section_sbpfv0.so": ("6e5d9d38ac71b6af98a8987d01a50d55af11413167f8eeb24f0a170643e45f21",0),
}
BASE = "https://raw.githubusercontent.com/anza-xyz/sbpf/v0.17.0/tests/elfs/"


def check_anchor_releases(verified):
    """Replay the same deploy directory with different release contents."""
    if sys.version_info < (3, 11):
        print("Anchor release replay requires Python 3.11 or newer")
        return
    script = Path(__file__).with_name("sbpf_check.py").resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        deploy = root / "target/deploy"
        deploy.mkdir(parents=True)
        manifest = root / "Anchor.toml"
        manifest.write_text('[programs.mainnet]\nvault="11111111111111111111111111111111"\n'
                            'router="11111111111111111111111111111112"\n')
        (deploy/"vault.so").write_bytes(verified["relative_call.so"])
        router = deploy / "router.so"
        for label, binary, expected in [
            ("both v3", "rodata_section.so", (0, 0)),
            ("legacy router", "rodata_section_sbpfv0.so", (1, 1)),
            ("missing router", None, (0, 2)),
        ]:
            if binary:
                router.write_bytes(verified[binary])
            else:
                router.unlink()
            codes = []
            for args in ([deploy], ["--anchor", manifest, "--cluster", "mainnet"]):
                run = subprocess.run([sys.executable, script, *args], capture_output=True)
                codes.append(run.returncode)
            if tuple(codes) != expected:
                raise RuntimeError(f"{label}: expected {expected}, got {codes}")
            print(f"{label}: directory exit {codes[0]}, Anchor exit {codes[1]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fixtures", type=Path, help="directory holding the four upstream binaries")
    group.add_argument("--fetch", action="store_true", help="fetch the four upstream fixtures for this run")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        paths = []
        expected = []
        verified = {}
        for name,(digest,flag) in FILES.items():
            if args.fetch:
                with urlopen(BASE+name,timeout=20) as response:
                    data=response.read()
            else:
                data=(args.fixtures/name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise SystemExit(f"fixture checksum mismatch: {name}")
            verified[name] = data
            for i in range(32):
                target=root/f"{i:02}-{name}"
                target.write_bytes(data)
                paths.append(target)
                expected.append(flag)
        if not shutil.which("readelf"):
            raise SystemExit("install GNU binutils for the benchmark baseline")
        commands = [[sys.executable,str(Path(__file__).with_name("sbpf_check.py")),"--json",*paths],
                    ["readelf","-hW",*paths]]
        times = [[],[]]
        for i in range(10):
            for j in ([0,1] if i%2==0 else [1,0]):
                start=perf_counter()
                out=subprocess.run(commands[j],capture_output=True,text=True,env={**os.environ,"LC_ALL":"C"})
                elapsed=(perf_counter()-start)*1000
                if out.returncode != [1,0][j]:
                    raise RuntimeError(out.stderr or "unexpected exit code")
                if j==0:
                    rows=json.loads(out.stdout)
                    flags={row["path"]:int(row["flags"],16) for row in rows}
                    got=[flags[str(path)] for path in paths]
                else:
                    got=[int(v,16) for v in re.findall(r"^\s*Flags:\s*(0x[0-9a-fA-F]+)",out.stdout,re.M)]
                if got != expected:
                    raise RuntimeError("flag mismatch against pinned fixture expectations")
                if i: times[j].append(elapsed)
        print("4 distinct upstream artifacts, 128 file copies, full flag agreement")
        for label,t in zip(["SBPF Version Check","GNU readelf (single batch)"],times):
            print(f"{label}: {median(t):.1f} ms median across 9 measured runs")
        check_anchor_releases(verified)


if __name__ == "__main__":
    main()
