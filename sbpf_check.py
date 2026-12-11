"""Check SBPF version flags in compiled Solana program artifacts."""
import argparse
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path

HEADER = struct.Struct("<16sHHIQQQIHHHHHH")


def inspect(path):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(HEADER.size)
    if len(raw) < HEADER.size:
        raise ValueError("truncated ELF header")
    ident, kind, arch, version, _, phoff, _, flags, size, phsize, phnum, *_ = HEADER.unpack(raw)
    if ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] != 0 or version != 1 or size != HEADER.size:
        raise ValueError("expected a little-endian ELF64 System V header")
    if arch not in (247, 263) or kind != 3:
        raise ValueError("expected a BPF shared object")
    if not phnum or phsize != 56 or phoff < size or phoff + phnum * phsize > info.st_size:
        raise ValueError("missing or truncated ELF program-header table")
    if flags == 3:
        status = "v3-flag"
    elif flags in (0, 1, 2):
        status = "legacy"
    else:
        status = "unknown-flag"
    return {"path": str(path), "flags": hex(flags), "status": status}


def scan(inputs):
    rows = []
    files = set()

    def error(path, message):
        rows.append({"path": str(path), "status": "input-error", "detail": str(message)})

    for path in inputs:
        if path.is_dir():
            found = set()
            def walk_error(exc):
                error(exc.filename, exc.strerror)
            for root, _, names in os.walk(path, onerror=walk_error):
                found.update(Path(root, name) for name in names if name.endswith(".so"))
            if not found:
                error(path, "directory contains no .so artifacts")
            files.update(found)
        else:
            files.add(path)
    for path in sorted(files):
        try:
            rows.append(inspect(path))
        except (ValueError, OSError) as exc:
            error(path, exc)
    return sorted(rows, key=lambda row: row["path"])


def anchor_scan(manifest, cluster):
    try:
        import tomllib
    except ImportError as exc:
        raise ValueError("Anchor mode requires Python 3.11 or newer") from exc
    with manifest.open("rb") as source:
        config = tomllib.load(source)
    programs = config.get("programs", {})
    selected = programs.get(cluster) if isinstance(programs, dict) else None
    if not isinstance(selected, dict) or not selected:
        raise ValueError(f"missing or empty [programs.{cluster}] table")

    rows = []
    binaries = {}
    for name, entry in sorted(selected.items()):
        row = {"program": name, "path": str(manifest)}
        try:
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", name):
                raise ValueError("expected an Anchor program identifier")
            if isinstance(entry, str):
                entry = {"address": entry}
            if not isinstance(entry, dict) or not isinstance(entry.get("address"), str) or not entry["address"].strip():
                raise ValueError("expected a program address or a table with an address")
            binary = entry.get("path", f"target/deploy/{name}.so")
            if not isinstance(binary, str) or not binary.strip():
                raise ValueError("program path must be a nonempty string")
            path = manifest.parent / binary
            row["path"] = str(path)
            resolved = path.resolve()
            if resolved in binaries:
                raise ValueError(f"same binary path as program {binaries[resolved]!r}")
            binaries[resolved] = name
            row.update(inspect(path))
        except FileNotFoundError:
            row.update(status="missing", detail="expected program binary is missing")
        except (OSError, ValueError, RuntimeError) as exc:
            row.update(status="input-error", detail=str(exc))
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path, help="compiled file or directory of .so files")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--anchor", type=Path, metavar="Anchor.toml", help="check declared programs")
    parser.add_argument("--cluster", help="exact programs table to check, e.g. mainnet")
    args = parser.parse_args()
    if args.anchor:
        if args.paths or not args.cluster:
            parser.error("--anchor requires --cluster and takes no positional paths")
        try:
            rows = anchor_scan(args.anchor, args.cluster)
        except (OSError, ValueError) as exc:
            rows = [{"path": str(args.anchor), "status": "input-error", "detail": str(exc)}]
    else:
        if not args.paths or args.cluster is not None:
            parser.error("provide artifact paths, or use --anchor with --cluster")
        rows = scan(args.paths)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            label = f"{row['program']}  " if "program" in row else ""
            print(f"{label}{row['status']:12} {row.get('flags', '-'):6} {row['path']}" +
                  (f"  ({row['detail']})" if "detail" in row else ""))
        if any(r["status"] == "legacy" for r in rows):
            print("Rebuild legacy artifacts with your v3 toolchain, then rerun this check.")
    if any(r["status"] in ("input-error", "missing") for r in rows):
        return 2
    return int(any(r["status"] != "v3-flag" for r in rows))


if __name__ == "__main__":
    sys.exit(main())
