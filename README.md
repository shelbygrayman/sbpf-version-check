# SBPF Version Check

Find stale Solana binaries in a release build before deployment. Recursively inspect a directory of compiled programs or pass an explicit list of required artifacts. The checker reads ELF headers locally and returns a CI exit code with the path of every legacy, unknown or unreadable artifact.

## Run it

Requires Python 3.9 or newer. The checker uses the standard library.

```sh
python3 sbpf_check.py target/deploy
python3 sbpf_check.py --json target/deploy/vault.so target/deploy/router.so
```

Use explicit file paths when a build must produce a fixed set of programs. A directory scan checks the files present. It cannot infer which expected file a build omitted. Within directories the scan considers only names ending in .so. Explicit files can have any suffix. Files are opened read-only.

| Exit | Meaning |
| --- | --- |
| 0 | Every inspected artifact has a recognized BPF shared-object header and the v3 flag. |
| 1 | At least one artifact has a legacy or unknown flag. |
| 2 | An input is missing, malformed or unreadable, or an input directory yielded no artifacts. Takes precedence over exit 1. |

In a GitHub Actions workflow, add this step after compilation:

```yaml
- name: Check Solana build artifacts
  run: python3 sbpf_check.py target/deploy
```

Flags 0–2 are classified as legacy, 3 as v3, and all other values as unknown. The check covers ELF identity, architecture, file type, program-header table bounds and the version flag. Run your program tests and normal loader verification separately. A v3 flag alone cannot establish that a binary will deploy.

## Catch an incomplete Anchor release

Use Python 3.11+ to check the program list declared for a given cluster. Run after your normal Anchor build:

```sh
python3 sbpf_check.py --anchor Anchor.toml --cluster mainnet
python3 sbpf_check.py --anchor Anchor.toml --cluster mainnet --json
```

Each entry under `[programs.mainnet]` must have a corresponding binary. A string address maps to `target/deploy/<program>.so`; a table can supply an explicit `path` and `address`. Relative paths start at the manifest’s parent directory. Pass the exact cluster table name. A missing or empty table exits 2. Unlisted artifacts are outside this mode's scope. Define every intended release program in that table. The check verifies the artifact header and path; program-ID binding and deployability require separate checks.

The benchmark builds three release directories from the pinned upstream binaries:

| Release contents | Directory scan | Anchor check |
| --- | --- | --- |
| Vault and router both carry the v3 flag | Pass | Pass |
| Router carries a v0 flag | Fail, exit 1 | Fail, exit 1 |
| Vault carries v3, required router omitted | Pass | Missing router, exit 2 |

## Reproduce the benchmark

```sh
python3 -m unittest -v
python3 benchmark.py --fetch
```

The optional benchmark requires GNU readelf. It fetches four small pinned binaries from Anza's sbpf v0.17.0 tests and verifies SHA-256 before inspection. For offline runs, put those four binaries in a directory and pass it with `--fixtures DIRECTORY`. The benchmark reads the binaries as data.

| Upstream binary | SBPF Version Check | GNU readelf flags |
| --- | --- | --- |
| relative_call.so | v3-flag | 0x3 |
| relative_call_sbpfv0.so | legacy | 0x0 |
| rodata_section.so | v3-flag | 0x3 |
| rodata_section_sbpfv0.so | legacy | 0x0 |

For timing, 32 copies of each fixture produce 128 files. Each tool receives the same file paths in one batch. On Linux x86_64 with Python 3.12.16 and GNU binutils 2.44, one measured run gave medians of 34.1 ms for the Python check and 3.1 ms for readelf. Both include process startup and captured output. One warm-up per command is excluded. Launch order alternates across nine measured runs. The Python command emits a classified JSON report and a failing CI exit code for the mixed batch.

## Sources

- [Anza's mainnet activation announcement](https://x.com/anza_xyz/status/2131140649852572084)
- [Solana's version-flag check](https://solana.com/upgrades/sbpfv3-programs)
- [Triton's deployment and CI migration notes](https://blog.triton.one/simd-0500-legacy-sbpf-deployments-are-ending/)
- [Anchor program configuration](https://v2.anchor-lang.com/docs/v2/reference/)
- [Pinned Anza reference binaries](https://github.com/anza-xyz/sbpf/tree/v0.17.0/tests/elfs)
