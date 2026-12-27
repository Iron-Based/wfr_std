# wfr_std Wolframite port

The Wolframite implementation of the wfr_std runtime lives in this directory:

- `std.wfr` — the entry: every `wfr_std_*` contract function, built with the
  runtime-exports mode so each one is the C-ABI function its exact name
  promises (`docs/runtime.md` is unchanged);
- `abi.wfr` — descriptor layout helpers;
- `fmt.wfr` — integer and shortest round-trip float formatting;
- `os.wfr` — allocation, regions, memory, I/O, and panics, portable over the
  `wfr_std_sys_*` seam;
- `sys_windows.wfr` / `sys_linux.wfr` — the per-target sys members (one
  program each, also built with runtime-exports); Linux additionally gets
  the raw syscall stub member that `pack.wfr` synthesizes;
- `pack.wfr` — the archive writer that packages the members into the
  `wfr_std` static archive the linker consumes;
- `behavior*.wfr` — the per-symbol behavior suite, linked against both the
  Zig-built and the Wolframite-built runtime and compared
  (`scripts/verify-wfc-runtime.ps1`).

The tree is self-contained — the runtime is the bottom layer and shares no
source with the toolchain. Build it with `scripts/build-wfc.ps1`, which
compiles the members with wfc and installs the archive to `zig-out/lib`,
replacing the Zig-built one; every later link runs on the Wolframite runtime.

This directory sits inside the `libs/std` submodule (Iron-Based/wfr_std): the
port files land upstream there first and the parent repository bumps the
submodule pin, the same policy as Tungsten-side work under `libs/backend/`.
