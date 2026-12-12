# wfr_std Wolframite port

The Wolframite implementation of the wfr_std runtime lives in this directory:
`std.wfr` (entry), `abi.wfr`, `fmt.wfr`, `os.wfr`. It is self-contained — the
runtime is the bottom layer and shares no source with the toolchain — and it
keeps the same `wfr_std_*` extern symbol names, so `docs/runtime.md` does not
change when the port swaps in.

This directory sits inside the `libs/std` submodule (Iron-Based/wfr_std): the
port files land upstream there first and the parent repository bumps the
submodule pin, the same policy as Tungsten-side work under `libs/backend/`.
