# dump_syms

![Crates.io Version](https://img.shields.io/crates/v/dump_syms)
[![Task Status](https://community-tc.services.mozilla.com/api/github/v1/repository/mozilla/dump_syms/main/badge.svg)](https://community-tc.services.mozilla.com/api/github/v1/repository/mozilla/dump_syms/main/latest)
[![codecov](https://codecov.io/gh/mozilla/dump_syms/branch/main/graph/badge.svg)](https://codecov.io/gh/mozilla/dump_syms)

dump_syms is a command-line utility for parsing the debugging information the
compiler provides (whether as DWARF or STABS sections in an ELF file or as
stand-alone PDB files) and writing that information back out in the Breakpad
symbol file format.


# Usage

Use dump_syms:

    dump_syms [FLAGS] [OPTIONS] <filenames>...

for help:

    dump_syms --help


# Development

To build:

    cargo build

To run tests:

    cargo test

To run benchmarks (in `benches/`, measured in CI by [CodSpeed](https://app.codspeed.io/mozilla/dump_syms)):

    cargo bench

To measure them like CI does, with the CodSpeed CLI and `cargo-codspeed`:

    cargo codspeed build -m simulation
    codspeed run -m simulation -- cargo codspeed run
