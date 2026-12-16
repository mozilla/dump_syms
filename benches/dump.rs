// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// http://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! Benchmarks of symbol extraction and Breakpad output on the files in `test_data`.
//!
//! Input files are read before the measurement, so only parsing, symbol
//! collection and formatting are measured, not disk I/O.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use divan::{Bencher, black_box};
use dump_syms::object_info::ObjectInfo;
use dump_syms::platform::Platform;
use dump_syms::utils;
use symbolic::debuginfo::pdb::PdbObject;
use symbolic::debuginfo::pe::PeObject;

fn main() {
    divan::main();
}

fn test_data(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(path)
}

fn read(path: &str) -> Vec<u8> {
    utils::read_file(test_data(path))
}

/// Windows PDB files with the PE file they belong to.
const PDB_FILES: &[&str] = &[
    "basic64",
    "basic-opt64",
    "basic32-min",
    "dump_syms_regtest64",
];

/// PDB + PE to Breakpad symbols, like `dump_syms foo.pdb` with the DLL next to it.
#[divan::bench(args = PDB_FILES, consts = [false, true])]
fn pdb<const INLINES: bool>(bencher: Bencher, name: &str) {
    let pdb_buf = read(&format!("windows/{name}.pdb"));
    let pe_name = if name == "dump_syms_regtest64" {
        format!("{name}.exe")
    } else {
        format!("{name}.dll")
    };
    let pe_buf = read(&format!("windows/{pe_name}"));
    let pdb_name = format!("{name}.pdb");

    bencher.bench_local(|| {
        let pdb = PdbObject::parse(&pdb_buf).unwrap();
        let pe = PeObject::parse(&pe_buf).unwrap();
        ObjectInfo::from_pdb(pdb, &pdb_name, Some(&pe_name), Some(pe), None, INLINES).unwrap()
    });
}

/// Every PDB in `test_data` (including the cabinet-compressed one) with the
/// PE file it belongs to.
const PDB_TO_SYM_FILES: &[(&str, &str)] = &[
    ("basic32-min.pdb", "basic32-min.dll"),
    ("basic64.pdb", "basic64.dll"),
    ("basic-opt32.pdb", "basic-opt32.dll"),
    ("basic-opt64.pdb", "basic-opt64.dll"),
    ("dump_syms_regtest64.pdb", "dump_syms_regtest64.exe"),
    ("basic32.pd_", "basic32.dll"),
];

/// Whole `dump_syms --inlines foo.pdb` run, as done by Firefox CI: PDB + PE
/// parsing, symbol collection and writing of the Breakpad `.sym` text.
#[divan::bench(args = PDB_TO_SYM_FILES)]
fn pdb_to_sym(bencher: Bencher, (pdb_name, pe_name): (&str, &str)) {
    // `utils::read_file` decompresses `.pd_` files, like the command line does.
    let pdb_buf = read(&format!("windows/{pdb_name}"));
    let pe_buf = read(&format!("windows/{pe_name}"));
    let pdb_name = pdb_name.replace(".pd_", ".pdb");

    bencher.bench_local(|| {
        let pdb = PdbObject::parse(&pdb_buf).unwrap();
        let pe = PeObject::parse(&pe_buf).unwrap();
        let info =
            ObjectInfo::from_pdb(pdb, &pdb_name, Some(pe_name), Some(pe), None, true).unwrap();
        let mut out = Vec::new();
        info.dump(&mut out).unwrap();
        out
    });
}

/// PE file without its PDB: only exports and unwind information.
#[divan::bench(args = ["basic64.dll", "mozwer.dll"])]
fn pe(bencher: Bencher, name: &str) {
    let buf = read(&format!("windows/{name}"));

    bencher.bench_local(|| {
        let pe = PeObject::parse(&buf).unwrap();
        ObjectInfo::from_pe(name, pe).unwrap()
    });
}

/// DWARF debug information in PE files (MinGW builds).
#[divan::bench(args = ["basic32-dwarf.dll", "basic64-dwarf.dll"])]
fn pe_dwarf(bencher: Bencher, name: &str) {
    let buf = read(&format!("windows/{name}"));

    bencher.bench_local(|| {
        let pe = PeObject::parse(&buf).unwrap();
        ObjectInfo::from_pe(name, pe).unwrap()
    });
}

/// Linux ELF files with DWARF debug information.
#[divan::bench(args = ["basic.full", "basic.dbg", "basic.minidebuginfo"], consts = [false, true])]
fn elf<const INLINES: bool>(bencher: Bencher, name: &str) {
    let buf = read(&format!("linux/{name}"));

    bencher
        .bench_local(|| ObjectInfo::from_elf(&buf, name, Platform::Linux, None, INLINES).unwrap());
}

/// Merge of a stripped ELF binary with its separate debug file.
#[divan::bench]
fn elf_merge_stripped_dbg(bencher: Bencher) {
    let stripped = read("linux/basic.stripped");
    let dbg = read("linux/basic.dbg");

    bencher.bench_local(|| {
        let left = ObjectInfo::from_elf(&stripped, "basic.stripped", Platform::Linux, None, false)
            .unwrap();
        let right = ObjectInfo::from_elf(&dbg, "basic.dbg", Platform::Linux, None, false).unwrap();
        ObjectInfo::merge(left, right).unwrap()
    });
}

/// Writing the Breakpad `.sym` text of an already collected PDB.
#[divan::bench(args = ["basic64", "basic-opt64"])]
fn write_sym(bencher: Bencher, name: &str) {
    let pdb_buf = read(&format!("windows/{name}.pdb"));
    let pe_name = format!("{name}.dll");
    let pe_buf = read(&format!("windows/{pe_name}"));
    let pdb = PdbObject::parse(&pdb_buf).unwrap();
    let pe = PeObject::parse(&pe_buf).unwrap();
    let info = ObjectInfo::from_pdb(
        pdb,
        &format!("{name}.pdb"),
        Some(&pe_name),
        Some(pe),
        None,
        true,
    )
    .unwrap();

    bencher.bench_local(|| {
        let mut out = Vec::new();
        info.dump(&mut out).unwrap();
        out
    });
}

/// Decompression of a cabinet-compressed PDB (`.pd_`), as served by symbol servers.
#[divan::bench]
fn cab_decompress(bencher: Bencher) {
    let path = test_data("windows/basic32.pd_");
    // `utils::read_file` already decompresses cabinets, so read the raw bytes.
    let buf = std::fs::read(&path).unwrap();

    bencher
        .with_inputs(|| buf.clone())
        .bench_local_values(|buf| black_box(utils::read_cabinet(buf, path.clone()).unwrap()));
}
