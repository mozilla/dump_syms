// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// http://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::path::PathBuf;

use dump_syms::common;
use dump_syms::mac::print_macho_architectures;
use dump_syms::utils;

use dump_syms::dumper::{self, Config};

#[allow(clippy::large_enum_variant)]
pub(crate) enum Action<'a> {
    Dump(Config<'a>),
    ListArch,
}

impl Action<'_> {
    pub(super) fn action(&self, filenames: &[&str]) -> common::Result<()> {
        if filenames.len() == 1 {
            // no need to spawn a thread for one file
            self.single_file(filenames[0])
        } else {
            self.several_files(filenames)
        }
    }

    fn single_file(&self, filename: &str) -> common::Result<()> {
        match self {
            Self::Dump(config) => dumper::single_file(config, filename),
            Self::ListArch => {
                let path = PathBuf::from(filename);
                let filename = utils::get_filename(&path);

                let buf = utils::read_file(&path);
                print_macho_architectures(&buf, filename)
            }
        }
    }

    fn several_files(&self, filenames: &[&str]) -> common::Result<()> {
        match self {
            Self::Dump(config) => dumper::several_files(config, filenames),
            Self::ListArch => {
                for f in filenames {
                    let path = PathBuf::from(f);
                    let filename = utils::get_filename(&path);

                    let buf = utils::read_file(&path);
                    print_macho_architectures(&buf, filename)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {

    use regex::Regex;
    use std::{
        fs::{copy, read},
        path::Path,
    };
    use tempfile::Builder;

    use super::*;

    // Read and process the input so it can be compared with the output
    fn read_input(input_path: &str) -> Vec<String> {
        let basic = PathBuf::from(input_path);
        let data = read(basic).unwrap();
        let data = String::from_utf8(data).unwrap();
        data.split('\n').skip(1).map(String::from).collect()
    }

    fn read_output(output_path: &PathBuf) -> Vec<String> {
        let data = read(output_path).unwrap();
        let data = String::from_utf8(data).unwrap();
        data.split('\n').skip(1).map(String::from).collect()
    }

    fn make_config<'a>(out: &Path) -> Config<'a> {
        Config {
            output: out.to_path_buf().into(),
            symbol_server: None,
            debug_id: None,
            code_id: None,
            arch: common::get_compile_time_arch(),
            num_jobs: 1,
            mapping_var: None,
            mapping_src: None,
            mapping_dest: None,
            mapping_file: None,
            accept_unknown_variant: false,
            check_cfi: false,
            emit_inlines: false,
        }
    }

    #[test]
    fn test_missing_pe() {
        let tmp_dir = Builder::new().prefix("no_pe").tempdir().unwrap();
        let basic64 = PathBuf::from("./test_data/windows/basic64.pdb");
        let tmp_file = tmp_dir.path().join("basic64.pdb");
        let tmp_out = tmp_dir.path().join("output.sym");

        copy(basic64, &tmp_file).unwrap();

        let action = Action::Dump(make_config(&tmp_out));

        action.action(&[tmp_file.to_str().unwrap()]).unwrap();

        let data = read(tmp_out).unwrap();
        let data = String::from_utf8(data).unwrap();

        assert!(!data.contains("CODE_ID"));
        assert!(!data.contains("STACK CFI"));
    }

    #[test]
    fn test_missing_cfi() {
        let tmp_dir = Builder::new().prefix("missing_cfi").tempdir().unwrap();
        let basic64 = PathBuf::from("./test_data/windows/basic64.pdb");
        let tmp_file = tmp_dir.path().join("basic64.pdb");
        let tmp_out = tmp_dir.path().join("output.sym");

        copy(basic64, &tmp_file).unwrap();

        let mut config = make_config(&tmp_out);
        config.check_cfi = true;
        let action = Action::Dump(config);

        let res = action.action(&[tmp_file.to_str().unwrap()]);
        assert!(res.is_err());
    }

    #[test]
    fn test_missing_pe_but_in_dir() {
        let tmp_dir = Builder::new().prefix("no_pe").tempdir().unwrap();
        let basic64_pdb = PathBuf::from("./test_data/windows/basic64.pdb");
        let tmp_pdb = tmp_dir.path().join("basic64.pdb");
        let basic64_dll = PathBuf::from("./test_data/windows/basic64.dll");
        let tmp_dll = tmp_dir.path().join("basic64.dll");
        let tmp_out = tmp_dir.path().join("output.sym");

        copy(basic64_pdb, &tmp_pdb).unwrap();
        copy(basic64_dll, tmp_dll).unwrap();

        let action = Action::Dump(make_config(&tmp_out));

        action.action(&[tmp_pdb.to_str().unwrap()]).unwrap();

        let data = read(tmp_out).unwrap();
        let data = String::from_utf8(data).unwrap();

        assert!(data.contains("CODE_ID"));
        assert!(data.contains("STACK CFI"));
    }

    #[test]
    fn test_elf_full() {
        let tmp_dir = Builder::new().prefix("full").tempdir().unwrap();
        let full = PathBuf::from("./test_data/linux/basic.full");
        let tmp_out = tmp_dir.path().join("output.sym");

        let action = Action::Dump(make_config(&tmp_out));

        action.action(&[full.to_str().unwrap()]).unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/linux/basic.full.sym");

        assert_eq!(basic, new);
    }

    #[test]
    fn test_elf_full_with_inlines() {
        let tmp_dir = Builder::new().prefix("full").tempdir().unwrap();
        let full = PathBuf::from("./test_data/linux/basic.full");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.emit_inlines = true;
        let action = Action::Dump(config);

        action.action(&[full.to_str().unwrap()]).unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/linux/basic.full.inlines.sym");

        assert_eq!(basic, new);
    }

    #[test]
    fn test_elf_stripped_dbg() {
        let tmp_dir = Builder::new().prefix("stripped_dbg").tempdir().unwrap();
        let stripped = PathBuf::from("./test_data/linux/basic.stripped");
        let dbg = PathBuf::from("./test_data/linux/basic.dbg");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.num_jobs = 2;
        config.emit_inlines = true;
        let action = Action::Dump(config);

        action
            .action(&[stripped.to_str().unwrap(), dbg.to_str().unwrap()])
            .unwrap();

        let re = Regex::new(r"<\.plt[\.a-zA-Z]* ELF section in [^>]*>").unwrap();
        let new = read_output(&tmp_out);
        let new: Vec<_> = new
            .into_iter()
            .map(|s| re.replace(&s, "<.plt ELF section in>").to_string())
            .collect();
        let basic = read_input("./test_data/linux/basic.full.inlines.sym");
        let basic: Vec<_> = basic
            .into_iter()
            .map(|s| re.replace(&s, "<.plt ELF section in>").to_string())
            .collect();

        assert_eq!(basic, new);
    }

    #[test]
    fn test_elf_dbg_stripped() {
        let tmp_dir = Builder::new().prefix("stripped_dbg").tempdir().unwrap();
        let stripped = PathBuf::from("./test_data/linux/basic.stripped");
        let dbg = PathBuf::from("./test_data/linux/basic.dbg");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.num_jobs = 2;
        let action = Action::Dump(config);

        action
            .action(&[dbg.to_str().unwrap(), stripped.to_str().unwrap()])
            .unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/linux/basic.dbg.sym");

        assert_eq!(basic, new);
    }

    #[test]
    fn test_elf_dwz_with_inlines() {
        let tmp_dir = Builder::new().prefix("dwz").tempdir().unwrap();
        let full = PathBuf::from("./test_data/linux/basic.dwz");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.emit_inlines = true;
        let action = Action::Dump(config);

        action.action(&[full.to_str().unwrap()]).unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/linux/basic.dwz.inlines.sym");

        assert_eq!(basic, new);
    }

    #[test]
    fn test_elf_minidebuginfo() {
        let tmp_dir = Builder::new().prefix("minidebuginfo").tempdir().unwrap();
        let minidebuginfo = PathBuf::from("./test_data/linux/basic.minidebuginfo");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.emit_inlines = true;
        let action = Action::Dump(config);

        action.action(&[minidebuginfo.to_str().unwrap()]).unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/linux/basic.minidebuginfo.sym");

        assert_eq!(basic, new);
    }

    #[test]
    fn test_macho_unknown_variant_fallback() {
        let tmp_dir = Builder::new().prefix("unknown_variant").tempdir().unwrap();
        let fat_exe_path = PathBuf::from("./test_data/macos/fat_arm64e_x1");
        let tmp_out = tmp_dir.path().join("output.sym");

        let mut config = make_config(&tmp_out);
        config.arch = "arm64e.x1";
        config.accept_unknown_variant = true;
        let action = Action::Dump(config);

        action.action(&[fat_exe_path.to_str().unwrap()]).unwrap();

        let new = read_output(&tmp_out);
        let basic = read_input("./test_data/macos/fat_arm64e_x1.sym");

        assert_eq!(basic, new);

        let mut config = make_config(&tmp_out);
        config.arch = "arm64e.x1";
        let action = Action::Dump(config);

        let res = action.action(&[fat_exe_path.to_str().unwrap()]);

        assert!(res.is_err());
    }

    /// Runs the action on another thread, failing if it doesn't finish in time
    /// rather than hanging the test suite.
    fn action_with_timeout(config: Config<'static>, files: Vec<String>) -> common::Result<()> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let files: Vec<_> = files.iter().map(String::as_str).collect();
            sender.send(Action::Dump(config).action(&files)).unwrap();
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the dump is stuck")
    }

    #[test]
    fn test_several_files_with_a_corrupted_one() {
        let tmp_dir = Builder::new().prefix("corrupted").tempdir().unwrap();
        let corrupted = tmp_dir.path().join("corrupted.so");
        std::fs::write(&corrupted, b"\x7fELF this is not an ELF file").unwrap();

        let store = tmp_dir.path().join("store");
        let mut config = make_config(&tmp_dir.path().join("output.sym"));
        config.output = dumper::Output::Store(store.clone());
        config.num_jobs = 2;
        let files = vec![
            corrupted.to_str().unwrap().to_string(),
            "./test_data/linux/basic.full".to_string(),
            "./test_data/windows/basic64.pdb".to_string(),
        ];

        // The corrupted file is logged and the other ones are still dumped.
        action_with_timeout(config, files).unwrap();
        for name in ["basic.full", "basic64.pdb"] {
            let dirs: Vec<_> = std::fs::read_dir(store.join(name)).unwrap().collect();
            assert_eq!(dirs.len(), 1, "{name} wasn't stored");
        }
    }

    #[test]
    fn test_several_files_with_one_job() {
        let tmp_dir = Builder::new().prefix("one_job").tempdir().unwrap();
        let config = make_config(&tmp_dir.path().join("output.sym"));
        let files = vec![
            "./test_data/linux/basic.full".to_string(),
            "./test_data/windows/basic64.pdb".to_string(),
            "./test_data/windows/basic32-min.pdb".to_string(),
        ];

        action_with_timeout(config, files).unwrap();
    }
}
