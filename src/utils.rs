// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// http://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use cab::Cabinet;
use memmap2::Mmap;
use std::cell::Cell;
use std::fs::{self, File, Metadata};
use std::io::{Cursor, Read};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};

use crate::common;

pub fn read_file<P: AsRef<Path>>(path: P) -> Vec<u8> {
    let metadata = fs::metadata(&path).unwrap_or_else(|_| {
        panic!(
            "Unable to open the file {}",
            path.as_ref().to_str().unwrap()
        )
    });

    let (metadata, path) = get_mac_bundle(&metadata, &path)
        .unwrap_or_else(|| (metadata, PathBuf::from(path.as_ref())));

    let file_size = metadata.len() as usize;
    let mut file = File::open(&path)
        .unwrap_or_else(|_| panic!("Unable to open the file {}", path.to_str().unwrap()));

    let mut buf = Vec::with_capacity(file_size + 1);
    file.read_to_end(&mut buf)
        .unwrap_or_else(|_| panic!("Unable to read the file {}", path.to_str().unwrap()));

    read_cabinet(buf, path.clone())
        .unwrap_or_else(|| panic!("Unable to read the cabinet file {}", path.to_str().unwrap()))
}

/// The content of an input file: either memory-mapped or read into memory.
pub enum FileBuf {
    Owned(Vec<u8>),
    Mapped(Mmap),
}

impl Deref for FileBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(buf) => buf,
            Self::Mapped(map) => map,
        }
    }
}

/// Like `read_file` but memory-maps the file, which avoids copying big debug files
/// (several GB for libxul) in memory. Cabinet files are still read and decompressed.
pub fn read_file_mapped<P: AsRef<Path>>(path: P) -> FileBuf {
    let path = path.as_ref();
    let real_path = fs::metadata(path)
        .ok()
        .and_then(|m| get_mac_bundle(&m, path))
        .map_or_else(|| path.to_path_buf(), |(_, p)| p);
    // SAFETY: the file must not be modified while we're dumping it: if it's
    // truncated, reading the missing pages raises SIGBUS. That's fine for the
    // build, which dumps the files once they're linked.
    match File::open(real_path).and_then(|f| unsafe { Mmap::map(&f) }) {
        Ok(map) if !map.starts_with(b"MSCF") => FileBuf::Mapped(map),
        _ => FileBuf::Owned(read_file(path)),
    }
}

pub(crate) fn get_base(file_name: &str) -> PathBuf {
    // The file is stored at cache/xul.pdb/DEBUG_ID/xul.pd_
    // the xul.pdb represents the base
    let mut path = PathBuf::from(file_name);
    if let Some(e) = path.extension() {
        let e = e.to_str().unwrap().to_lowercase();
        match e.as_str() {
            "pd_" => {
                path.set_extension("pdb");
            }
            "ex_" => {
                path.set_extension("exe");
            }
            "dl_" => {
                path.set_extension("dll");
            }
            _ => {}
        }

        path
    } else {
        path
    }
}

#[inline]
pub fn get_path_for_sym(file_name: &str, id: &str) -> PathBuf {
    let mut pb = get_base(file_name);

    pb.push(id);

    let sym_filename = match file_name.rsplit_once('.') {
        Some((basename, ext)) if ext.to_lowercase() == "pdb" => format!("{basename}.sym"),
        _ => format!("{file_name}.sym"),
    };
    pb.push(sym_filename);

    pb
}

pub fn get_mac_bundle<P: AsRef<Path>>(metadata: &Metadata, path: P) -> Option<(Metadata, PathBuf)> {
    if metadata.is_dir() {
        // We may have a dSYM bundle
        let dwarf_path = path.as_ref().to_path_buf().join("Contents/Resources/DWARF");
        if dwarf_path.is_dir() {
            let entries: Vec<_> = fs::read_dir(&dwarf_path).unwrap().collect();
            match entries.len() {
                0 => panic!(
                    "Unable to find DWARF-bearing file in bundle: {}",
                    dwarf_path.to_str().unwrap()
                ),
                1 => {
                    let entry = entries[0].as_ref().unwrap();
                    Some((
                        entry.metadata().unwrap_or_else(|_| {
                            panic!("Unable to open the file {}", entry.path().to_str().unwrap())
                        }),
                        entry.path(),
                    ))
                }
                _ => panic!(
                    "Too many DWARF files in bundle: {}",
                    dwarf_path.to_str().unwrap()
                ),
            }
        } else {
            panic!(
                "File {} is a directory and not a mac bundle",
                path.as_ref().to_str().unwrap()
            )
        }
    } else {
        None
    }
}

pub fn read_cabinet(buf: Vec<u8>, path: PathBuf) -> Option<Vec<u8>> {
    // try to find a pdb in cabinet archive
    // if not a cabinet just return the buffer
    // else return None on error

    let cursor = Cursor::new(&buf);
    let mut cab = match Cabinet::new(cursor) {
        Ok(cab) => cab,
        _ => return Some(buf),
    };

    let (file, size) = match get_cabinet_files(&cab, path) {
        Some(file) => file,
        _ => return None,
    };

    let mut buf = Vec::with_capacity(size + 1);
    let mut reader = match cab.read_file(&file) {
        Ok(reader) => reader,
        _ => return None,
    };

    if reader.read_to_end(&mut buf).is_err() {
        None
    } else {
        Some(buf)
    }
}

fn get_corrected_path(path: PathBuf) -> PathBuf {
    let e = path.extension().unwrap().to_str().unwrap();
    if e.starts_with("pd") {
        path.with_extension("pdb")
    } else if e.starts_with("dl") {
        path.with_extension("dll")
    } else if e.starts_with("ex") {
        path.with_extension("exe")
    } else if e.starts_with("db") {
        path.with_extension("dbg")
    } else {
        path
    }
}

fn get_cabinet_files(cab: &Cabinet<Cursor<&Vec<u8>>>, path: PathBuf) -> Option<(String, usize)> {
    // Try to find in the cabinet the same path with pdb extension
    let path = get_corrected_path(path);
    let file_name = path.file_name().unwrap();
    for folder in cab.folder_entries() {
        for file in folder.file_entries() {
            let file_size = file.uncompressed_size() as usize;
            let path = PathBuf::from(file.name());
            if path.file_name().unwrap() == file_name {
                return Some((file.name().to_string(), file_size));
            }
        }
    }
    None
}

pub fn normalize_path<P: AsRef<Path>>(path: P) -> PathBuf {
    // Copied from Cargo sources
    // https://github.com/rust-lang/cargo/blob/f534844c25cacc5e004404cea835ac85e35ca3fd/src/cargo/util/paths.rs#L60
    let mut components = path.as_ref().components().peekable();
    let mut ret = if let Some(c @ Component::Prefix(..)) = components.peek().cloned() {
        components.next();
        PathBuf::from(c.as_os_str())
    } else {
        PathBuf::new()
    };

    for component in components {
        match component {
            Component::Prefix(..) => unreachable!(),
            Component::RootDir => {
                ret.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                ret.pop();
            }
            Component::Normal(c) => {
                ret.push(c);
            }
        }
    }
    ret
}

pub fn get_filename(path: &Path) -> String {
    path.file_name().unwrap().to_str().unwrap().to_string()
}

pub fn read<P: AsRef<Path>>(path: P) -> common::Result<Vec<u8>> {
    let file_size = fs::metadata(&path)?.len() as usize;
    let mut file = File::open(&path).unwrap_or_else(|_| {
        panic!(
            "Unable to open the file {}",
            path.as_ref().to_str().unwrap()
        )
    });

    let mut buf = Vec::with_capacity(file_size + 1);
    file.read_to_end(&mut buf).unwrap_or_else(|_| {
        panic!(
            "Unable to read the file {}",
            path.as_ref().to_str().unwrap()
        )
    });

    Ok(buf)
}

thread_local! {
    static MAX_THREADS: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Limits the threads used by `par_chunks` on the current thread, so that
/// several files dumped at the same time share the cores.
pub(crate) fn set_max_threads(n: usize) {
    MAX_THREADS.set(Some(n.max(1)));
}

/// Below this number of items, `par_chunks` doesn't spawn threads: the work
/// is too small to be worth it.
const PAR_CHUNKS_MIN_ITEMS: usize = 1024;

/// Splits `items` into one chunk per core, applies `f` to each chunk in parallel
/// and returns the results in order.
pub fn par_chunks<T: Sync, R: Send>(items: &[T], f: impl Fn(&[T]) -> R + Sync) -> Vec<R> {
    let threads = MAX_THREADS
        .get()
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    if threads == 1 || items.len() < PAR_CHUNKS_MIN_ITEMS {
        return vec![f(items)];
    }
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(items.len().div_ceil(threads))
            .map(|chunk| s.spawn(move || f(chunk)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

#[test]
fn test_par_chunks_keeps_order() {
    for n in [0, 1, 1024, 10_000] {
        let items: Vec<usize> = (0..n).collect();
        let res: Vec<usize> = par_chunks(&items, |c| c.to_vec()).concat();
        assert_eq!(res, items);
    }
}

/// Appends the lowercase hexadecimal representation of `n` to `out`, like `{:x}`.
#[inline]
pub(crate) fn push_hex(out: &mut Vec<u8>, n: u32) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 8];
    let mut i = buf.len();
    let mut n = n;
    loop {
        i -= 1;
        buf[i] = DIGITS[(n & 0xf) as usize];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

/// Appends the decimal representation of `n` to `out`, like `{}`.
#[inline]
pub(crate) fn push_dec(out: &mut Vec<u8>, n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    let mut n = n;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

#[test]
fn test_push_hex_dec() {
    for n in [0, 1, 9, 10, 15, 16, 255, 4096, 123_456_789, u32::MAX] {
        let mut out = Vec::new();
        push_hex(&mut out, n);
        out.push(b' ');
        push_dec(&mut out, n);
        assert_eq!(String::from_utf8(out).unwrap(), format!("{n:x} {n}"));
    }
}
