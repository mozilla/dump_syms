// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// http://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use dirs::home_dir;
use futures::{stream, StreamExt};
use reqwest::{blocking, header::USER_AGENT, Client, StatusCode};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::runtime::Runtime;
use url::Url;

use crate::common;
use crate::utils;

const DEFAULT_STORE: &str = "https://msdl.microsoft.com/download/symbols";
const DEFAULT_USER_AGENT: &str = "Microsoft-Symbol-Server/6.3.0.0";

#[derive(Debug)]
pub struct SymbolServer {
    cache: Option<String>,
    server: String,
}

#[derive(Clone, Debug)]
struct Job {
    cache: Option<PathBuf>,
    url: String,
}

impl Job {
    fn new(cache: Option<PathBuf>, url: String) -> common::Result<Self> {
        anyhow::ensure!(Url::parse(&url).is_ok(), "Invalid url: {url}");
        Ok(Self { cache, url })
    }
}

fn correct_path(path: &str) -> String {
    let Some(home) = home_dir() else {
        return path.to_string();
    };
    if let Some(stripped_pah) = path.strip_prefix('~') {
        format!("{}{}", home.display(), stripped_pah)
    } else {
        path.to_string()
    }
}

fn parse_srv(path: &str) -> Option<SymbolServer> {
    // srv*symbolstore, or srv*localsymbolcache*symbolstore
    let parts: Vec<_> = path.split('*').map(str::trim).collect();
    if parts.is_empty() || parts[0].to_lowercase() != "srv" {
        return None;
    }
    let server = match parts.len() {
        1 => SymbolServer {
            cache: None,
            server: DEFAULT_STORE.to_string(),
        },
        2 => SymbolServer {
            cache: None,
            server: parts[1].to_string(),
        },
        3 => SymbolServer {
            cache: Some(correct_path(parts[1])),
            server: parts[2].to_string(),
        },
        _ => return None,
    };

    Some(server)
}

fn parse_sympath(path: &str) -> Vec<SymbolServer> {
    path.split([';', '\n']).filter_map(parse_srv).collect()
}

fn read_config() -> Option<Vec<SymbolServer>> {
    let home = home_dir()?;

    let conf = home.join(".dump_syms").join("config");
    if !conf.exists() {
        return None;
    }

    let mut file =
        File::open(&conf).unwrap_or_else(|_| panic!("Unable to open the file {}", conf.display()));
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .unwrap_or_else(|_| panic!("Unable to read the file {}", conf.display()));

    let content = String::from_utf8(buf)
        .unwrap_or_else(|_| panic!("Not utf-8 data in the file {}", conf.display()));

    read_config_from_str(&content)
}

fn read_config_from_str(s: &str) -> Option<Vec<SymbolServer>> {
    let servers = parse_sympath(s);
    if servers.is_empty() {
        None
    } else {
        Some(servers)
    }
}

pub fn get_sym_servers(symbol_server: Option<&str>) -> Option<Vec<SymbolServer>> {
    symbol_server.map_or_else(read_config, read_config_from_str)
}

fn copy_in_cache(path: Option<PathBuf>, data: &[u8]) -> bool {
    if data.is_empty() || data.starts_with(b"Symbol Not Found") {
        return false;
    }

    let Some(path) = path else {
        return true;
    };

    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent).unwrap_or_else(|_| {
                panic!("Unable to create cache directory {}", parent.display())
            });
        }
    }

    let output = File::create(&path)
        .unwrap_or_else(|_| panic!("Cannot open file {} for writing", path.display()));
    let mut output = BufWriter::new(output);
    output
        .write_all(data)
        .unwrap_or_else(|_| panic!("Cannot write file {}", path.display()));

    true
}

fn search_in_cache(
    servers: &[SymbolServer],
    id: &str,
    base: &Path,
    file_name: &str,
) -> Option<PathBuf> {
    for cache in servers.iter().filter_map(|x| x.cache.as_ref()) {
        let path = PathBuf::from(cache).join(base).join(id).join(file_name);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn get_jobs(servers: &[SymbolServer], id: &str, base: &Path, file_name: &str) -> Vec<Job> {
    // The query urls are: https://symbols.mozilla.org/xul.pdb/DEBUG_ID/xul.pd_
    let mut jobs = Vec::new();
    for server in servers.iter() {
        let path = server
            .cache
            .as_ref()
            .map(|cache| PathBuf::from(cache).join(base).join(id).join(file_name));
        let job = Job::new(
            path.clone(),
            format!("{}/{}/{}/{}", server.server, file_name, id, file_name),
        )
        .unwrap_or_else(|e| panic!("{}", e));
        jobs.push(job);
        if !file_name.ends_with('_') {
            let job = Job::new(
                path,
                format!(
                    "{}/{}/{}/{}_",
                    server.server,
                    file_name,
                    id,
                    &file_name[..file_name.len() - 1]
                ),
            )
            .unwrap_or_else(|e| panic!("{}", e));
            jobs.push(job);
        }
    }

    jobs
}

async fn check_if_file_exists(results: Arc<Mutex<Vec<(bool, Job)>>>, client: &Client, job: Job) {
    if let Ok(res) = client
        .head(&job.url)
        .header(USER_AGENT, DEFAULT_USER_AGENT)
        .send()
        .await
    {
        // The Microsoft symbol server randomly answers 405 to HEAD requests for
        // existing files, so keep them and let the GET request decide.
        let status = res.status();
        if status == StatusCode::OK || status == StatusCode::METHOD_NOT_ALLOWED {
            results
                .lock()
                .expect("another thread panicked while holding the lock")
                .push((status != StatusCode::OK, job));
        }
    }
}

/// Returns the jobs whose file may exist, the most likely ones first.
fn check_data(jobs: Vec<Job>) -> Vec<Job> {
    let client = Client::new();
    let n_queries = jobs.len();
    let results = Arc::new(Mutex::new(Vec::new()));

    Runtime::new()
        .expect("failed to create the tokio runtime")
        .block_on(async {
            stream::iter(jobs)
                .map({
                    let results = &results;
                    let client = &client;
                    move |job| check_if_file_exists(Arc::clone(results), client, job)
                })
                .buffer_unordered(n_queries)
                .collect::<Vec<()>>()
                .await
        });

    let mut results = Arc::try_unwrap(results)
        .expect("the requests holding the results are done")
        .into_inner()
        .expect("another thread panicked while holding the lock");
    results.sort_by_key(|(maybe, _)| *maybe);
    results.into_iter().map(|(_, job)| job).collect()
}

fn fetch_data(jobs: Vec<Job>) -> Option<Vec<u8>> {
    let client = blocking::Client::new();
    check_data(jobs).into_iter().find_map(|job| {
        let mut resp = client
            .get(&job.url)
            .header(USER_AGENT, DEFAULT_USER_AGENT)
            .send()
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let mut buf = Vec::new();
        resp.copy_to(&mut buf).ok()?;
        copy_in_cache(job.cache, &buf).then_some(buf)
    })
}

pub fn search_file(
    file_name: String,
    id: &str,
    sym_servers: Option<&Vec<SymbolServer>>,
) -> (Option<Vec<u8>>, String) {
    if file_name.is_empty() {
        return (None, file_name);
    }

    let Some(servers) = sym_servers else {
        return (None, file_name);
    };

    let base = utils::get_base(&file_name);

    // Start with the caches
    if let Some(path) = search_in_cache(servers, id, &base, &file_name) {
        return (Some(utils::read_file(path)), file_name);
    }

    // Try the symbol servers
    // Each job contains the path where to cache data (if one) and a query url
    let jobs = get_jobs(servers, id, &base, &file_name);
    let buf = fetch_data(jobs);

    if let Some(buf) = buf {
        let path = PathBuf::from(&file_name);
        let buf = utils::read_cabinet(buf, path)
            .unwrap_or_else(|| panic!("Unable to read the file {} from the server", file_name));
        (Some(buf), file_name)
    } else {
        (None, file_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    /// Starts a server answering like the Microsoft symbol server sometimes does:
    /// 405 to every HEAD request, and `data` to a GET request on `path`.
    fn start_server(path: &'static str, data: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                // Skip the headers.
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 2 {
                    line.clear();
                }
                let (status, body) = if request.starts_with("HEAD") {
                    ("405 Method Not Allowed", &b""[..])
                } else if request.split(' ').nth(1) == Some(path) {
                    ("200 OK", data)
                } else {
                    ("404 Not Found", &b"Not found"[..])
                };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        url
    }

    fn get_servers(url: String, cache: &Path) -> Vec<SymbolServer> {
        vec![SymbolServer {
            cache: Some(cache.to_str().unwrap().to_string()),
            server: url,
        }]
    }

    #[test]
    fn test_head_not_allowed() {
        let url = start_server("/foo.pdb/ABCD1/foo.pdb", b"some data");
        let cache = tempfile::tempdir().unwrap();
        let servers = get_servers(url, cache.path());

        let (buf, _) = search_file("foo.pdb".to_string(), "ABCD1", Some(&servers));

        assert_eq!(buf.as_deref(), Some(&b"some data"[..]));
        assert!(cache.path().join("foo.pdb/ABCD1/foo.pdb").exists());
    }

    #[test]
    fn test_head_not_allowed_missing_file() {
        let url = start_server("/foo.pdb/ABCD1/foo.pdb", b"some data");
        let cache = tempfile::tempdir().unwrap();
        let servers = get_servers(url, cache.path());

        let (buf, _) = search_file("bar.pdb".to_string(), "ABCD1", Some(&servers));

        // The 404 page must not be returned or cached.
        assert!(buf.is_none());
        assert!(!cache.path().join("bar.pdb").exists());
    }
}
