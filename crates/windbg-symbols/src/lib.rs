use anyhow::{bail, ensure, Context};
use reqwest::blocking::Client;
use reqwest::header::LOCATION;
use reqwest::{StatusCode, Url};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const MICROSOFT_SYMBOL_SERVER: &str = "https://msdl.microsoft.com/download/symbols";

const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
const OPTIONAL_HEADER_PE32: u16 = 0x10b;
const OPTIONAL_HEADER_PE32_PLUS: u16 = 0x20b;
const MAX_IMAGE_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// MSF 7.0 PDBs with 4 KiB pages cannot exceed 4 GiB.
const MAX_PDB_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Applies to each request and to each body read, not to the whole download.
const SYMBOL_SERVER_TIMEOUT: Duration = Duration::from_secs(60);
const SYMBOL_SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodeViewIdentity {
    pub pdb_name: String,
    pub pdb_guid: String,
    pub pdb_age: u32,
    pub pdb_store_key: String,
    pub pdb_store_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeIdentity {
    pub image_name: String,
    pub image_timestamp: u32,
    pub image_size: u32,
    pub image_store_key: String,
    pub image_store_path: String,
    pub codeview: CodeViewIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeImageIdentity {
    pub image_name: String,
    pub image_timestamp: u32,
    pub image_size: u32,
    pub image_store_key: String,
    pub image_store_path: String,
}

impl PeImageIdentity {
    pub fn new(
        image_name: impl Into<String>,
        image_timestamp: u32,
        image_size: u32,
    ) -> anyhow::Result<Self> {
        let image_name = image_name.into();
        ensure!(
            is_safe_file_name(&image_name),
            "PE image filename must be a basename without path separators"
        );
        let image_store_key = format!("{image_timestamp:08X}{image_size:X}");
        Ok(Self {
            image_store_path: format!("{image_name}\\{image_store_key}\\{image_name}"),
            image_name,
            image_timestamp,
            image_size,
            image_store_key,
        })
    }
}

pub fn inspect_pe_identity(path: &Path) -> anyhow::Result<PeIdentity> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    inspect_pe_identity_bytes(&data, path.file_name().and_then(|name| name.to_str()))
}

pub fn inspect_pe_identity_bytes(
    data: &[u8],
    image_name: Option<&str>,
) -> anyhow::Result<PeIdentity> {
    let pe_offset = read_u32(data, 0x3c)? as usize;
    ensure!(
        read_bytes(data, pe_offset, 4)? == b"PE\0\0",
        "missing PE signature"
    );

    let file_header = pe_offset + 4;
    let section_count = read_u16(data, file_header + 2)? as usize;
    let timestamp = read_u32(data, file_header + 4)?;
    let optional_size = read_u16(data, file_header + 16)? as usize;
    let optional = file_header + 20;
    let magic = read_u16(data, optional)?;
    let data_dir_base = match magic {
        OPTIONAL_HEADER_PE32 => optional + 96,
        OPTIONAL_HEADER_PE32_PLUS => optional + 112,
        _ => bail!("unsupported PE optional header magic 0x{magic:04x}"),
    };
    // NumberOfRvaAndSizes immediately precedes the data directory array.
    let data_dir_count = read_u32(data, data_dir_base - 4)? as usize;
    ensure!(
        data_dir_count > IMAGE_DIRECTORY_ENTRY_DEBUG
            && data_dir_base + (IMAGE_DIRECTORY_ENTRY_DEBUG + 1) * 8 <= optional + optional_size,
        "PE has no CodeView debug directory"
    );
    let image_size = read_u32(data, optional + 56)?;
    let section_table = optional + optional_size;
    let sections = read_sections(data, section_table, section_count)?;

    let debug_dir = data_dir_base + IMAGE_DIRECTORY_ENTRY_DEBUG * 8;
    let debug_rva = read_u32(data, debug_dir)?;
    let debug_size = read_u32(data, debug_dir + 4)?;
    ensure!(
        debug_rva != 0 && debug_size != 0,
        "PE has no CodeView debug directory"
    );
    let debug_offset = rva_to_file_offset(debug_rva, &sections)
        .with_context(|| format!("mapping debug directory RVA 0x{debug_rva:x}"))?;
    let codeview = read_codeview(data, debug_offset, debug_size as usize, &sections)?
        .context("PE has no RSDS CodeView record")?;
    let image_name = image_name
        .filter(|name| !name.is_empty())
        .context("PE image filename is required for symbol resolution")?
        .to_string();
    ensure!(
        is_safe_file_name(&image_name),
        "PE image filename must be a basename without path separators"
    );
    let image_store_key = format!("{timestamp:08X}{image_size:X}");
    Ok(PeIdentity {
        image_store_path: format!("{image_name}\\{image_store_key}\\{image_name}"),
        image_name,
        image_timestamp: timestamp,
        image_size,
        image_store_key,
        codeview,
    })
}

pub fn inspect_pe_image_identity(path: &Path) -> anyhow::Result<PeImageIdentity> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    inspect_pe_image_identity_bytes(&data, path.file_name().and_then(|name| name.to_str()))
}

pub fn inspect_pe_image_identity_bytes(
    data: &[u8],
    image_name: Option<&str>,
) -> anyhow::Result<PeImageIdentity> {
    let pe_offset = read_u32(data, 0x3c)? as usize;
    ensure!(
        read_bytes(data, pe_offset, 4)? == b"PE\0\0",
        "missing PE signature"
    );
    let file_header = pe_offset + 4;
    let timestamp = read_u32(data, file_header + 4)?;
    let optional = file_header + 20;
    let magic = read_u16(data, optional)?;
    ensure!(
        matches!(magic, OPTIONAL_HEADER_PE32 | OPTIONAL_HEADER_PE32_PLUS),
        "unsupported PE optional header magic 0x{magic:04x}"
    );
    let image_size = read_u32(data, optional + 56)?;
    let image_name = image_name
        .filter(|name| !name.is_empty())
        .context("PE image filename is required for symbol resolution")?;
    PeImageIdentity::new(image_name, timestamp, image_size)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeSymbolStatus {
    Cached,
    Downloaded,
    OfflineMissing,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeSymbolResult {
    pub status: NativeSymbolStatus,
    pub identity: PeIdentity,
    pub cache_dir: PathBuf,
    pub pdb_path: Option<PathBuf>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeImageStatus {
    Local,
    Cached,
    Downloaded,
    OfflineMissing,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeImageResult {
    pub status: NativeImageStatus,
    pub identity: PeImageIdentity,
    pub cache_dir: PathBuf,
    pub image_path: Option<PathBuf>,
    pub detail: String,
}

pub fn image_matches(path: &Path, expected: &PeImageIdentity) -> anyhow::Result<bool> {
    let actual = inspect_pe_image_identity(path)?;
    Ok(actual.image_timestamp == expected.image_timestamp
        && actual.image_size == expected.image_size)
}

pub fn prefetch_image(
    expected: PeImageIdentity,
    cache_dir: &Path,
    offline: bool,
) -> anyhow::Result<NativeImageResult> {
    let expected_path = cache_dir.join(&expected.image_store_path);
    if expected_path.is_file() && image_matches(&expected_path, &expected).unwrap_or(false) {
        return Ok(NativeImageResult {
            status: NativeImageStatus::Cached,
            identity: expected,
            cache_dir: cache_dir.to_path_buf(),
            image_path: Some(expected_path),
            detail: "A matching PE image is already present in the native image cache.".to_string(),
        });
    }
    if offline {
        return Ok(NativeImageResult {
            status: NativeImageStatus::OfflineMissing,
            identity: expected,
            cache_dir: cache_dir.to_path_buf(),
            image_path: None,
            detail: "Offline mode prevented native PE image download and the matching image is absent from the cache.".to_string(),
        });
    }

    download_image(&expected, cache_dir)?;
    ensure!(
        image_matches(&expected_path, &expected)?,
        "downloaded PE image did not match the requested timestamp and SizeOfImage"
    );
    Ok(NativeImageResult {
        status: NativeImageStatus::Downloaded,
        identity: expected,
        cache_dir: cache_dir.to_path_buf(),
        image_path: Some(expected_path),
        detail: "Downloaded and validated the matching PE image with the Rust-native symbol-server client.".to_string(),
    })
}

pub fn prefetch_pdb(
    image_path: &Path,
    cache_dir: &Path,
    offline: bool,
) -> anyhow::Result<NativeSymbolResult> {
    let identity = inspect_pe_identity(image_path)?;
    let expected_path = cache_dir.join(&identity.codeview.pdb_store_path);
    if expected_path.is_file() {
        return Ok(NativeSymbolResult {
            status: NativeSymbolStatus::Cached,
            identity,
            cache_dir: cache_dir.to_path_buf(),
            pdb_path: Some(expected_path),
            detail: "A matching PDB is already present in the native symbol cache.".to_string(),
        });
    }
    if offline {
        return Ok(NativeSymbolResult {
            status: NativeSymbolStatus::OfflineMissing,
            identity,
            cache_dir: cache_dir.to_path_buf(),
            pdb_path: None,
            detail: "Offline mode prevented native symbol download and the matching PDB is absent from the cache.".to_string(),
        });
    }
    let downloaded_path = download_pdb(&identity.codeview, cache_dir)?;
    Ok(NativeSymbolResult {
        status: NativeSymbolStatus::Downloaded,
        identity,
        cache_dir: cache_dir.to_path_buf(),
        pdb_path: Some(downloaded_path),
        detail: "Downloaded the matching PDB with the Rust-native symbol-server client."
            .to_string(),
    })
}

fn download_pdb(identity: &CodeViewIdentity, cache_dir: &Path) -> anyhow::Result<PathBuf> {
    let identity = identity.clone();
    let cache_dir = cache_dir.to_path_buf();
    run_download_thread(PDB_FILE, move || {
        download_pdb_blocking(&identity, &cache_dir).with_context(|| {
            format!(
                "downloading {} from {}",
                identity.pdb_store_path, MICROSOFT_SYMBOL_SERVER
            )
        })
    })
}

fn download_pdb_blocking(identity: &CodeViewIdentity, cache_dir: &Path) -> anyhow::Result<PathBuf> {
    let target = cache_dir.join(&identity.pdb_store_path);
    let parent = target.parent().context("PDB cache path has no parent")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating native symbol cache {}", parent.display()))?;
    let client = symbol_server_client()?;

    let url = symbol_store_url(&identity.pdb_store_path)?;
    if let Some(response) = get_microsoft_response(&client, url, PDB_FILE)? {
        stream_to_staged_file(response, parent, &identity.pdb_name, PDB_FILE)?.persist(&target)?;
        return Ok(target);
    }

    let compressed_path = compressed_store_path(&identity.pdb_store_path)
        .context("Microsoft Symbol Server returned HTTP 404 Not Found for PDB")?;
    let url = symbol_store_url(&compressed_path)?;
    let response = get_microsoft_response(&client, url, PDB_FILE)?.context(
        "Microsoft Symbol Server returned HTTP 404 Not Found for both the PDB and its CAB-compressed form",
    )?;
    let cabinet = stream_to_staged_file(response, parent, &identity.pdb_name, PDB_FILE)?;
    extract_cab(cabinet.path(), parent, &identity.pdb_name, PDB_FILE)?.persist(&target)?;
    Ok(target)
}

fn download_image(identity: &PeImageIdentity, cache_dir: &Path) -> anyhow::Result<()> {
    let identity = identity.clone();
    let cache_dir = cache_dir.to_path_buf();
    run_download_thread(IMAGE_FILE, move || {
        download_image_blocking(&identity, &cache_dir)
    })
}

fn download_image_blocking(identity: &PeImageIdentity, cache_dir: &Path) -> anyhow::Result<()> {
    let target = cache_dir.join(&identity.image_store_path);
    let parent = target.parent().context("image cache path has no parent")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating native image cache {}", parent.display()))?;
    let client = symbol_server_client()?;
    let response = get_microsoft_response(&client, image_download_url(identity)?, IMAGE_FILE)?
        .context("Microsoft Symbol Server returned HTTP 404 Not Found for native PE image")?;
    stream_to_staged_file(response, parent, &identity.image_name, IMAGE_FILE)?.persist(&target)
}

/// Runs a blocking download on its own thread, because reqwest's blocking
/// client panics when it is used from inside a Tokio runtime.
fn run_download_thread<T: Send + 'static>(
    kind: StoreFileKind,
    download: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    std::thread::Builder::new()
        .name(kind.thread_name.to_string())
        .spawn(download)
        .with_context(|| format!("starting {} download thread", kind.label))?
        .join()
        .map_err(|_| anyhow::anyhow!("{} download thread panicked", kind.label))?
}

/// Download policy for one kind of file fetched from the symbol store.
#[derive(Debug, Clone, Copy)]
struct StoreFileKind {
    label: &'static str,
    thread_name: &'static str,
    max_bytes: u64,
}

const IMAGE_FILE: StoreFileKind = StoreFileKind {
    label: "native PE image",
    thread_name: "windbg-symbol-image-download",
    max_bytes: MAX_IMAGE_DOWNLOAD_BYTES,
};

const PDB_FILE: StoreFileKind = StoreFileKind {
    label: "PDB",
    thread_name: "windbg-symbol-pdb-download",
    max_bytes: MAX_PDB_DOWNLOAD_BYTES,
};

/// A download staged next to its cache target; removed on drop unless persisted.
#[derive(Debug)]
struct StagedFile {
    path: PathBuf,
}

impl StagedFile {
    fn create(parent: &Path, file_name: &str) -> anyhow::Result<(Self, File)> {
        static DOWNLOAD_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let path = parent.join(format!(
            ".{file_name}.{}.{}.download",
            std::process::id(),
            DOWNLOAD_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating temporary cache file {}", path.display()))?;
        Ok((Self { path }, file))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically moves the staged file into the cache. A concurrent download
    /// that already produced `target` counts as success.
    fn persist(self, target: &Path) -> anyhow::Result<()> {
        match fs::rename(&self.path, target) {
            Ok(()) => Ok(()),
            Err(_) if target.is_file() => Ok(()),
            Err(error) => Err(error).with_context(|| {
                format!(
                    "atomically moving {} into {}",
                    self.path.display(),
                    target.display()
                )
            }),
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        // After a successful persist the path no longer exists.
        let _ = fs::remove_file(&self.path);
    }
}

fn stream_to_staged_file(
    mut response: reqwest::blocking::Response,
    parent: &Path,
    file_name: &str,
    kind: StoreFileKind,
) -> anyhow::Result<StagedFile> {
    if let Some(content_length) = response.content_length() {
        ensure_within_limit(content_length, kind)?;
    }
    let (staged, output) = StagedFile::create(parent, file_name)?;
    copy_bounded(&mut response, output, kind)
        .with_context(|| format!("downloading {}", kind.label))?;
    Ok(staged)
}

fn copy_bounded(
    reader: &mut impl Read,
    mut output: File,
    kind: StoreFileKind,
) -> anyhow::Result<u64> {
    let mut copied = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .with_context(|| format!("reading {} data", kind.label))?;
        if read == 0 {
            break;
        }
        copied += read as u64;
        ensure_within_limit(copied, kind)?;
        output
            .write_all(&buffer[..read])
            .with_context(|| format!("writing temporary {}", kind.label))?;
    }
    output
        .sync_all()
        .with_context(|| format!("flushing temporary {}", kind.label))?;
    Ok(copied)
}

fn ensure_within_limit(bytes: u64, kind: StoreFileKind) -> anyhow::Result<()> {
    ensure!(
        bytes <= kind.max_bytes,
        "{} download exceeds the {} MiB limit",
        kind.label,
        kind.max_bytes / (1024 * 1024)
    );
    Ok(())
}

/// Extracts the single file stored in a symbol-store CAB (for example `ntdll.pd_`).
fn extract_cab(
    cabinet_path: &Path,
    parent: &Path,
    file_name: &str,
    kind: StoreFileKind,
) -> anyhow::Result<StagedFile> {
    let input = File::open(cabinet_path)
        .with_context(|| format!("opening CAB-compressed {}", kind.label))?;
    let mut cabinet = cab::Cabinet::new(BufReader::new(input))
        .with_context(|| format!("parsing CAB-compressed {}", kind.label))?;
    let (entry_name, entry_size) = cabinet
        .folder_entries()
        .flat_map(|folder| folder.file_entries())
        .map(|file| (file.name().to_owned(), u64::from(file.uncompressed_size())))
        .next()
        .with_context(|| format!("CAB-compressed {} contains no files", kind.label))?;
    ensure_within_limit(entry_size, kind)?;
    let mut reader = cabinet
        .read_file(&entry_name)
        .with_context(|| format!("decompressing CAB-compressed {}", kind.label))?;
    let (staged, output) = StagedFile::create(parent, file_name)?;
    let extracted = copy_bounded(&mut reader, output, kind)?;
    ensure!(
        extracted == entry_size,
        "CAB-compressed {} produced {extracted} bytes, expected {entry_size}",
        kind.label
    );
    Ok(staged)
}

/// Symbol stores keep a CAB-compressed copy under the same name with the last
/// character replaced by `_` (`ntdll.pdb` becomes `ntdll.pd_`).
fn compressed_store_path(store_path: &str) -> Option<String> {
    let file_name = store_path.rsplit('\\').next()?;
    let (_, extension) = file_name.rsplit_once('.')?;
    if extension.is_empty() {
        return None;
    }
    let mut compressed = store_path.to_owned();
    compressed.pop();
    compressed.push('_');
    Some(compressed)
}

fn image_download_url(identity: &PeImageIdentity) -> anyhow::Result<Url> {
    symbol_store_url(&identity.image_store_path)
}

fn symbol_store_url(store_path: &str) -> anyhow::Result<Url> {
    let mut url =
        Url::parse(MICROSOFT_SYMBOL_SERVER).context("parsing Microsoft Symbol Server URL")?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("Microsoft Symbol Server URL cannot have a path"))?
        .pop_if_empty()
        .extend(store_path.split('\\'));
    ensure_microsoft_symbol_url(&url)?;
    Ok(url)
}

fn symbol_server_client() -> anyhow::Result<Client> {
    Client::builder()
        .connect_timeout(SYMBOL_SERVER_CONNECT_TIMEOUT)
        .timeout(SYMBOL_SERVER_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("creating symbol server download client")
}

/// Fetches `url`, following allowlisted redirects. Returns `None` for HTTP 404.
fn get_microsoft_response(
    client: &Client,
    mut url: Url,
    kind: StoreFileKind,
) -> anyhow::Result<Option<reqwest::blocking::Response>> {
    for _ in 0..=MAX_REDIRECTS {
        ensure_microsoft_symbol_url(&url)?;
        let response = client
            .get(url.clone())
            .send()
            .with_context(|| format!("downloading {} from {url}", kind.label))?;
        let status = response.status();
        if status.is_success() {
            return Ok(Some(response));
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status.is_redirection() {
            let location = response
                .headers()
                .get(LOCATION)
                .context("Microsoft Symbol Server redirect omitted Location")?
                .to_str()
                .context("Microsoft Symbol Server redirect Location was not valid text")?;
            url = url
                .join(location)
                .context("resolving Microsoft Symbol Server redirect")?;
            continue;
        }
        bail!(
            "Microsoft Symbol Server returned HTTP {status} for {}",
            kind.label
        );
    }
    bail!(
        "Microsoft Symbol Server exceeded {MAX_REDIRECTS} {} redirects",
        kind.label
    )
}

fn ensure_microsoft_symbol_url(url: &Url) -> anyhow::Result<()> {
    ensure!(
        url.scheme() == "https",
        "native symbol downloads require HTTPS"
    );
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "msdl.microsoft.com" | "download.microsoft.com"
    ) || (host.starts_with("vsblobprod") && host.ends_with(".blob.core.windows.net"));
    ensure!(
        allowed,
        "native symbol download redirect host {host:?} is not in the Microsoft allowlist"
    );
    Ok(())
}

fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.chars().any(char::is_control)
        && Path::new(name)
            .file_name()
            .is_some_and(|file_name| file_name == name)
}

#[derive(Debug, Clone)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

fn read_sections(data: &[u8], offset: usize, count: usize) -> anyhow::Result<Vec<Section>> {
    let mut sections = Vec::with_capacity(count);
    for index in 0..count {
        let offset = offset + index * 40;
        sections.push(Section {
            virtual_size: read_u32(data, offset + 8)?,
            virtual_address: read_u32(data, offset + 12)?,
            raw_size: read_u32(data, offset + 16)?,
            raw_offset: read_u32(data, offset + 20)?,
        });
    }
    Ok(sections)
}

fn rva_to_file_offset(rva: u32, sections: &[Section]) -> anyhow::Result<usize> {
    sections
        .iter()
        .find_map(|section| {
            if section.raw_offset == 0 || section.raw_size == 0 || rva < section.virtual_address {
                return None;
            }
            let delta = rva - section.virtual_address;
            let bound = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size.min(section.raw_size)
            };
            (delta < bound)
                .then(|| (section.raw_offset as usize).checked_add(delta as usize))
                .flatten()
        })
        .context("RVA does not map to a PE section")
}

fn read_codeview(
    data: &[u8],
    directory_offset: usize,
    directory_size: usize,
    sections: &[Section],
) -> anyhow::Result<Option<CodeViewIdentity>> {
    for index in 0..directory_size / 28 {
        let offset = directory_offset + index * 28;
        if read_u32(data, offset + 12)? != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let size = read_u32(data, offset + 16)? as usize;
        let rva = read_u32(data, offset + 20)?;
        let raw_offset = read_u32(data, offset + 24)? as usize;
        let file_offset = if raw_offset != 0 {
            raw_offset
        } else if rva != 0 {
            rva_to_file_offset(rva, sections)?
        } else {
            continue;
        };
        let payload = read_bytes(data, file_offset, size)?;
        if payload.len() < 24 || &payload[..4] != b"RSDS" {
            continue;
        }
        let guid = pdb_guid_string(&payload[4..20]);
        let age = read_u32(payload, 20)?;
        let pdb_path = read_null_terminated_string(&payload[24..]);
        let pdb_name = pdb_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|name| is_safe_file_name(name))
            .context("RSDS CodeView record has no valid PDB filename")?
            .to_string();
        let pdb_store_key = format!("{guid}{age:X}");
        return Ok(Some(CodeViewIdentity {
            pdb_store_path: format!("{pdb_name}\\{pdb_store_key}\\{pdb_name}"),
            pdb_name,
            pdb_guid: guid,
            pdb_age: age,
            pdb_store_key,
        }));
    }
    Ok(None)
}

fn read_bytes(data: &[u8], offset: usize, size: usize) -> anyhow::Result<&[u8]> {
    data.get(offset..offset.saturating_add(size))
        .context("PE record is outside the input file")
}

fn read_u16(data: &[u8], offset: usize) -> anyhow::Result<u16> {
    let bytes: [u8; 2] = read_bytes(data, offset, 2)?
        .try_into()
        .expect("fixed-size slice");
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> anyhow::Result<u32> {
    let bytes: [u8; 4] = read_bytes(data, offset, 4)?
        .try_into()
        .expect("fixed-size slice");
    Ok(u32::from_le_bytes(bytes))
}

fn read_null_terminated_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn pdb_guid_string(bytes: &[u8]) -> String {
    let d1 = u32::from_le_bytes(bytes[0..4].try_into().expect("GUID d1"));
    let d2 = u16::from_le_bytes(bytes[4..6].try_into().expect("GUID d2"));
    let d3 = u16::from_le_bytes(bytes[6..8].try_into().expect("GUID d3"));
    format!(
        "{d1:08X}{d2:04X}{d3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rsds_identity_has_the_documented_symbol_store_key() {
        let bytes = [
            0x23, 0xBC, 0x24, 0x19, 0x09, 0x55, 0xF8, 0x19, 0x8B, 0x17, 0xA3, 0x84, 0xB9, 0x44,
            0xB5, 0x43,
        ];
        let guid = pdb_guid_string(&bytes);
        assert_eq!(guid, "1924BC23550919F88B17A384B944B543");
    }

    #[test]
    fn image_store_url_uses_timestamp_and_image_size() {
        let identity = PeImageIdentity::new("ntoskrnl.exe", 0x90B0_83DA, 0x0145_0000).unwrap();

        assert_eq!(identity.image_store_key, "90B083DA1450000");
        assert_eq!(
            image_download_url(&identity).unwrap().as_str(),
            "https://msdl.microsoft.com/download/symbols/ntoskrnl.exe/90B083DA1450000/ntoskrnl.exe"
        );
    }

    #[test]
    fn image_store_key_zero_pads_timestamp_to_eight_digits() {
        let identity = PeImageIdentity::new("ntdll.dll", 0x0012_3456, 0x0020_1000).unwrap();

        assert_eq!(identity.image_store_key, "00123456201000");
        assert_eq!(
            identity.image_store_path,
            "ntdll.dll\\00123456201000\\ntdll.dll"
        );
    }

    #[test]
    fn pe_identity_ignores_debug_slot_beyond_number_of_rva_and_sizes() {
        let mut bytes = test_pe_header(0x4A63_AF4E, 0x0145_0000);
        let optional = 0x84 + 20;
        // Only six data directories are present; the bytes where the debug
        // directory would be belong to something else (e.g. the section table).
        bytes[0x84 + 16..0x84 + 18].copy_from_slice(&(112u16 + 6 * 8).to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&6u32.to_le_bytes());
        let debug_dir = optional + 112 + IMAGE_DIRECTORY_ENTRY_DEBUG * 8;
        bytes[debug_dir..debug_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[debug_dir + 4..debug_dir + 8].copy_from_slice(&28u32.to_le_bytes());

        let error = inspect_pe_identity_bytes(&bytes, Some("test.exe")).unwrap_err();
        assert!(
            error.to_string().contains("no CodeView debug directory"),
            "{error:#}"
        );
    }

    #[test]
    fn compressed_store_path_replaces_last_extension_character() {
        assert_eq!(
            compressed_store_path("ntdll.pdb\\ABC1\\ntdll.pdb").as_deref(),
            Some("ntdll.pdb\\ABC1\\ntdll.pd_")
        );
        assert_eq!(compressed_store_path("name.\\ABC1\\name."), None);
        assert_eq!(compressed_store_path("name\\ABC1\\name"), None);
    }

    #[test]
    fn symbol_store_url_percent_encodes_file_names() {
        assert_eq!(
            symbol_store_url("a#b?.pdb\\ABC1\\a#b?.pd_")
                .unwrap()
                .as_str(),
            "https://msdl.microsoft.com/download/symbols/a%23b%3F.pdb/ABC1/a%23b%3F.pd_"
        );
    }

    #[test]
    fn extract_cab_returns_the_compressed_pdb() {
        let directory = test_directory();
        fs::create_dir_all(&directory).unwrap();
        let payload = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".repeat(1000);
        let cabinet = write_test_cab(&directory, "ntdll.pdb", &payload);

        let staged = extract_cab(&cabinet, &directory, "ntdll.pdb", PDB_FILE).unwrap();
        let target = directory.join("ntdll.pdb");
        assert_eq!(fs::read(staged.path()).unwrap(), payload);
        staged.persist(&target).unwrap();

        assert_eq!(fs::read(&target).unwrap(), payload);
        assert_eq!(staged_download_count(&directory), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn extract_cab_rejects_entries_over_the_size_limit_without_leaving_files() {
        let directory = test_directory();
        fs::create_dir_all(&directory).unwrap();
        let cabinet = write_test_cab(&directory, "ntdll.pdb", &[0u8; 2048]);
        let small = StoreFileKind {
            max_bytes: 1024,
            ..PDB_FILE
        };

        let error = extract_cab(&cabinet, &directory, "ntdll.pdb", small).unwrap_err();

        assert!(error.to_string().contains("exceeds"), "{error:#}");
        assert_eq!(staged_download_count(&directory), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn staged_file_is_removed_when_streamed_data_exceeds_the_limit() {
        let directory = test_directory();
        fs::create_dir_all(&directory).unwrap();
        let small = StoreFileKind {
            max_bytes: 1024,
            ..IMAGE_FILE
        };

        let (staged, output) = StagedFile::create(&directory, "ntdll.dll").unwrap();
        let error = copy_bounded(&mut &[0u8; 2048][..], output, small).unwrap_err();
        drop(staged);

        assert!(error.to_string().contains("exceeds"), "{error:#}");
        assert_eq!(staged_download_count(&directory), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    fn write_test_cab(directory: &Path, entry_name: &str, payload: &[u8]) -> PathBuf {
        let path = directory.join("test.pd_");
        let mut builder = cab::CabinetBuilder::new();
        builder
            .add_folder(cab::CompressionType::MsZip)
            .add_file(entry_name);
        let mut writer = builder.build(File::create(&path).unwrap()).unwrap();
        while let Some(mut file) = writer.next_file().unwrap() {
            file.write_all(payload).unwrap();
        }
        writer.finish().unwrap();
        path
    }

    fn staged_download_count(directory: &Path) -> usize {
        fs::read_dir(directory)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".download")
            })
            .count()
    }

    #[test]
    fn image_download_allowlist_accepts_only_microsoft_symbol_hosts() {
        assert!(ensure_microsoft_symbol_url(
            &Url::parse("https://msdl.microsoft.com/download/symbols/").unwrap()
        )
        .is_ok());
        assert!(ensure_microsoft_symbol_url(
            &Url::parse("https://vsblobprodscussu5shard42.blob.core.windows.net/image").unwrap()
        )
        .is_ok());
        assert!(
            ensure_microsoft_symbol_url(&Url::parse("https://example.com/image").unwrap()).is_err()
        );
        assert!(ensure_microsoft_symbol_url(
            &Url::parse("http://msdl.microsoft.com/download/symbols/").unwrap()
        )
        .is_err());
    }

    #[test]
    fn image_identity_rejects_mismatched_timestamp_or_size() {
        let bytes = test_pe_header(0x4A63_AF4E, 0x0145_0000);
        let observed = inspect_pe_image_identity_bytes(&bytes, Some("ntoskrnl.exe")).unwrap();
        let expected = PeImageIdentity::new("ntoskrnl.exe", 0x90B0_83DA, 0x0145_0000).unwrap();

        assert_ne!(observed.image_timestamp, expected.image_timestamp);
        assert_eq!(observed.image_size, expected.image_size);
    }

    #[test]
    fn image_cache_and_offline_mode_do_not_contact_the_network() {
        let cache = test_directory();
        let identity = PeImageIdentity::new("ntoskrnl.exe", 0x90B0_83DA, 0x0145_0000).unwrap();

        let missing = prefetch_image(identity.clone(), &cache, true).unwrap();
        assert_eq!(missing.status, NativeImageStatus::OfflineMissing);
        assert!(missing.image_path.is_none());

        let cached_path = cache.join(&identity.image_store_path);
        fs::create_dir_all(cached_path.parent().unwrap()).unwrap();
        fs::write(
            &cached_path,
            test_pe_header(identity.image_timestamp, identity.image_size),
        )
        .unwrap();

        let cached = prefetch_image(identity, &cache, true).unwrap();
        assert_eq!(cached.status, NativeImageStatus::Cached);
        assert_eq!(cached.image_path.as_deref(), Some(cached_path.as_path()));
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn rva_to_file_offset_rejects_uninitialized_tail_and_bss_sections() {
        let sections = vec![
            Section {
                virtual_address: 0x1000,
                virtual_size: 0x2000,
                raw_offset: 0x400,
                raw_size: 0x800,
            },
            Section {
                virtual_address: 0x3000,
                virtual_size: 0x1000,
                raw_offset: 0,
                raw_size: 0,
            },
        ];
        assert_eq!(rva_to_file_offset(0x1100, &sections).unwrap(), 0x500);
        assert!(rva_to_file_offset(0x1800, &sections).is_err());
        assert!(rva_to_file_offset(0x3000, &sections).is_err());
    }

    #[test]
    fn safe_file_name_rejects_alternate_data_streams_and_dot_segments() {
        assert!(is_safe_file_name("ntoskrnl.exe"));
        assert!(!is_safe_file_name("."));
        assert!(!is_safe_file_name(".."));
        assert!(!is_safe_file_name("ntoskrnl.exe:zone.identifier"));
        assert!(!is_safe_file_name("dir/ntoskrnl.exe"));
        assert!(!is_safe_file_name("dir\\ntoskrnl.exe"));
    }

    fn test_pe_header(timestamp: u32, image_size: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let file_header = 0x84;
        bytes[file_header + 4..file_header + 8].copy_from_slice(&timestamp.to_le_bytes());
        let optional = file_header + 20;
        bytes[optional..optional + 2].copy_from_slice(&OPTIONAL_HEADER_PE32_PLUS.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&image_size.to_le_bytes());
        bytes
    }

    fn test_directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "windbg-symbols-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
}
