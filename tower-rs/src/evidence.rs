//! Evidence pack: an explicitly selected set of files, zipped
//! with an index and checksums.
//!
//! Deliberate constraints, mirroring the rest of the tower:
//! - Only files named on the command line are included. There is
//!   no directory sweep, so nothing rides along by accident.
//! - Count and total-size limits are enforced before writing.
//! - Symlinks, non-regular files, duplicate archive names, and
//!   names that would collide with the generated `INDEX.md` /
//!   `SHA256SUMS` are refused.
//! - Nothing is redacted. The pack says so, in `INDEX.md` and on
//!   the console, because a pack that looks sanitized but is not
//!   would be worse than no pack.
//! - The ZIP is written directly (stored, no compression) so the
//!   crate keeps its small dependency set. Entry timestamps are
//!   fixed, so the same selection packs to the same bytes.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_FILES: usize = 100;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const RESERVED: [&str; 2] = ["INDEX.md", "SHA256SUMS"];

pub struct PackEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Collect and validate the explicitly selected files.
pub fn collect(
    files: &[PathBuf],
    max_files: usize,
    max_total_bytes: u64,
) -> Result<Vec<PackEntry>, String> {
    if files.is_empty() {
        return Err("no files selected; an evidence pack is explicit selection only".into());
    }
    if files.len() > max_files {
        return Err(format!(
            "{} files selected, limit is {max_files}",
            files.len()
        ));
    }
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    for file in files {
        let meta = std::fs::symlink_metadata(file)
            .map_err(|e| format!("cannot stat {}: {e}", file.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused: {} is a symlink", file.display()));
        }
        if !meta.is_file() {
            return Err(format!("refused: {} is not a regular file", file.display()));
        }
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("refused: {} has no usable file name", file.display()))?
            .to_string();
        if RESERVED.contains(&name.as_str()) {
            return Err(format!(
                "refused: {name} would collide with the generated pack index"
            ));
        }
        if entries.iter().any(|e: &PackEntry| e.name == name) {
            return Err(format!("refused: duplicate archive name {name}"));
        }
        total += meta.len();
        if total > max_total_bytes {
            return Err(format!(
                "selected files exceed the total size limit ({max_total_bytes} bytes)"
            ));
        }
        let data =
            std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        let sha256 = sha256_hex(&data);
        entries.push(PackEntry { name, data, sha256 });
    }
    Ok(entries)
}

fn index_markdown(entries: &[PackEntry], created_at: &str) -> String {
    let mut out = String::new();
    out.push_str("# Evidence pack\n\n");
    out.push_str(&format!("Created: {created_at}\n\n"));
    out.push_str(
        "**Warning: nothing in this pack has been redacted.** Files are included \
         exactly as selected. Check for secrets and personal data before sharing.\n\n",
    );
    out.push_str("| file | bytes | sha256 |\n|---|---:|---|\n");
    for e in entries {
        out.push_str(&format!("| {} | {} | {} |\n", e.name, e.data.len(), e.sha256));
    }
    out.push_str("\nVerify with `sha256sum -c SHA256SUMS` after extracting.\n");
    out
}

/// Serialize entries as a stored (uncompressed) ZIP archive.
pub fn zip_bytes(entries: &[PackEntry]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for e in entries {
        let offset = out.len() as u32;
        let crc = crc32(&e.data);
        let size = e.data.len() as u32;
        let name = e.name.as_bytes();
        // Local file header. Fixed DOS date/time: 1980-01-01.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(&e.data);
        // Central directory entry.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x0021u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // central disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// Build the full pack (selected files + INDEX.md + SHA256SUMS).
pub fn build_pack(entries: Vec<PackEntry>, created_at: &str) -> Vec<u8> {
    let index = index_markdown(&entries, created_at);
    let mut sums = String::new();
    for e in &entries {
        sums.push_str(&format!("{}  {}\n", e.sha256, e.name));
    }
    sums.push_str(&format!("{}  INDEX.md\n", sha256_hex(index.as_bytes())));
    let mut all = entries;
    all.push(PackEntry {
        name: "INDEX.md".into(),
        sha256: sha256_hex(index.as_bytes()),
        data: index.into_bytes(),
    });
    all.push(PackEntry {
        name: "SHA256SUMS".into(),
        sha256: sha256_hex(sums.as_bytes()),
        data: sums.into_bytes(),
    });
    zip_bytes(&all)
}

pub fn cmd_evidence_pack(
    out: &Path,
    files: &[PathBuf],
    max_files: usize,
    max_total_bytes: u64,
    force: bool,
) -> i32 {
    if out.exists() && !force {
        eprintln!(
            "refused: {} already exists; pass --force to overwrite",
            out.display()
        );
        return 2;
    }
    let entries = match collect(files, max_files, max_total_bytes) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let count = entries.len();
    let bytes = build_pack(entries, &crate::now_iso());
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    match std::fs::write(out, &bytes) {
        Ok(()) => {
            println!(
                "evidence pack written: {} ({count} selected files + INDEX.md + SHA256SUMS, {} bytes)",
                out.display(),
                bytes.len()
            );
            println!("warning: nothing in this pack has been redacted; check before sharing");
            0
        }
        Err(e) => {
            eprintln!("cannot write {}: {e}", out.display());
            1
        }
    }
}
