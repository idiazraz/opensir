//! Public-domain (credited to `xsyetopz/gamesir-fw`) resource carver for user-supplied
//! `HJC.GameSir.Nexus2_0.dll` binaries. Extracts embedded official `.ufw` and `.json` files
//! locally without bundling any proprietary assets.

use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const NEXUS_RESOURCE_PREFIX: &[u8] = b"HJC.GameSir.Nexus2_0.";

#[derive(Debug, Error)]
pub enum NexusCarveError {
    #[error("I/O error on {path}: {err}")]
    Io { path: String, err: String },
    #[error("invalid Nexus DLL layout: {0}")]
    Invalid(String),
}

fn window(data: &[u8], at: usize, len: usize) -> &[u8] {
    let s = at.min(data.len());
    let e = s.saturating_add(len).min(data.len());
    &data[s..e]
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn varint(data: &[u8], at: usize) -> Result<(u32, usize), NexusCarveError> {
    let byte = |n: usize| {
        data.get(at + n)
            .map(|&b| u32::from(b))
            .ok_or_else(|| NexusCarveError::Invalid("resource table truncated".into()))
    };
    let x = byte(0)?;
    let (val, len) = if x & 1 == 0 {
        (x >> 1, 1)
    } else if x & 3 == 1 {
        ((x >> 2) | (byte(1)? << 6), 2)
    } else if x & 7 == 3 {
        ((x >> 3) | (byte(1)? << 5) | (byte(2)? << 13), 3)
    } else if x & 15 == 7 {
        (
            (x >> 4) | (byte(1)? << 4) | (byte(2)? << 12) | (byte(3)? << 20),
            4,
        )
    } else {
        let raw = window(data, at + 1, 4);
        let arr: [u8; 4] = raw
            .try_into()
            .map_err(|_| NexusCarveError::Invalid("resource table truncated".into()))?;
        (u32::from_le_bytes(arr), 5)
    };
    Ok((val, at + len))
}

fn name_end(data: &[u8], start: usize) -> Option<usize> {
    let mut end = start + NEXUS_RESOURCE_PREFIX.len();
    loop {
        if !data.get(end).is_some_and(|b| b.is_ascii_graphic() || *b == b' ') {
            return None;
        }
        end += 1;
        let rest = &data[end..];
        for ext in [&b".ufw"[..], &b".json"[..]] {
            if rest.starts_with(ext) {
                return Some(end + ext.len());
            }
        }
    }
}

/// Carves all embedded `.ufw` and `.json` resources out of a local `HJC.GameSir.Nexus2_0.dll`.
pub fn carve_nexus_dll(dll: &Path, out_dir: &Path) -> Result<Vec<(usize, PathBuf)>, NexusCarveError> {
    let data = fs::read(dll).map_err(|e| NexusCarveError::Io {
        path: dll.display().to_string(),
        err: e.to_string(),
    })?;

    let mut entries = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = find_subslice(&data[from..], NEXUS_RESOURCE_PREFIX) {
        let at = from + rel;
        let Some(end) = name_end(&data, at) else {
            from = at + 1;
            continue;
        };
        let (offset, next) = varint(&data, end)?;
        let (length, _) = varint(&data, next)?;
        let name = String::from_utf8_lossy(&data[at + NEXUS_RESOURCE_PREFIX.len()..end]).into_owned();
        entries.push((name, offset, length));
        from = end;
    }

    let first = entries
        .iter()
        .min_by_key(|e| e.1)
        .ok_or_else(|| {
            NexusCarveError::Invalid(format!(
                "no {}* resource entries found in {}",
                String::from_utf8_lossy(NEXUS_RESOURCE_PREFIX),
                dll.display()
            ))
        })?;

    let base = data
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'[' || b == b'{')
        .map(|(at, _)| at)
        .find(|&at| {
            serde_json::from_slice::<serde_json::Value>(window(&data, at, first.2 as usize)).is_ok()
        })
        .ok_or_else(|| {
            NexusCarveError::Invalid(format!("blob base not found (first resource {})", first.0))
        })?;

    let mut written = Vec::with_capacity(entries.len());
    for (name, offset, length) in &entries {
        let parts: Vec<&str> = name.split('.').collect();
        let mut path = out_dir.to_path_buf();
        if let [dirs @ .., stem, ext] = parts.as_slice() {
            for d in dirs {
                path.push(d);
            }
            path.push(format!("{stem}.{ext}"));
        } else {
            path.push(name);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| NexusCarveError::Io {
                path: parent.display().to_string(),
                err: e.to_string(),
            })?;
        }
        let body = window(&data, base.saturating_add(*offset as usize), *length as usize);
        fs::write(&path, body).map_err(|e| NexusCarveError::Io {
            path: path.display().to_string(),
            err: e.to_string(),
        })?;
        written.push((*length as usize, path));
    }

    Ok(written)
}
