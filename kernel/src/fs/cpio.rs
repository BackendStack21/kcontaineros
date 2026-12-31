//! Zero-dependency SVR4 `cpio` `newc` (`"070701"` / `"070702"`) initramfs unpacker.
//! Unpacks an initramfs archive into the RAM-only root `tmpfs`, enforcing path-traversal
//! protection, stripping `S_ISUID`/`S_ISGID`, preserving hardlinks/symlinks, and applying
//! read-only directory permissions bottom-up after extraction.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{KResult, EINVAL};
use crate::fs::tmpfs::TmpInode;
use crate::vfs::path::MAX_PATH_LEN;
use crate::vfs::types::{Inode, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};

const HEADER_LEN: usize = 110;
const MAX_ENTRIES: usize = 4096;

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn parse_hex_u32(bytes: &[u8]) -> KResult<u32> {
    if bytes.len() != 8 {
        return Err(EINVAL);
    }
    let mut val: u32 = 0;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return Err(EINVAL),
        };
        val = (val << 4) | d;
    }
    Ok(val)
}

/// Unpack a `cpio` `newc` buffer into `root` (fs_id taken from `root.id().dev`).
/// Returns the number of unpacked filesystem entries.
pub fn unpack_newc(archive: &[u8], root: &Arc<TmpInode>) -> KResult<usize> {
    let fs_id = root.id().dev;
    let mut pos = 0usize;
    let mut count = 0usize;

    // Hardlink table keyed by `(devmajor, devminor, ino)` for `nlink > 1` regular files.
    let mut hardlinks: BTreeMap<(u32, u32, u32), Arc<TmpInode>> = BTreeMap::new();
    // Deferred directory permissions so `0555` directories can be populated before locking.
    let mut deferred_dirs: Vec<(Arc<TmpInode>, u32, u32, u32)> = Vec::new();
    // Reusable path component scratch buffer across entries (avoids per-entry heap allocs).
    let mut comps: Vec<&str> = Vec::with_capacity(16);

    while pos + HEADER_LEN <= archive.len() {
        let hdr = &archive[pos..pos + HEADER_LEN];
        if &hdr[0..6] != b"070701" && &hdr[0..6] != b"070702" {
            return Err(EINVAL);
        }

        let ino = parse_hex_u32(&hdr[6..14])?;
        let mode = parse_hex_u32(&hdr[14..22])?;
        let uid = parse_hex_u32(&hdr[22..30])?;
        let gid = parse_hex_u32(&hdr[30..38])?;
        let nlink = parse_hex_u32(&hdr[38..46])?;
        let _mtime = parse_hex_u32(&hdr[46..54])?;
        let filesize = parse_hex_u32(&hdr[54..62])? as usize;
        let devmajor = parse_hex_u32(&hdr[62..70])?;
        let devminor = parse_hex_u32(&hdr[70..78])?;
        let _rdevmajor = parse_hex_u32(&hdr[78..86])?;
        let _rdevminor = parse_hex_u32(&hdr[86..94])?;
        let namesize = parse_hex_u32(&hdr[94..102])? as usize;
        let _check = parse_hex_u32(&hdr[102..110])?;

        let name_start = pos + HEADER_LEN;
        let name_end = name_start.checked_add(namesize).ok_or(EINVAL)?;
        if name_end > archive.len() || namesize == 0 {
            return Err(EINVAL);
        }
        let raw_name = &archive[name_start..name_end];
        let name_bytes = raw_name.strip_suffix(b"\0").unwrap_or(raw_name);
        if name_bytes.contains(&0) {
            return Err(EINVAL);
        }
        let data_start = align4(name_end);
        let data_end = data_start.checked_add(filesize).ok_or(EINVAL)?;
        if data_end > archive.len() {
            return Err(EINVAL);
        }
        let data = &archive[data_start..data_end];
        pos = align4(data_end);

        if name_bytes == b"TRAILER!!!" {
            break;
        }

        count += 1;
        if count > MAX_ENTRIES {
            return Err(EINVAL);
        }

        let name_str = core::str::from_utf8(name_bytes).map_err(|_| EINVAL)?;
        // Normalize leading `./` or `/` and reject any `..` traversal component.
        comps.clear();
        for c in name_str.split('/') {
            if c.is_empty() || c == "." {
                continue;
            }
            if c == ".." {
                return Err(EINVAL);
            }
            comps.push(c);
        }
        if comps.is_empty() {
            // Root directory entry `.`
            deferred_dirs.push((root.clone(), mode, uid, gid));
            continue;
        }

        // Ensure all parent directories exist (writable during unpack).
        let mut cur = root.clone();
        for &dir_name in &comps[..comps.len() - 1] {
            cur = cur.ensure_child_dir(dir_name, 0o755, 0, 0)?;
        }
        let leaf = comps[comps.len() - 1];
        let ftype = mode & S_IFMT;
        // Strip S_ISUID / S_ISGID (hardened default).
        let safe_mode = mode & 0o1777;

        match ftype {
            S_IFDIR => {
                let dir = cur.ensure_child_dir(leaf, 0o755, uid, gid)?;
                deferred_dirs.push((dir, safe_mode, uid, gid));
            }
            S_IFREG => {
                let key = (devmajor, devminor, ino);
                if nlink > 1 {
                    if let Some(existing) = hardlinks.get(&key) {
                        if !data.is_empty() {
                            existing.set_file_bytes(data)?;
                        }
                        cur.insert_child_unchecked(leaf, existing.clone())?;
                        existing.inc_nlink();
                        continue;
                    }
                }
                let file = TmpInode::new_file(fs_id, safe_mode, uid, gid)?;
                file.set_file_bytes(data)?;
                if nlink > 1 {
                    hardlinks.insert(key, file.clone());
                }
                cur.insert_child_unchecked(leaf, file)?;
            }
            S_IFLNK => {
                if data.len() > MAX_PATH_LEN || data.contains(&0) {
                    return Err(EINVAL);
                }
                let target = core::str::from_utf8(data).map_err(|_| EINVAL)?;
                let sym = TmpInode::new_symlink(fs_id, String::from(target), uid, gid)?;
                cur.insert_child_unchecked(leaf, sym)?;
            }
            _ => {
                // Skip special device nodes in initramfs: /dev is managed by devtmpfs.
            }
        }
    }

    // Apply directory modes bottom-up so read-only (`0555`) dirs are locked after extraction.
    for (dir, mode, uid, gid) in deferred_dirs.into_iter().rev() {
        dir.set_meta(mode, uid, gid);
    }

    Ok(count)
}
