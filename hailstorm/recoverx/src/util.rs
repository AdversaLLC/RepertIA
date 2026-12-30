//! Output-side safety shared by rar / image: no silent overwrite (the
//! archaeologist `--report` truncation bug, F13), never write onto the source,
//! and check free space before writing (Remo IDS_LOWDIKSPACE; ArtPlus's "3x the
//! card size" advice, which we replace with an exact figure).
use std::path::{Path, PathBuf};

/// Free bytes on the file system holding `p` (statvfs: f_bavail * f_frsize).
#[cfg(unix)]
pub fn free_bytes(p: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let probe = if p.exists() { p.to_path_buf() } else { p.parent().map(|x| if x.as_os_str().is_empty() { Path::new(".").to_path_buf() } else { x.to_path_buf() })? };
    let c = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut s) };
    if rc != 0 {
        return None;
    }
    Some(s.f_bavail as u64 * s.f_frsize as u64)
}
#[cfg(not(unix))]
pub fn free_bytes(_p: &Path) -> Option<u64> {
    None
}

/// Refuse to overwrite an existing file (unless forced), refuse to write onto
/// the source, and refuse when free space is below `need` bytes.
pub fn check_output(dst: &Path, source: &str, need: u64, force: bool) -> Result<(), String> {
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(dst), std::fs::canonicalize(source)) {
        if a == b {
            return Err("output is the source; refusing to write onto evidence".into());
        }
    }
    if dst.exists() && !force {
        return Err(format!("{} exists; pass --force to replace it", dst.display()));
    }
    if let Some(free) = free_bytes(dst) {
        if free < need {
            return Err(format!("insufficient disk space: {free} bytes free, {need} needed"));
        }
    }
    Ok(())
}

/// `name.ext` -> `name (1).ext`, `name (2).ext`, ... first that does not exist.
pub fn unique(p: &Path) -> PathBuf {
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
    for i in 1.. {
        let c = p.with_file_name(format!("{stem} ({i}){ext}"));
        if !c.exists() {
            return c;
        }
    }
    unreachable!()
}

/// RFC 4180 field quoting.
pub fn csvq(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}
