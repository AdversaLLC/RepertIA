//! recoverx - data recovery from disk images and devices.
//! Read-only on the source. Never writes to the disk it recovers from.
mod carve;
mod cmd_entropy;
mod cmd_image;
mod cmd_rar;
mod detect;
mod disk;
mod entropy;
mod fat;
mod image;
mod ntfs;
mod part;
mod rar;
mod structure;
mod util;

use clap::{Parser, Subcommand};
use disk::{human, Disk};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(version, about = "Recover deleted and lost files from disk images and devices (read-only).")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Partitions, file systems, lost partitions and deleted-file counts
    Info { source: String },
    /// Recover deleted files from NTFS/FAT with names and folders
    Undelete {
        source: String,
        #[arg(short, long)]
        out: PathBuf,
        /// also copy files that are not deleted
        #[arg(long)]
        all: bool,
    },
    /// Signature carving (works with no file system at all)
    Carve {
        source: String,
        #[arg(short, long)]
        out: PathBuf,
        /// only carve clusters the file system marks free
        #[arg(long)]
        free_only: bool,
        /// header alignment in bytes (default: cluster size, else 512)
        #[arg(long)]
        align: Option<u64>,
        /// smallest text file to carve, in bytes (0 = do not carve text)
        #[arg(long, default_value_t = TEXT_MIN)]
        text_min: u64,
        /// fewest line breaks a carved text file must have
        #[arg(long, default_value_t = TEXT_LINES)]
        text_lines: u64,
        /// Do not report likely file starts found inside a longer text hit
        #[arg(long)]
        no_text_inner: bool,
        /// write only these kinds or extensions (comma separated, e.g. gguf,pdf,png)
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// do not write these kinds or extensions (comma separated)
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,
        /// do not write hits larger than this many bytes
        #[arg(long)]
        max_size: Option<u64>,
    },
    /// RAR 1.5-5 structure walk, CRC verify, resync over damage, rebuild and salvage
    Rar {
        source: String,
        /// write a rebuilt archive from the blocks that survived
        #[arg(long)]
        rebuild: Option<PathBuf>,
        /// extract verified stored (method 0) entries here
        #[arg(long)]
        extract: Option<PathBuf>,
        /// drop stored entries whose data CRC fails from the rebuild
        #[arg(long)]
        strict: bool,
        /// print the full JSON report
        #[arg(long)]
        json: bool,
        /// allow replacing an existing output file
        #[arg(long)]
        force: bool,
    },
    /// Image a drive or file, surviving bad sectors (ddrescue-style map, resumable)
    Image {
        source: String,
        /// output image file
        out: PathBuf,
        /// map file (default: OUT.map); an existing map resumes the job
        #[arg(long)]
        map: Option<PathBuf>,
        /// pass-1 block size in bytes
        #[arg(long, default_value_t = 65536)]
        block: u64,
        /// extra read attempts per bad sector in pass 2
        #[arg(long, default_value_t = 1)]
        retries: u32,
        /// allow replacing an existing image when no map exists
        #[arg(long)]
        force: bool,
        /// TEST ONLY: fail reads of these LBAs (e.g. 100,2048-2055)
        #[arg(long, hide = true)]
        inject_bad: Option<String>,
    },
    /// Entropy + chi-square map: zero / low / structured / dense / compressed / random-like
    Entropy {
        source: String,
        /// block size; chi-square power grows with n, 64 KiB separates gzip from AES ~96% of the time, 4 KiB ~16%
        #[arg(long, default_value_t = 65536)]
        block: usize,
        /// write one CSV row per block here
        #[arg(long)]
        csv: Option<PathBuf>,
    },
    /// Everything: undelete on every file system, then carve free space; no duplicates
    Recover {
        source: String,
        #[arg(short, long)]
        out: PathBuf,
    },
}

/// Text-carving defaults, chosen by measurement (docs/RSI_ROUND_1.md).
const TEXT_MIN: u64 = 8;
const TEXT_LINES: u64 = 0;

struct Out {
    root: PathBuf,
    csv: BufWriter<File>,
    seen: HashSet<[u8; 32]>,
    taken: HashSet<PathBuf>,
    pub stats: std::collections::BTreeMap<String, u64>,
    /// set by the carver while it reports a hit whose size is a header field
    declared: bool,
    /// where the bytes of the next emitted file sit in the source: "offset+length;..." (empty = not known)
    extents: String,
}

impl Out {
    fn new(root: &Path) -> std::io::Result<Out> {
        fs::create_dir_all(root)?;
        let mut csv = BufWriter::new(File::create(root.join("recovery_report.csv"))?);
        writeln!(csv, "method,partition,path,size,type,verify,overwritten_pct,layout,status,sha256,output,extents")?;
        Ok(Out { root: root.to_path_buf(), csv, seen: HashSet::new(), taken: HashSet::new(), stats: Default::default(), declared: false, extents: String::new() })
    }

    fn safe(rel: &str) -> PathBuf {
        rel.split('/')
            .filter(|c| !c.is_empty() && *c != "." && *c != "..")
            .map(|c| c.chars().map(|ch| if "<>:\"\\|?*".contains(ch) || ch.is_control() { '_' } else { ch }).collect::<String>())
            .collect()
    }

    fn unique(&mut self, p: PathBuf) -> PathBuf {
        if !p.exists() && self.taken.insert(p.clone()) {
            return p;
        }
        let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        for i in 2.. {
            let q = p.with_file_name(format!("{stem} ({i}){ext}"));
            if !q.exists() && self.taken.insert(q.clone()) {
                return q;
            }
        }
        unreachable!()
    }

    /// Write one recovered file; skip it if identical bytes were already recovered.
    #[allow(clippy::too_many_arguments)]
    fn emit(&mut self, method: &str, part: &str, rel: &str, bytes: &[u8], over: Option<f64>, layout: &str) {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let (kind, _) = detect::identify(&bytes[..bytes.len().min(16384)]);
        let over_s = over.map(|o| format!("{:.0}", o * 100.0)).unwrap_or_default();
        if !self.seen.insert(digest) {
            let verify = "";
            let _ = writeln!(self.csv, "{method},{part},{},{},{kind},{verify},{over_s},{layout},duplicate,{hex},,{}", q(rel), bytes.len(), self.extents);
            *self.stats.entry("duplicates skipped".into()).or_default() += 1;
            return;
        }
        let target = self.root.join(part).join(Out::safe(rel));
        let target = self.unique(target);
        if let Some(dir) = target.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let status = match fs::write(&target, bytes) {
            Ok(_) => "recovered",
            Err(_) => "write-error",
        };
        // verify the file just written (no temp copy)
        let verify = Disk::open(&target.to_string_lossy())
            .map(|d| structure::verify(&d, 0, bytes.len() as u64, kind))
            .unwrap_or("");
        // A carved file whose size came from its own header always "matches" that header.
        // That is not a completeness check, so it is not reported as one.
        let verify = if self.declared && verify == "complete" { "header-size" } else { verify };
        let _ = writeln!(
            self.csv,
            "{method},{part},{},{},{kind},{verify},{over_s},{layout},{status},{hex},{},{}",
            q(rel),
            bytes.len(),
            q(&target.to_string_lossy()),
            self.extents
        );
        *self.stats.entry(format!("{method} {status}")).or_default() += 1;
        if verify == "complete" {
            *self.stats.entry("verified complete".into()).or_default() += 1;
        }
    }
}

fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Structural check on in-memory bytes (reuses the disk sizers via a temp file-free path).
fn verify_bytes(bytes: &[u8], kind: &str) -> &'static str {
    let tmp = std::env::temp_dir().join(format!("recoverx-verify-{}", std::process::id()));
    if fs::write(&tmp, bytes).is_err() {
        return "";
    }
    let r = Disk::open(tmp.to_str().unwrap()).map(|d| structure::verify(&d, 0, bytes.len() as u64, kind)).unwrap_or("");
    let _ = fs::remove_file(&tmp);
    r
}

/// Partition table; the (full-disk) lost-partition search runs only when the
/// table yields no usable file system, or when asked for explicitly (info).
fn partitions(d: &Disk) -> Vec<part::Part> {
    let mut parts = part::table(d);
    if !parts.iter().any(|p| !p.fs.is_empty()) {
        let lost = part::search_lost(d, &parts);
        parts.extend(lost);
    }
    parts
}

fn label(p: &part::Part) -> String {
    format!("p{}_{}_{}", p.index, p.fs.replace('/', "-"), p.start)
}

/// Byte ranges of the source that hold a file stored in these clusters, merged where adjacent.
fn fat_extents(fs: &fat::Fat, clusters: &[u32], size: u64) -> String {
    let mut ext: Vec<(u64, u64)> = Vec::new();
    let mut left = size;
    for &c in clusters {
        if left == 0 {
            break;
        }
        let (off, n) = (fs.cluster_off(c), fs.cluster.min(left));
        left -= n;
        match ext.last_mut() {
            Some(l) if l.0 + l.1 == off => l.1 += n,
            _ => ext.push((off, n)),
        }
    }
    if left > 0 {
        return String::new(); // the layout does not cover the whole file: no claim
    }
    ext.iter().map(|(o, n)| format!("{o}+{n}")).collect::<Vec<_>>().join(";")
}

fn undelete(d: &Disk, out: &mut Out, all: bool) {
    for p in partitions(d) {
        let lbl = label(&p);
        if p.fs == "NTFS" {
            let Some(fs) = guarded("NTFS volume", p.start, || ntfs::Ntfs::open(d, p.start, p.boot)) else { continue };
            let entries = guarded("NTFS file list", p.start, || Some(fs.entries())).unwrap_or_default();
            let paths = ntfs::paths(&entries);
            for e in entries.iter().filter(|e| !e.is_dir && (all || !e.in_use) && e.rec >= 24) {
                let rel = &paths[&e.rec];
                if rel.starts_with('$') {
                    continue;
                }
                let (over, layout) = match &e.data {
                    ntfs::Data::Runs { runs, .. } => {
                        let (u, t) = fs.overwritten(runs);
                        let frags = runs.iter().filter(|r| r.lcn.is_some()).count();
                        (if !e.in_use && t > 0 && fs.has_bitmap() { Some(u as f64 / t as f64) } else { None }, format!("{frags} fragment(s)"))
                    }
                    ntfs::Data::Resident(_) => (None, "resident in MFT".into()),
                    ntfs::Data::Unsupported(why) => {
                        let _ = writeln!(out.csv, "ntfs,{lbl},{},{},,,,{why},skipped,,", q(rel), e.size);
                        continue;
                    }
                    ntfs::Data::None => (None, "empty".into()),
                };
                let mut bytes = Vec::with_capacity(e.size.min(1 << 30) as usize);
                fs.copy_data(&e.data, e.size, &mut |b| bytes.extend_from_slice(b));
                out.emit(if e.in_use { "ntfs-live" } else { "ntfs-undelete" }, &lbl, rel, &bytes, over, &layout);
            }
        } else if p.fs.starts_with("FAT") {
            let Some(fs) = guarded("FAT volume", p.start, || fat::Fat::open(d, p.start)) else { continue };
            let mut entries = guarded("FAT file list", p.start, || Some(fs.entries())).unwrap_or_default();
            fat::guess_first_letters(&mut entries);
            // which deleted entry claims each free cluster (best guess: contiguous from its first cluster)
            let mut owner: std::collections::HashMap<u32, usize> = Default::default();
            for (i, e) in entries.iter().enumerate().filter(|(_, e)| e.deleted && fs.valid(e.first)) {
                let n = if e.is_dir { 1 } else { e.size.div_ceil(fs.cluster).max(1) as u32 };
                for c in (e.first..e.first + n).filter(|&c| fs.valid(c) && fs.is_free(c)) {
                    owner.entry(c).or_insert(i);
                }
            }
            for (idx, e) in entries.iter().enumerate().filter(|(_, e)| !e.is_dir && (all || e.deleted)) {
                if e.deleted {
                    let claimed = |c: u32| owner.get(&c).is_some_and(|&o| o != idx);
                    let layouts = fs.deleted_layouts(e.first, e.size, &claimed);
                    if layouts.is_empty() {
                        let _ = writeln!(out.csv, "fat,{lbl},{},{},,,,no valid first cluster,skipped,,", q(&e.path), e.size);
                        continue;
                    }
                    // 1st choice: a layout whose bytes verify structurally.
                    // Otherwise: the layout reading the fewest clusters now owned by live
                    // files (those certainly hold other data); ties keep "contiguous".
                    let need = e.size.div_ceil(fs.cluster).max(1) as usize;
                    let mut best: Option<(Vec<u8>, &str, f64, bool, bool, usize)> = None;
                    for (name, cl) in &layouts {
                        let full = cl.len() >= need; // a layout that runs out of clusters is wrong
                        let clash = cl.iter().filter(|&&c| claimed(c)).count(); // reads another deleted file's data
                        let mut bytes = Vec::new();
                        fs.read_clusters(cl, e.size, &mut |b| bytes.extend_from_slice(b));
                        let used = cl.iter().filter(|&&c| !fs.is_free(c)).count() as f64 / cl.len().max(1) as f64;
                        let (kind, _) = detect::identify(&bytes[..bytes.len().min(16384)]);
                        let ok = verify_bytes(&bytes, kind) == "complete";
                        // ranking: verifies > complete length > fewer live clusters > fewer clashes
                        let key = (ok, full, std::cmp::Reverse((used * 1e6) as u64), std::cmp::Reverse(clash));
                        let better = match &best {
                            None => true,
                            Some((_, _, bu, bok, bfull, bclash)) => {
                                key > (*bok, *bfull, std::cmp::Reverse((*bu * 1e6) as u64), std::cmp::Reverse(*bclash))
                            }
                        };
                        if better {
                            best = Some((bytes, name, used, ok, full, clash));
                        }
                    }
                    let (bytes, name, used, _, _, _) = best.unwrap();
                    let layout = if e.name_note.is_empty() { name.to_string() } else { format!("{name}; {}", e.name_note) };
                    let chosen = layouts.iter().find(|(n, _)| *n == name).map(|(_, c)| c.as_slice()).unwrap_or(&[]);
                    out.extents = fat_extents(&fs, chosen, e.size);
                    out.emit("fat-undelete", &lbl, &e.path, &bytes, Some(used), &layout);
                    out.extents.clear();
                } else {
                    let mut bytes = Vec::new();
                    fs.read_clusters(&e.chain, e.size, &mut |b| bytes.extend_from_slice(b));
                    out.extents = fat_extents(&fs, &e.chain, e.size);
                    out.emit("fat-live", &lbl, &e.path, &bytes, None, "chain");
                    out.extents.clear();
                }
            }
        }
    }
}

/// Run file-system parsing so that a panic in it (damaged or cut-off metadata we did not foresee) cannot end the run.
/// The failure is printed as a gap and the caller falls back to carving the bytes as raw data.
fn guarded<T>(what: &str, at: u64, f: impl FnOnce() -> Option<T>) -> Option<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(None) if what.ends_with("volume") => {
            eprintln!("GAP: {what} at byte {at}: a boot sector is present but its file tables are missing, damaged or outside this source (a fragment?). File names are not recovered; the bytes are carved as raw data.");
            None
        }
        Ok(v) => v,
        Err(e) => {
            let why = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
            eprintln!("GAP: {what} at byte {at} could not be read ({why}). Its file names are not recovered; the bytes are carved as raw data.");
            None
        }
    }
}

/// What `carve` writes. It never changes what the carver finds or which ranges it treats as proven.
#[derive(Default)]
struct Filter {
    only: Vec<String>,
    skip: Vec<String>,
    max_size: Option<u64>,
}

impl Filter {
    fn keeps(&self, kind: &str, ext: &str, size: u64) -> bool {
        let named = |list: &[String]| list.iter().any(|x| x.eq_ignore_ascii_case(kind) || x.eq_ignore_ascii_case(ext));
        (self.only.is_empty() || named(&self.only)) && !named(&self.skip) && self.max_size.is_none_or(|m| size <= m)
    }
}

fn carve_all(d: &Disk, out: &mut Out, free_only: bool, align: Option<u64>, text: Option<carve::TextRule>, filter: &Filter) {
    let mut withheld = 0u64;
    let parts = partitions(d);
    // regions: each known file system with its allocation map, plus the whole disk for the rest
    // (start, end, grid origin, alignment, label, is-allocated)
    let mut regions: Vec<(u64, u64, u64, u64, String, Box<dyn Fn(u64) -> bool + '_>)> = Vec::new();
    for p in &parts {
        if p.fs == "NTFS" {
            if let Some(fs) = guarded("NTFS volume", p.start, || ntfs::Ntfs::open(d, p.start, p.boot)) {
                let (base, cl) = (fs.base, fs.cluster);
                let ok = free_only && fs.has_bitmap();
                regions.push((p.start, p.start + p.size, base, align.unwrap_or(cl), label(p), Box::new(move |off| ok && fs.is_allocated((off - base) / cl))));
                continue;
            }
        } else if p.fs.starts_with("FAT") {
            if let Some(fs) = guarded("FAT volume", p.start, || fat::Fat::open(d, p.start)) {
                let cl = fs.cluster;
                regions.push((p.start, p.start + p.size, fs.cluster_off(2), align.unwrap_or(cl.min(4096)), label(p), Box::new(move |off| {
                    free_only && fs.cluster_of(off).is_some_and(|c| !fs.is_free(c))
                })));
                continue;
            }
        }
        regions.push((p.start, p.start + p.size, p.start, align.unwrap_or(512), label(p), Box::new(|_| false)));
    }
    // gaps not covered by any partition
    let mut covered: Vec<(u64, u64)> = parts.iter().map(|p| (p.start, p.start + p.size)).collect();
    covered.sort();
    let mut pos = 0u64;
    let mut gaps = Vec::new();
    for (s, e) in covered.iter().chain(std::iter::once(&(d.size, d.size))) {
        if *s > pos {
            gaps.push((pos, *s));
        }
        pos = pos.max(*e);
    }
    for (s, e) in gaps {
        regions.push((s, e, s, align.unwrap_or(512), "unpartitioned".into(), Box::new(|_| false)));
    }
    for (s, e, origin, a, lbl, alloc) in regions {
        let mut hits = Vec::new();
        carve::carve(d, s, e.min(d.size), origin, a, text, &*alloc, |h| hits.push(h));
        let starts: Vec<u64> = hits.iter().map(|h| h.offset).collect(); // ascending: the carver walks forward
        for h in hits {
            if !filter.keeps(h.kind, &h.ext, h.size) {
                withheld += 1;
                continue;
            }
            let bytes = d.read_vec(h.offset, h.size as usize);
            let rel = format!("{}/{}+{}.{}", h.kind, h.offset, h.size, h.ext); // carvpath naming
            let mut layout = format!("offset {}", h.offset);
            if let Some(outer) = h.inside {
                layout += &format!("; likely file start inside the text hit at offset {outer}");
            } else if h.kind != "text" && !h.proven {
                // header-declared size: say so, and say how many other hits begin inside the range
                let inside = starts.partition_point(|&o| o < h.offset + h.size) - starts.partition_point(|&o| o <= h.offset);
                layout += "; size from header - end not proven";
                if inside > 0 {
                    layout += &format!("; {inside} other hits start inside this range");
                }
            }
            out.declared = h.kind != "text" && !h.proven;
            out.extents = format!("{}+{}", h.offset, h.size);
            out.emit("carve", &lbl, &rel, &bytes, None, &layout);
            out.declared = false;
            out.extents.clear();
        }
    }
    if withheld > 0 {
        eprintln!("{withheld} hits found but not written (--only, --skip or --max-size)");
    }
}

fn info(d: &Disk) {
    println!("Source size: {}", human(d.size));
    let parts = part::table(d);
    let lost = part::search_lost(d, &parts);
    println!("{:>2} {:<6} {:>14} {:>10}  {:<8} note", "#", "scheme", "start", "size", "fs");
    for p in parts.iter().chain(lost.iter()) {
        println!("{:>2} {:<6} {:>14} {:>10}  {:<8} {}", p.index, p.scheme, p.start, human(p.size), p.fs, p.note);
        if p.fs == "NTFS" {
            if let Some(fs) = guarded("NTFS volume", p.start, || ntfs::Ntfs::open(d, p.start, p.boot)) {
                let es = guarded("file list", p.start, || Some(fs.entries())).unwrap_or_default();
                let del = es.iter().filter(|e| !e.in_use && !e.is_dir).count();
                println!("     NTFS: cluster {} B, MFT record {} B, {} records, {} deleted files", fs.cluster, fs.rec_size, es.len(), del);
            }
        } else if p.fs.starts_with("FAT") {
            if let Some(fs) = guarded("FAT volume", p.start, || fat::Fat::open(d, p.start)) {
                let es = guarded("file list", p.start, || Some(fs.entries())).unwrap_or_default();
                println!("     FAT{}: cluster {} B, {} entries, {} deleted files", fs.kind, fs.cluster, es.len(), es.iter().filter(|e| e.deleted && !e.is_dir).count());
            }
        }
    }
}

fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::env::var_os("RECOVERX_PANIC_TRACE").is_some() {
            default_hook(info);
        }
    }));
    let cli = Cli::parse();
    let open = |s: &str| Disk::open(s).unwrap_or_else(|e| {
        eprintln!("cannot open {s}: {e}");
        std::process::exit(2)
    });
    let report = |out: Out| {
        let mut out = out;
        let _ = out.csv.flush();
        for (k, v) in &out.stats {
            println!("  {k:<24} {v}");
        }
        println!("Report: {}", out.root.join("recovery_report.csv").display());
    };
    match cli.cmd {
        Cmd::Info { source } => info(&open(&source)),
        Cmd::Undelete { source, out, all } => {
            let d = open(&source);
            let mut o = Out::new(&out).expect("cannot create output folder");
            undelete(&d, &mut o, all);
            report(o);
        }
        Cmd::Carve { source, out, free_only, align, text_min, text_lines, no_text_inner, only, skip, max_size } => {
            let d = open(&source);
            let mut o = Out::new(&out).expect("cannot create output folder");
            let norm = |v: Vec<String>| v.into_iter().map(|x| x.trim().trim_start_matches('.').to_ascii_lowercase()).filter(|x| !x.is_empty()).collect();
            let f = Filter { only: norm(only), skip: norm(skip), max_size };
            carve_all(&d, &mut o, free_only, align, (text_min > 0).then_some(carve::TextRule { min: text_min, lines: text_lines, inner: !no_text_inner }), &f);
            report(o);
        }
        Cmd::Image { source, out, map, block, retries, force, inject_bad } => {
            std::process::exit(cmd_image::run(&source, &out, map, block, retries, force, inject_bad));
        }
        Cmd::Entropy { source, block, csv } => {
            std::process::exit(cmd_entropy::run(&source, block, csv));
        }
        Cmd::Rar { source, rebuild, extract, strict, json, force } => {
            std::process::exit(cmd_rar::run(&source, rebuild, extract, strict, json, force));
        }
        Cmd::Recover { source, out } => {
            let d = open(&source);
            let mut o = Out::new(&out).expect("cannot create output folder");
            undelete(&d, &mut o, false);
            carve_all(&d, &mut o, true, None, Some(carve::TextRule { min: TEXT_MIN, lines: TEXT_LINES, inner: true }), &Filter::default());
            report(o);
        }
    }
}
