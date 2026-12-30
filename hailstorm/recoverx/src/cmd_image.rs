//! `recoverx image`: copy a source to an image file, surviving bad sectors.
use crate::{image, util};
use std::path::{Path, PathBuf};

/// Exit codes: 0 every byte read, 5 finished with bad sectors, 2 bad input, 4 output problem.
pub fn run(source: &str, out: &Path, map: Option<PathBuf>, block: u64, retries: u32, force: bool, inject_bad: Option<String>) -> i32 {
    let inner = match image::FileSource::open(source) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot open {source}: {e}");
            return 2;
        }
    };
    let bad = match inject_bad.as_deref().map(image::parse_lbas).transpose() {
        Ok(b) => b.unwrap_or_default(),
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    if !bad.is_empty() {
        eprintln!("TEST MODE: injecting read errors at {} sectors", bad.len());
    }
    let src = image::Injected { inner, bad };
    use image::Source;
    let size = src.size();
    if size == 0 {
        eprintln!("error: source size is zero");
        return 2;
    }
    let block = block.max(image::SECTOR) / image::SECTOR * image::SECTOR;
    let mp = map.unwrap_or_else(|| out.with_extension("map"));
    let resume = mp.exists() && out.exists();
    let mut m = if resume {
        match image::Map::read(&mp, size) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("error: cannot read map {}: {e}", mp.display());
                return 4;
            }
        }
    } else {
        // exact space need = source size (ArtPlus asks for ~3x; one copy is enough)
        if let Err(msg) = util::check_output(out, source, size, force) {
            eprintln!("error: {msg}");
            return 4;
        }
        image::Map::new(size)
    };
    let f = match image::open_out(out, size, resume) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot create {}: {e}", out.display());
            return 4;
        }
    };
    let mut last = std::time::Instant::now();
    let mut save = |m: &image::Map, cur: u64, ph: char| {
        if last.elapsed().as_secs() >= 5 {
            let _ = m.write(&mp, cur, ph);
            last = std::time::Instant::now();
        }
    };
    let st = match image::run(&src, &f, &mut m, block, retries, &mut save) {
        Ok(st) => st,
        Err(e) => {
            eprintln!("error: write failed: {e}");
            let _ = m.write(&mp, 0, '?');
            return 4;
        }
    };
    let _ = f.sync_all();
    let _ = m.write(&mp, size, '+');
    let pct = 100.0 * st.good as f64 / size as f64;
    println!("imaged {} -> {} ({} bytes)", source, out.display(), size);
    println!("  rescued {:.4}% ({} bytes), bad {} bytes in {} ranges, {} read errors", pct, st.good, st.bad, st.bad_ranges.len(), st.read_errors);
    for (p, l) in st.bad_ranges.iter().take(20) {
        println!("  bad: {p}..{} ({} sectors)", p + l, l / image::SECTOR);
    }
    println!("  map: {}", mp.display());
    if st.bad == 0 { 0 } else { 5 }
}

