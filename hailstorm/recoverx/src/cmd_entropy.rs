//! `recoverx entropy`: per-block entropy and chi-square classes.
use crate::disk::Disk;
use crate::entropy;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;

pub fn run(source: &str, block: usize, csv: Option<PathBuf>) -> i32 {
    let d = match Disk::open(source) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot open {source}: {e}");
            return 2;
        }
    };
    let mut w = csv.as_ref().and_then(|p| File::create(p).ok()).map(BufWriter::new);
    if let Some(w) = w.as_mut() {
        let _ = writeln!(w, "offset,entropy,chi2,z,class");
    }
    let mut counts: std::collections::BTreeMap<&'static str, u64> = Default::default();
    let mut runs: Vec<(u64, u64, &'static str)> = Vec::new();
    entropy::map(&d, block.max(256), |off, s| {
        *counts.entry(s.class.as_str()).or_default() += 1;
        if let Some(w) = w.as_mut() {
            let _ = writeln!(w, "{off},{:.4},{:.1},{:.2},{}", s.h, s.chi2, s.z, s.class.as_str());
        }
        match runs.last_mut() {
            Some(r) if r.2 == s.class.as_str() => r.1 = off + block as u64,
            _ => runs.push((off, off + block as u64, s.class.as_str())),
        }
    });
    if let Some(mut w) = w {
        let _ = w.flush();
    }
    println!("{source}: {} blocks of {block} bytes", counts.values().sum::<u64>());
    for (k, v) in &counts {
        println!("  {k:<12} {v}");
    }
    println!("  regions (merged runs of one class, first 40):");
    for (a, z, c) in runs.iter().take(40) {
        println!("    {a:>12}..{:<12} {c}", z.min(&d.size));
    }
    0
}
