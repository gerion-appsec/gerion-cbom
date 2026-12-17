// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Time the two stages of a scan separately: traversal and detection
//! (`collect_findings_with`), then BOM assembly (`export_bom`), plus the JSON
//! serialisation the Python binding performs.
//!
//! ```text
//! cargo run --release -p gerion-cbom-core --example stage_timing -- <dir> [runs]
//! ```
//!
//! Prints one line per run and the median of each stage in milliseconds. Uses
//! `std::time::Instant` only, so it adds no dependency.

use std::env;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use gerion_cbom_core::{ScanOptions, collect_findings_with, export_bom};

const DEFAULT_RUNS: usize = 3;
const STAGES: [&str; 3] = ["collect", "export", "serialise"];

fn parse_args() -> Result<(String, usize)> {
    let mut args = env::args().skip(1);
    let Some(dir) = args.next() else {
        bail!("usage: stage_timing <dir> [runs]");
    };
    if !Path::new(&dir).exists() {
        bail!("{dir}: no such file or directory");
    }
    let runs = match args.next() {
        Some(text) => text
            .parse::<usize>()
            .with_context(|| format!("runs must be a positive integer, got {text:?}"))?,
        None => DEFAULT_RUNS,
    };
    if runs == 0 {
        bail!("runs must be at least 1");
    }
    Ok((dir, runs))
}

/// One full scan with the default options; returns the time of each stage and
/// the size of the serialised BOM.
fn time_run(dir: &str) -> Result<([Duration; 3], usize)> {
    let start = Instant::now();
    let (findings, coverage) = collect_findings_with(dir, true);
    let collected = Instant::now();
    let bom = export_bom(findings, coverage, ScanOptions::default());
    let exported = Instant::now();
    let json = serde_json::to_string_pretty(&bom).context("serialising the BOM")?;
    let serialised = Instant::now();
    let stages = [
        collected - start,
        exported - collected,
        serialised - exported,
    ];
    Ok((stages, json.len()))
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len() % 2 == 1 {
        values[middle]
    } else {
        (values[middle - 1] + values[middle]) / 2
    }
}

fn main() -> Result<()> {
    let (dir, runs) = parse_args()?;
    let mut per_stage: [Vec<Duration>; 3] = Default::default();
    for run in 1..=runs {
        let (stages, bytes) = time_run(&dir)?;
        let line: Vec<String> = STAGES
            .iter()
            .zip(stages)
            .map(|(name, time)| format!("{name} {:.1} ms", millis(time)))
            .collect();
        println!("run {run}: {} ({bytes} bytes)", line.join(", "));
        for (times, time) in per_stage.iter_mut().zip(stages) {
            times.push(time);
        }
    }
    let medians: Vec<Duration> = per_stage.into_iter().map(median).collect();
    let total: Duration = medians.iter().sum();
    let line: Vec<String> = STAGES
        .iter()
        .zip(&medians)
        .map(|(name, time)| format!("{name} {:.1} ms", millis(*time)))
        .collect();
    println!(
        "median of {runs}: {}, total {:.1} ms",
        line.join(", "),
        millis(total)
    );
    Ok(())
}
