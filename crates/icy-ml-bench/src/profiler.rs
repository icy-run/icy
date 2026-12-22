//! Self-contained RSS (`VmHWM`/`VmRSS`) and latency percentile profiler.
//!
//! Parses Linux `/proc/self/status` safely with `#![forbid(unsafe_code)]` and computes
//! exact nearest-rank latency percentiles (`p50`, `p95`, `p99`), `min`, `max`, and `mean`
//! in microseconds. On Windows the same figures come from the process working set.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default Wave 3 hot-path resident memory target (MiB).
pub const DEFAULT_RSS_BUDGET_MB: f64 = 40.0;

/// Default Wave 3 hot-path p99 latency target (microseconds = 3.0 ms).
pub const DEFAULT_P99_BUDGET_US: u64 = 3_000;

/// Errors returned by the memory and latency profiler.
#[derive(Debug, Error)]
pub enum ProfilerError {
    #[error("failed to read procfs status from `{path}`: {source}")]
    ProcRead {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("required procfs field `{field}` missing from status payload")]
    MissingProcField { field: &'static str },

    #[error("malformed procfs numeric value for `{field}`: `{raw}`")]
    MalformedProcField { field: &'static str, raw: String },

    #[cfg(windows)]
    #[error("failed to read the process working set: {0}")]
    WorkingSetRead(#[source] std::io::Error),

    #[error("cannot summarize latency histogram with zero samples")]
    EmptyHistogram,
}

/// Process memory snapshot parsed from Linux `/proc/self/status`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemorySnapshot {
    /// Peak resident set size (`VmHWM`) in KiB.
    pub vm_hwm_kb: u64,
    /// Current resident set size (`VmRSS`) in KiB.
    pub vm_rss_kb: u64,
    /// Peak resident set size (`VmHWM`) in MiB (`vm_hwm_kb / 1024.0`).
    pub vm_hwm_mb: f64,
    /// Current resident set size (`VmRSS`) in MiB (`vm_rss_kb / 1024.0`).
    pub vm_rss_mb: f64,
    /// Optional peak virtual memory size (`VmPeak`) in KiB.
    pub vm_peak_kb: Option<u64>,
    /// Optional current virtual memory size (`VmSize`) in KiB.
    pub vm_size_kb: Option<u64>,
}

/// Parses a single `Key: <value> [kB]` value token into KiB.
fn parse_kb_value(field: &'static str, raw_value: &str) -> Result<u64, ProfilerError> {
    let trimmed = raw_value.trim();
    let num_token =
        trimmed
            .split_whitespace()
            .next()
            .ok_or_else(|| ProfilerError::MalformedProcField {
                field,
                raw: raw_value.to_owned(),
            })?;
    num_token
        .parse::<u64>()
        .map_err(|_| ProfilerError::MalformedProcField {
            field,
            raw: raw_value.to_owned(),
        })
}

/// Parses Linux `/proc/self/status` text for `VmHWM`, `VmRSS`, and optional `VmPeak`/`VmSize`.
pub fn parse_proc_status(contents: &str) -> Result<MemorySnapshot, ProfilerError> {
    let mut vm_hwm_kb: Option<u64> = None;
    let mut vm_rss_kb: Option<u64> = None;
    let mut vm_peak_kb: Option<u64> = None;
    let mut vm_size_kb: Option<u64> = None;

    for line in contents.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "VmHWM" => vm_hwm_kb = Some(parse_kb_value("VmHWM", rest)?),
            "VmRSS" => vm_rss_kb = Some(parse_kb_value("VmRSS", rest)?),
            "VmPeak" => vm_peak_kb = Some(parse_kb_value("VmPeak", rest)?),
            "VmSize" => vm_size_kb = Some(parse_kb_value("VmSize", rest)?),
            _ => {}
        }
    }

    let hwm = vm_hwm_kb.ok_or(ProfilerError::MissingProcField { field: "VmHWM" })?;
    let rss = vm_rss_kb.ok_or(ProfilerError::MissingProcField { field: "VmRSS" })?;

    Ok(MemorySnapshot {
        vm_hwm_kb: hwm,
        vm_rss_kb: rss,
        vm_hwm_mb: (hwm as f64) / 1024.0,
        vm_rss_mb: (rss as f64) / 1024.0,
        vm_peak_kb,
        vm_size_kb,
    })
}

/// Reads the working set of the current process (`VmPeak`/`VmSize` have no direct equivalent).
#[cfg(windows)]
pub fn read_self_memory() -> Result<MemorySnapshot, ProfilerError> {
    let (rss, peak) =
        icy_sandbox::win_handle::process_memory().map_err(ProfilerError::WorkingSetRead)?;
    let (vm_rss_kb, vm_hwm_kb) = (rss / 1024, peak / 1024);
    Ok(MemorySnapshot {
        vm_hwm_kb,
        vm_rss_kb,
        vm_hwm_mb: (vm_hwm_kb as f64) / 1024.0,
        vm_rss_mb: (vm_rss_kb as f64) / 1024.0,
        vm_peak_kb: None,
        vm_size_kb: None,
    })
}

/// Reads and parses `/proc/self/status` for the current process.
#[cfg(not(windows))]
pub fn read_self_memory() -> Result<MemorySnapshot, ProfilerError> {
    read_proc_status_file(Path::new("/proc/self/status"))
}

/// Reads and parses an arbitrary procfs status file path.
pub fn read_proc_status_file(path: &Path) -> Result<MemorySnapshot, ProfilerError> {
    let contents = fs::read_to_string(path).map_err(|source| ProfilerError::ProcRead {
        path: path.to_string_lossy().into_owned(),
        source,
    })?;
    parse_proc_status(&contents)
}

/// Exact latency percentile summary in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
}

/// Computes exact 0-based nearest-rank index for percentile `num / den` on a slice of `len >= 1`.
#[inline]
fn nearest_rank_index(len: usize, pct_num: usize, pct_den: usize) -> usize {
    let rank = (len as u128)
        .saturating_mul(pct_num as u128)
        .div_ceil(pct_den as u128);
    let idx = rank.saturating_sub(1) as usize;
    idx.min(len.saturating_sub(1))
}

/// Exact sample-retaining latency histogram in microseconds.
#[derive(Clone, Debug, Default)]
pub struct LatencyHistogram {
    samples_us: Vec<u64>,
}

impl LatencyHistogram {
    /// Creates an empty histogram.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty histogram pre-allocated for `capacity` samples.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            samples_us: Vec::with_capacity(capacity),
        }
    }

    /// Records a single latency observation in microseconds.
    #[inline]
    pub fn record_us(&mut self, micros: u64) {
        self.samples_us.push(micros);
    }

    /// Records a [`Duration`] converted to microseconds (saturating at `u64::MAX`).
    #[inline]
    pub fn record_duration(&mut self, dur: Duration) {
        let micros = u64::try_from(dur.as_micros()).unwrap_or(u64::MAX);
        self.samples_us.push(micros);
    }

    /// Number of recorded samples.
    #[inline]
    pub fn len(&self) -> usize {
        self.samples_us.len()
    }

    /// Returns `true` if no samples have been recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.samples_us.is_empty()
    }

    /// Computes exact nearest-rank `p50`, `p95`, `p99`, `min`, `max`, and `mean` in microseconds.
    pub fn summarize(&self) -> Result<LatencySummary, ProfilerError> {
        let n = self.samples_us.len();
        if n == 0 {
            return Err(ProfilerError::EmptyHistogram);
        }

        let mut sorted = self.samples_us.clone();
        sorted.sort_unstable();

        let sum_us: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let mean_us = (sum_us as f64) / (n as f64);

        let min_us = sorted[0];
        let max_us = sorted[n - 1];
        let p50_us = sorted[nearest_rank_index(n, 50, 100)];
        let p95_us = sorted[nearest_rank_index(n, 95, 100)];
        let p99_us = sorted[nearest_rank_index(n, 99, 100)];

        Ok(LatencySummary {
            count: n,
            min_us,
            p50_us,
            p95_us,
            p99_us,
            max_us,
            mean_us,
        })
    }
}

/// Combined memory and latency profile report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileReport {
    pub workload: String,
    pub iterations: usize,
    pub memory_before: MemorySnapshot,
    pub memory_after: MemorySnapshot,
    pub latency: LatencySummary,
    pub rss_budget_mb: f64,
    pub p99_budget_us: u64,
    pub rss_within_budget: bool,
    pub p99_within_budget: bool,
}

/// Profiles a closure `f` for `iterations` calls, capturing `/proc/self/status` before and
/// after alongside exact latency percentiles.
pub fn profile_workload<F, T>(
    workload: impl Into<String>,
    iterations: usize,
    mut f: F,
) -> Result<ProfileReport, ProfilerError>
where
    F: FnMut(usize) -> T,
{
    if iterations == 0 {
        return Err(ProfilerError::EmptyHistogram);
    }

    let memory_before = read_self_memory()?;
    let mut hist = LatencyHistogram::with_capacity(iterations);

    for i in 0..iterations {
        let start = Instant::now();
        let output = f(i);
        std::hint::black_box(output);
        hist.record_duration(start.elapsed());
    }

    let memory_after = read_self_memory()?;
    let latency = hist.summarize()?;

    Ok(ProfileReport {
        workload: workload.into(),
        iterations,
        memory_before,
        memory_after,
        latency,
        rss_budget_mb: DEFAULT_RSS_BUDGET_MB,
        p99_budget_us: DEFAULT_P99_BUDGET_US,
        rss_within_budget: memory_after.vm_rss_mb <= DEFAULT_RSS_BUDGET_MB,
        p99_within_budget: latency.p99_us <= DEFAULT_P99_BUDGET_US,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_status_extracts_exact_hwm_and_rss() {
        let sample = "\
Name:\ticy-ml-bench
State:\tR (running)
VmPeak:\t   65536 kB
VmSize:\t   61440 kB
VmHWM:\t   24576 kB
VmRSS:\t   20480 kB
Threads:\t1
";
        let snap = parse_proc_status(sample);
        assert!(snap.is_ok());
        if let Ok(s) = snap {
            assert_eq!(s.vm_hwm_kb, 24_576);
            assert_eq!(s.vm_rss_kb, 20_480);
            assert!((s.vm_hwm_mb - 24.0).abs() < 1e-12);
            assert!((s.vm_rss_mb - 20.0).abs() < 1e-12);
            assert_eq!(s.vm_peak_kb, Some(65_536));
            assert_eq!(s.vm_size_kb, Some(61_440));
        }
    }

    #[test]
    fn parse_proc_status_rejects_missing_or_malformed_fields() {
        let missing_rss = "VmHWM:\t 1024 kB\n";
        assert!(matches!(
            parse_proc_status(missing_rss),
            Err(ProfilerError::MissingProcField { field: "VmRSS" })
        ));

        let malformed = "VmHWM:\t not_a_number kB\nVmRSS:\t 1024 kB\n";
        assert!(matches!(
            parse_proc_status(malformed),
            Err(ProfilerError::MalformedProcField { field: "VmHWM", .. })
        ));
    }

    #[test]
    fn read_self_memory_succeeds() {
        let snap = read_self_memory();
        assert!(snap.is_ok());
        if let Ok(s) = snap {
            assert!(s.vm_hwm_kb > 0);
            assert!(s.vm_rss_kb > 0);
            assert!(s.vm_hwm_kb >= s.vm_rss_kb);
        }
    }

    #[test]
    fn latency_histogram_exact_percentiles_and_mean() {
        let mut hist = LatencyHistogram::with_capacity(100);
        // Push 1..=100 in reverse order to verify sorting
        for v in (1u64..=100).rev() {
            hist.record_us(v);
        }
        let summary = hist.summarize();
        assert!(summary.is_ok());
        if let Ok(s) = summary {
            assert_eq!(s.count, 100);
            assert_eq!(s.min_us, 1);
            assert_eq!(s.p50_us, 50);
            assert_eq!(s.p95_us, 95);
            assert_eq!(s.p99_us, 99);
            assert_eq!(s.max_us, 100);
            assert!((s.mean_us - 50.5).abs() < 1e-12);
        }

        // Single-sample edge case
        let mut single = LatencyHistogram::new();
        single.record_us(777);
        let one = single.summarize();
        assert!(one.is_ok());
        if let Ok(s) = one {
            assert_eq!(s.min_us, 777);
            assert_eq!(s.p50_us, 777);
            assert_eq!(s.p95_us, 777);
            assert_eq!(s.p99_us, 777);
            assert_eq!(s.max_us, 777);
            assert!((s.mean_us - 777.0).abs() < 1e-12);
        }

        // Empty histogram returns error
        assert!(matches!(
            LatencyHistogram::new().summarize(),
            Err(ProfilerError::EmptyHistogram)
        ));
    }
}
