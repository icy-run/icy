//! Fixed-capacity zero-allocation 15-minute `ASK` budget window and burst-rate tracker.
//!
//! Tracks exact `ASK` timestamps over a rolling `900,000 ms` (15-minute) window and
//! computes live short-horizon burst rate (ASKs/min over the last 60 seconds) for
//! reviewer fatigue estimation without heap allocations.

/// Rolling budget window duration: 15 minutes in milliseconds.
pub const BUDGET_WINDOW_MS: i64 = 15 * 60 * 1_000;

/// Short-horizon burst-rate window: 60 seconds in milliseconds.
pub const BURST_WINDOW_MS: i64 = 60 * 1_000;

/// Fixed-capacity circular timestamp buffer for zero-allocation sliding window counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AskWindowRing<const CAP: usize> {
    timestamps: [i64; CAP],
    head: usize,
    len: usize,
    last_ts_ms: i64,
}

impl<const CAP: usize> Default for AskWindowRing<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> AskWindowRing<CAP> {
    /// Creates an empty ring buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            timestamps: [0i64; CAP],
            head: 0,
            len: 0,
            last_ts_ms: 0,
        }
    }

    /// Evicts entries strictly older than `now_ms - BUDGET_WINDOW_MS`.
    #[inline]
    pub fn prune(&mut self, now_ms: i64) {
        if now_ms > self.last_ts_ms {
            self.last_ts_ms = now_ms;
        }
        let cutoff = now_ms.saturating_sub(BUDGET_WINDOW_MS);
        while self.len > 0 && self.timestamps[self.head] < cutoff {
            self.head = (self.head + 1) % CAP;
            self.len -= 1;
        }
    }

    /// Records a new `ASK` decision timestamp at `now_ms`.
    #[inline]
    pub fn record_ask(&mut self, now_ms: i64) {
        self.prune(now_ms);
        if CAP == 0 {
            return;
        }
        if self.len == CAP {
            // Overwrite oldest entry when saturated.
            self.timestamps[self.head] = now_ms;
            self.head = (self.head + 1) % CAP;
        } else {
            let tail = (self.head + self.len) % CAP;
            self.timestamps[tail] = now_ms;
            self.len += 1;
        }
        if now_ms > self.last_ts_ms {
            self.last_ts_ms = now_ms;
        }
    }

    /// Returns the number of `ASK` decisions inside `[now_ms - 15m, now_ms]`.
    #[inline]
    pub fn count_in_15m(&mut self, now_ms: i64) -> usize {
        self.prune(now_ms);
        self.len
    }

    /// Returns the current rolling 15-minute count without mutating state.
    #[inline]
    pub fn peek_count_in_15m(&self, now_ms: i64) -> usize {
        let cutoff = now_ms.saturating_sub(BUDGET_WINDOW_MS);
        let mut count = 0usize;
        let mut idx = self.head;
        for _ in 0..self.len {
            if self.timestamps[idx] >= cutoff {
                count += 1;
            }
            idx = (idx + 1) % CAP;
        }
        count
    }

    /// Computes live reviewer burst rate in ASKs per minute over the last 60 seconds.
    /// Walks backward from the newest timestamp with early exit.
    #[inline]
    pub fn burst_rate_per_min(&self, now_ms: i64) -> f64 {
        if self.len == 0 || CAP == 0 {
            return 0.0;
        }
        let cutoff = now_ms.saturating_sub(BURST_WINDOW_MS);
        let mut recent = 0usize;
        let mut idx = (self.head + self.len - 1) % CAP;
        for _ in 0..self.len {
            if self.timestamps[idx] >= cutoff {
                recent += 1;
            } else {
                break;
            }
            idx = if idx == 0 { CAP - 1 } else { idx - 1 };
        }
        recent as f64
    }

    /// Returns the most recently seen timestamp.
    #[inline]
    pub const fn last_ts_ms(&self) -> i64 {
        self.last_ts_ms
    }

    /// Resets the ring buffer.
    #[inline]
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.last_ts_ms = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_counts_15m_and_burst_accurately() {
        let mut ring = AskWindowRing::<16>::new();
        ring.record_ask(1_000);
        ring.record_ask(2_000);
        ring.record_ask(10_000);
        assert_eq!(ring.count_in_15m(20_000), 3);
        assert!((ring.burst_rate_per_min(20_000) - 3.0).abs() < 1e-9);

        // 70s later: still in 15m window, outside 60s burst window
        assert_eq!(ring.count_in_15m(90_000), 3);
        assert!((ring.burst_rate_per_min(90_000) - 0.0).abs() < 1e-9);

        // After 15 minutes + 1.5s, first entry expires
        assert_eq!(ring.count_in_15m(1_000 + BUDGET_WINDOW_MS + 500), 2);
    }
}
