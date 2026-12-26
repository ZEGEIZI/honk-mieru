use std::time::{SystemTime, UNIX_EPOCH};

const CUBIC_BETA: f64 = 0.7;
const CUBIC_C: f64 = 0.4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CubicMode {
    SlowStart,
    Normal,
}

/// CUBIC send window controller matching `enfein/mieru/v3/pkg/congestion/cubic.go`.
#[derive(Debug)]
pub struct CubicSendAlgorithm {
    min_window_size: u32,
    max_window_size: u32,
    mode: CubicMode,
    congestion_window: u32,
    window_before_last_reduction: u32,
    last_reduction_time_secs: f64,
    accumulated_acks: u32,
}

impl CubicSendAlgorithm {
    pub fn new(min_window_size: u32, max_window_size: u32) -> Self {
        assert!(min_window_size <= max_window_size);
        Self {
            min_window_size,
            max_window_size,
            mode: CubicMode::SlowStart,
            congestion_window: min_window_size,
            window_before_last_reduction: 0,
            last_reduction_time_secs: 0.0,
            accumulated_acks: 0,
        }
    }

    pub fn congestion_window_size(&self) -> u32 {
        self.congestion_window
    }

    pub fn on_ack(&mut self) -> u32 {
        if self.mode == CubicMode::SlowStart {
            self.congestion_window = self.congestion_window.saturating_add(1);
            return self.clamp();
        }
        self.accumulated_acks = self.accumulated_acks.saturating_add(1);
        let w_max = self.window_before_last_reduction as f64;
        let k = (w_max * (1.0 - CUBIC_BETA) / CUBIC_C).cbrt();
        let t = now_unix_secs() - self.last_reduction_time_secs;
        let dt = t - k;
        let raw = CUBIC_C * dt * dt * dt + w_max;
        let target = if raw <= 0.0 {
            0
        } else {
            raw.min(self.max_window_size as f64) as u32
        };
        self.congestion_window = target.saturating_add(self.accumulated_acks / 16);
        self.clamp()
    }

    pub fn on_loss(&mut self) -> u32 {
        self.mode = CubicMode::Normal;
        self.last_reduction_time_secs = now_unix_secs();
        self.window_before_last_reduction = self.congestion_window;
        self.accumulated_acks = 0;
        self.congestion_window = ((self.congestion_window as f64) * CUBIC_BETA) as u32;
        self.clamp()
    }

    pub fn on_timeout(&mut self) -> u32 {
        self.mode = CubicMode::SlowStart;
        self.congestion_window = self.min_window_size;
        self.window_before_last_reduction = 0;
        self.last_reduction_time_secs = 0.0;
        self.accumulated_acks = 0;
        self.congestion_window
    }

    fn clamp(&mut self) -> u32 {
        self.congestion_window = self
            .congestion_window
            .clamp(self.min_window_size, self.max_window_size);
        self.congestion_window
    }
}

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as f64
        / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_loss_and_timeout_bounds() {
        let mut c = CubicSendAlgorithm::new(16, 4096);
        assert_eq!(c.congestion_window_size(), 16);
        assert_eq!(c.on_ack(), 17);
        for _ in 0..100 {
            c.on_ack();
        }
        let after_loss = c.on_loss();
        assert!((16..117).contains(&after_loss));
        assert_eq!(c.on_timeout(), 16);
    }
}
