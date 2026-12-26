use std::time::Duration;

const RTT_ALPHA: f64 = 0.125;
const ONE_MINUS_ALPHA: f64 = 1.0 - RTT_ALPHA;
const RTT_BETA: f64 = 0.25;
const ONE_MINUS_BETA: f64 = 1.0 - RTT_BETA;
const DEFAULT_INITIAL_RTT: Duration = Duration::from_secs(1);

/// SRTT / RTTVAR / RTO estimator matching `enfein/mieru/v3/pkg/congestion/rtt.go`.
#[derive(Debug)]
pub struct RttStats {
    has_measurement: bool,
    min_rtt: Duration,
    latest_rtt: Duration,
    smoothed_rtt: Duration,
    mean_deviation: Duration,
    max_ack_delay: Duration,
    rto_multiplier: f64,
}

impl Default for RttStats {
    fn default() -> Self {
        Self::new()
    }
}

impl RttStats {
    pub fn new() -> Self {
        Self {
            has_measurement: false,
            min_rtt: Duration::ZERO,
            latest_rtt: Duration::ZERO,
            smoothed_rtt: Duration::ZERO,
            mean_deviation: Duration::ZERO,
            max_ack_delay: Duration::ZERO,
            rto_multiplier: 1.0,
        }
    }

    pub fn smoothed_rtt(&self) -> Duration {
        self.smoothed_rtt
    }

    pub fn set_max_ack_delay(&mut self, mad: Duration) {
        self.max_ack_delay = mad;
    }

    pub fn rto(&self) -> Duration {
        if self.smoothed_rtt.is_zero() {
            return DEFAULT_INITIAL_RTT * 2;
        }
        let variance = (self.mean_deviation * 4).max(Duration::from_millis(10));
        let base = self.smoothed_rtt + variance + self.max_ack_delay;
        Duration::from_secs_f64(base.as_secs_f64() * self.rto_multiplier)
    }

    pub fn update_rtt(&mut self, sample: Duration) {
        if sample.is_zero() {
            return;
        }
        if self.min_rtt.is_zero() || self.min_rtt > sample {
            self.min_rtt = sample;
        }
        self.latest_rtt = sample;
        if !self.has_measurement {
            self.has_measurement = true;
            self.smoothed_rtt = sample;
            self.mean_deviation = sample / 2;
        } else {
            let srtt_us = self.smoothed_rtt.as_micros() as f64;
            let sample_us = sample.as_micros() as f64;
            let dev_us = self.mean_deviation.as_micros() as f64;
            let new_dev = ONE_MINUS_BETA * dev_us + RTT_BETA * (srtt_us - sample_us).abs();
            let new_srtt = ONE_MINUS_ALPHA * srtt_us + RTT_ALPHA * sample_us;
            self.mean_deviation = Duration::from_micros(new_dev.max(0.0) as u64);
            self.smoothed_rtt = Duration::from_micros(new_srtt.max(1.0) as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_and_updated_rto() {
        let mut stats = RttStats::new();
        stats.set_max_ack_delay(Duration::from_millis(1));
        assert_eq!(stats.rto(), Duration::from_secs(2));
        stats.update_rtt(Duration::from_millis(40));
        assert_eq!(stats.smoothed_rtt(), Duration::from_millis(40));
        assert_eq!(stats.rto(), Duration::from_millis(40 + 80 + 1));
    }
}
