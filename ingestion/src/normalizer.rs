use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use cv_schema::{normalize_time, normalize_delta, BASE_EPOCH_NS, MAX_DELTA_NS};

pub struct SourceSkewModel {
    pub source_id: u16,
    pub delta_ema: f64,
    pub delta_variance: f64,
    pub sample_count: u64,
    pub alpha: f64,
}

impl SourceSkewModel {
    pub fn default_for(source_id: u16) -> Self {
        Self {
            source_id,
            delta_ema: 0.0,
            delta_variance: 1.0,
            sample_count: 0,
            alpha: 0.01,
        }
    }

    pub fn update(&mut self, t_delta_ns: i64) -> f32 {
        let delta = t_delta_ns as f64;
        self.delta_ema = self.alpha * delta + (1.0 - self.alpha) * self.delta_ema;

        self.sample_count += 1;
        let diff = delta - self.delta_ema;
        self.delta_variance = self.alpha * diff * diff
            + (1.0 - self.alpha) * self.delta_variance;

        let sigma = self.delta_variance.sqrt();
        if sigma < 1.0 { return 0.0; }
        let z_score = (delta - self.delta_ema).abs() / sigma;
        (z_score / 6.0).min(1.0) as f32
    }

    pub fn corrected_event_time(&self, t_event_ns: u64) -> u64 {
        let correction = self.delta_ema as i64;
        (t_event_ns as i64 + correction).max(0) as u64
    }
}

pub struct TimeNormalizer {
    pub skew_models: HashMap<u16, SourceSkewModel>,
}

impl TimeNormalizer {
    pub fn new() -> Self {
        Self {
            skew_models: HashMap::new(),
        }
    }

    pub fn normalize_event(
        &mut self,
        t_event_ns: u64,
        source_id: u16,
    ) -> (f32, f32, f32, f32) {
        let t_ingest_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        let t_delta_ns = t_ingest_ns as i64 - t_event_ns as i64;

        let model = self.skew_models
            .entry(source_id)
            .or_insert_with(|| SourceSkewModel::default_for(source_id));

        let clock_anomaly = model.update(t_delta_ns);
        let t_corrected = model.corrected_event_time(t_event_ns);

        let t_event_norm = normalize_time(t_corrected);
        let t_ingest_norm = normalize_time(t_ingest_ns);
        let t_delta_norm = normalize_delta(t_delta_ns);

        (t_event_norm, t_ingest_norm, t_delta_norm, clock_anomaly)
    }
}

impl Default for TimeNormalizer {
    fn default() -> Self {
        Self::new()
    }
}
