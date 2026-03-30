use crate::rules::AlertRule;
use cv_schema::{PrimitiveVector, QueryBounds};
use std::collections::HashMap;

pub struct AlertEvaluator {
    rules: Vec<AlertRule>,
    window_cache: HashMap<String, Vec<WindowEntry>>,
}

struct WindowEntry {
    timestamp: u64,
    vector: PrimitiveVector,
}

impl AlertEvaluator {
    pub fn new(rules: Vec<AlertRule>) -> Self {
        Self {
            rules,
            window_cache: HashMap::new(),
        }
    }

    pub fn evaluate(&mut self, vector: &PrimitiveVector) -> Vec<EvaluationResult> {
        let mut results = Vec::new();

        for rule in &self.rules {
            if self.matches_geometry(vector, rule) {
                let key = rule.alert_id.clone();
                let entry = WindowEntry {
                    timestamp: 0,
                    vector: *vector,
                };

                self.window_cache.entry(key).or_insert_with(Vec::new).push(entry);

                if let Some(threshold) = &rule.threshold {
                    let count = self.window_cache.get(&rule.alert_id).map_or(0, |v| v.len());
                    if count >= threshold.count as usize {
                        results.push(EvaluationResult {
                            alert_id: rule.alert_id.clone(),
                            severity: rule.severity.clone(),
                            record_ids: vec![],
                        });
                    }
                }
            }
        }

        results
    }

    fn matches_geometry(&self, vector: &PrimitiveVector, rule: &AlertRule) -> bool {
        if let Some(min) = rule.geometry.severity_min {
            if vector.severity < min {
                return false;
            }
        }

        if let Some((min, max)) = rule.geometry.event_category_range {
            if vector.event_category < min || vector.event_category > max {
                return false;
            }
        }

        if let Some((min, max)) = rule.geometry.result_code_range {
            if vector.result_code < min || vector.result_code > max {
                return false;
            }
        }

        true
    }
}

pub struct EvaluationResult {
    pub alert_id: String,
    pub severity: String,
    pub record_ids: Vec<u64>,
}
