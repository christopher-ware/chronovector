use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub alert_id: String,
    pub name: String,
    pub description: String,
    pub severity: String,
    pub geometry: AlertGeometry,
    pub threshold: Option<AlertThreshold>,
    pub actions: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertGeometry {
    #[serde(default)]
    pub event_category_range: Option<(f32, f32)>,
    #[serde(default)]
    pub result_code_range: Option<(f32, f32)>,
    #[serde(default)]
    pub severity_min: Option<f32>,
    #[serde(default)]
    pub src_ip_oct1_exact: Option<u8>,
    #[serde(default)]
    pub dst_ip_oct1_exact: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertThreshold {
    pub count: u32,
    pub window_seconds: u32,
    #[serde(default)]
    pub cluster_dimension: Option<String>,
    #[serde(default)]
    pub cluster_epsilon: Option<f32>,
}

pub struct RuleLoader {
    rules_path: std::path::PathBuf,
}

impl RuleLoader {
    pub fn new(rules_path: std::path::PathBuf) -> Self {
        Self { rules_path }
    }

    pub fn load_rules(&self) -> Vec<AlertRule> {
        let mut rules = Vec::new();

        if let Ok(entries) = std::fs::read_dir(&self.rules_path) {
            for entry in entries.flatten() {
                if entry.path().extension().map_or(false, |e| e == "json") {
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        if let Ok(rule) = serde_json::from_str::<AlertRule>(&content) {
                            rules.push(rule);
                        }
                    }
                }
            }
        }

        rules
    }
}
