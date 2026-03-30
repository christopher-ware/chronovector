use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    pub name: String,
    pub severity: String,
    pub description: String,
    pub record_ids: Vec<u64>,
}

pub trait AlertAction: Send + Sync {
    fn execute(&self, alert: &Alert) -> Result<(), String>;
}

pub struct ActionExecutor {
    actions: Vec<Box<dyn AlertAction>>,
}

impl ActionExecutor {
    pub fn new() -> Self {
        Self {
            actions: Vec::new(),
        }
    }

    pub fn add_action(&mut self, action: Box<dyn AlertAction>) {
        self.actions.push(action);
    }

    pub fn execute(&self, alert: &Alert) {
        for action in &self.actions {
            if let Err(e) = action.execute(alert) {
                eprintln!("Action failed: {}", e);
            }
        }
    }
}

impl Default for ActionExecutor {
    fn default() -> Self {
        Self::new()
    }
}

pub struct LogAction {
    pub path: String,
}

impl AlertAction for LogAction {
    fn execute(&self, alert: &Alert) -> Result<(), String> {
        let json = serde_json::to_string(alert).map_err(|e| e.to_string())?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        use std::io::Write;
        writeln!(file, "{}", json).map_err(|e| e.to_string())?;
        Ok(())
    }
}
