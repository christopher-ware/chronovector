use chrono::{DateTime, Utc};

pub fn parse_syslog(line: &str) -> serde_json::Value {
    let mut event = serde_json::json!({
        "source": "unknown",
        "timestamp": Utc::now().to_rfc3339(),
        "severity": "info",
        "category": "system",
        "message": line,
    });

    if let Some(timestamp) = extract_timestamp(line) {
        event["timestamp"] = serde_json::json!(timestamp);
    }

    if let Some(severity) = extract_severity(line) {
        event["severity"] = serde_json::json!(severity);
    }

    if let Some(hostname) = extract_hostname(line) {
        event["source"] = serde_json::json!(hostname);
    }

    if let Some(message) = extract_message(line) {
        event["message"] = serde_json::json!(message);

        if message.contains("login") || message.contains("auth") || message.contains("password") {
            event["category"] = serde_json::json!("auth");
        } else if message.contains("connection") || message.contains("firewall") || message.contains("port") {
            event["category"] = serde_json::json!("network");
        }
    }

    event
}

fn extract_timestamp(line: &str) -> Option<String> {
    let formats = [
        "%b %d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ];

    for format in formats {
        if let Ok(dt) = DateTime::parse_from_str(line, format) {
            return Some(dt.to_rfc3339());
        }
    }

    if let Some(pos) = line.find(">") {
        let timestamp = &line[..pos];
        for format in &formats {
            if let Ok(dt) = DateTime::parse_from_str(timestamp, format) {
                return Some(dt.to_rfc3339());
            }
        }
    }

    None
}

fn extract_severity(line: &str) -> Option<String> {
    let upper = line.to_uppercase();
    if upper.contains("<EMERG>") || upper.contains("<0>") {
        Some("emergency".to_string())
    } else if upper.contains("<ALERT>") || upper.contains("<1>") {
        Some("alert".to_string())
    } else if upper.contains("<CRIT>") || upper.contains("<2>") {
        Some("critical".to_string())
    } else if upper.contains("<ERR>") || upper.contains("<3>") {
        Some("error".to_string())
    } else if upper.contains("<WARNING>") || upper.contains("<4>") {
        Some("warning".to_string())
    } else if upper.contains("<NOTICE>") || upper.contains("<5>") {
        Some("notice".to_string())
    } else if upper.contains("<INFO>") || upper.contains("<6>") {
        Some("info".to_string())
    } else if upper.contains("<DEBUG>") || upper.contains("<7>") {
        Some("debug".to_string())
    } else {
        None
    }
}

fn extract_hostname(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.splitn(4, ' ').collect();
    if parts.len() >= 2 {
        let potential = parts[1];
        if !potential.contains('<') && !potential.contains('>') && potential.len() > 1 {
            return Some(potential.to_string());
        }
    }
    None
}

fn extract_message(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.splitn(4, ':').collect();
    if parts.len() >= 2 {
        Some(parts[3..].join(":").trim().to_string())
    } else {
        Some(line.to_string())
    }
}
