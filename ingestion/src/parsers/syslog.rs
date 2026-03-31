use chrono::{DateTime, Utc};

pub fn parse_syslog(line: &str) -> serde_json::Value {
    let mut event = serde_json::json!({
        "source": "unknown",
        "timestamp": Utc::now().to_rfc3339(),
        "severity": "info",
        "category": "system",
        "message": line,
        "src_ip": "",
        "src_host": "",
    });

    if let Some(timestamp) = extract_timestamp(line) {
        event["timestamp"] = serde_json::json!(timestamp);
    }

    if let Some(severity) = extract_severity(line) {
        event["severity"] = serde_json::json!(severity);
    }

    if let Some(hostname) = extract_hostname(line) {
        event["source"] = serde_json::json!(hostname.clone());
        event["src_host"] = serde_json::json!(hostname);
    }

    // Extract IP address from payload (e.g. "from 1.2.3.4", "src 1.2.3.4", bare IP token)
    if let Some(ip) = extract_ip(line) {
        event["src_ip"] = serde_json::json!(ip);
    }

    if let Some(message) = extract_message(line) {
        event["message"] = serde_json::json!(message.clone());

        if message.contains("login") || message.contains("auth") || message.contains("password") {
            event["category"] = serde_json::json!("auth");
        } else if message.contains("connection") || message.contains("firewall") || message.contains("port") {
            event["category"] = serde_json::json!("network");
        }
    }

    event
}

fn extract_ip(line: &str) -> Option<String> {
    // Look for IPv4 addresses in common patterns: "from X", "src X", "source X", or standalone
    let patterns = ["from ", "src ", "source ", "client ", "host ", "rhost=", "rip="];
    for pat in &patterns {
        if let Some(pos) = line.to_lowercase().find(pat) {
            let rest = &line[pos + pat.len()..];
            let candidate: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            if is_valid_ipv4(&candidate) {
                return Some(candidate);
            }
        }
    }
    // Fall back: scan tokens for a bare IPv4
    for token in line.split_whitespace() {
        let clean: String = token.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
        if is_valid_ipv4(&clean) {
            return Some(clean);
        }
    }
    None
}

fn is_valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 { return false; }
    parts.iter().all(|p| p.parse::<u8>().is_ok() && !p.is_empty())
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
