pub mod decomposer {
    use cv_schema::PrimitiveVector;
    use serde_json::Value;

    pub fn decompose_event(event: &Value, source_id: u16) -> PrimitiveVector {
        let mut vec = PrimitiveVector::new();

        vec.source_id = source_id as f32 / 65535.0;

        if let Some(severity) = event.get("severity").and_then(|s| s.as_str()) {
            vec.severity = match severity {
                "debug" => 0.0,
                "info" => 0.2,
                "warn" | "warning" => 0.4,
                "error" => 0.6,
                "critical" | "fatal" => 0.8,
                "emergency" | "panic" => 1.0,
                _ => 0.2,
            };
        }

        if let Some(category) = event.get("category").and_then(|c| c.as_str()) {
            vec.event_category = match category {
                "auth" => 0.1,
                "network" => 0.2,
                "file" => 0.3,
                "process" => 0.4,
                "system" => 0.5,
                _ => 0.5,
            };
        }

        if let Some(src_ip) = event.get("src_ip").and_then(|ip| ip.as_str()) {
            let octets: Vec<&str> = src_ip.split('.').collect();
            if octets.len() == 4 {
                if let Ok(o) = octets[0].parse::<u8>() { vec.src_ip_oct1 = o as f32 / 255.0; }
                if let Ok(o) = octets[1].parse::<u8>() { vec.src_ip_oct2 = o as f32 / 255.0; }
                if let Ok(o) = octets[2].parse::<u8>() { vec.src_ip_oct3 = o as f32 / 255.0; }
                if let Ok(o) = octets[3].parse::<u8>() { vec.src_ip_oct4 = o as f32 / 255.0; }
            }
        }

        if let Some(dst_ip) = event.get("dst_ip").and_then(|ip| ip.as_str()) {
            let octets: Vec<&str> = dst_ip.split('.').collect();
            if octets.len() == 4 {
                if let Ok(o) = octets[0].parse::<u8>() { vec.dst_ip_oct1 = o as f32 / 255.0; }
                if let Ok(o) = octets[1].parse::<u8>() { vec.dst_ip_oct2 = o as f32 / 255.0; }
                if let Ok(o) = octets[2].parse::<u8>() { vec.dst_ip_oct3 = o as f32 / 255.0; }
                if let Ok(o) = octets[3].parse::<u8>() { vec.dst_ip_oct4 = o as f32 / 255.0; }
            }
        }

        if let Some(src_port) = event.get("src_port").and_then(|p| p.as_u64()) {
            vec.src_port = src_port as f32 / 65535.0;
        }

        if let Some(dst_port) = event.get("dst_port").and_then(|p| p.as_u64()) {
            vec.dst_port = dst_port as f32 / 65535.0;
        }

        if let Some(user) = event.get("user").and_then(|u| u.as_str()) {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut hasher = DefaultHasher::new();
            user.hash(&mut hasher);
            let hash = (hasher.finish() & 0xFFFFFFFF) as u32;
            vec.user_id_hash = hash as f32 / u32::MAX as f32;
        }

        if let Some(result) = event.get("result").and_then(|r| r.as_str()) {
            vec.result_code = match result {
                "success" => 0.0,
                "partial" => 0.5,
                "failure" | "fail" => 1.0,
                _ => 0.0,
            };
        }

        vec
    }
}
