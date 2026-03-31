mod normalizer;
mod decomposer;
mod parsers;
mod schema;

use anyhow::Result;
use std::net::SocketAddr;
use tokio::net::{TcpListener, UdpSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, error, warn};

const TCP_PORT: u16 = 5140;
const UDP_PORT: u16 = 5141;
const HTTP_PORT: u16 = 8080;
const API_INGEST_URL: &str = "http://127.0.0.1:8000/api/v1/ingest";

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("ingestion=debug,info")
        .init();

    info!("Starting ChronoVector ingestion service");
    info!("TCP listener on port {}", TCP_PORT);
    info!("UDP listener on port {}", UDP_PORT);
    info!("HTTP listener on port {}", HTTP_PORT);

    let http_client = std::sync::Arc::new(reqwest::Client::new());
    let normalizer = std::sync::Arc::new(tokio::sync::Mutex::new(normalizer::TimeNormalizer::new()));

    let tcp_handle = normalizer.clone();
    let tcp_client = http_client.clone();
    let tcp_listener = TcpListener::bind(format!("0.0.0.0:{}", TCP_PORT)).await?;
    let tcp_join = tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, addr)) => {
                    let normalizer = tcp_handle.clone();
                    let client = tcp_client.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_tcp(stream, addr, normalizer, client).await {
                            error!("TCP handler error: {}", e);
                        }
                    });
                }
                Err(e) => error!("TCP accept error: {}", e),
            }
        }
    });

    let udp_handle = normalizer.clone();
    let udp_client = http_client.clone();
    let udp_socket = UdpSocket::bind(format!("0.0.0.0:{}", UDP_PORT)).await?;
    let udp_join = tokio::spawn(async move {
        if let Err(e) = run_udp(udp_socket, udp_handle, udp_client).await {
            error!("UDP error: {}", e);
        }
    });

    let http_handle = normalizer.clone();
    let http_fwd_client = http_client.clone();
    let http_listener = TcpListener::bind(format!("0.0.0.0:{}", HTTP_PORT)).await?;
    let http_join = tokio::spawn(async move {
        loop {
            match http_listener.accept().await {
                Ok((mut stream, addr)) => {
                    let normalizer = http_handle.clone();
                    let client = http_fwd_client.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_http(&mut stream, addr, normalizer, client).await {
                            error!("HTTP handler error: {}", e);
                        }
                    });
                }
                Err(e) => error!("HTTP accept error: {}", e),
            }
        }
    });

    info!("All listeners started successfully");
    tokio::try_join!(tcp_join, udp_join, http_join)?;
    Ok(())
}

async fn forward_event(client: std::sync::Arc<reqwest::Client>, event: serde_json::Value) {
    let payload = serde_json::json!({"events": [event]});
    match client.post(API_INGEST_URL)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            info!("Forwarded event to API store");
        }
        Ok(resp) => {
            warn!("API ingest returned {}", resp.status());
        }
        Err(e) => {
            warn!("Failed to forward event to API: {}", e);
        }
    }
}

async fn handle_tcp(
    mut stream: tokio::net::TcpStream,
    addr: SocketAddr,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
    client: std::sync::Arc<reqwest::Client>,
) -> Result<()> {
    let conn_ip = addr.ip().to_string();
    let mut buf = [0u8; 65536];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let data = String::from_utf8_lossy(&buf[..n]);
                info!("TCP received {} bytes from {}", n, addr);
                let event = parse_and_process(data.as_ref(), normalizer.clone(), Some(conn_ip.clone())).await;
                forward_event(client.clone(), event).await;
            }
            Err(e) => {
                warn!("Read error from {}: {}", addr, e);
                break;
            }
        }
    }
    Ok(())
}

async fn run_udp(
    socket: UdpSocket,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
    client: std::sync::Arc<reqwest::Client>,
) -> Result<()> {
    let mut buf = [0u8; 65536];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, addr)) => {
                let conn_ip = addr.ip().to_string();
                let data = String::from_utf8_lossy(&buf[..n]);
                info!("UDP received {} bytes from {}", n, addr);
                let event = parse_and_process(data.as_ref(), normalizer.clone(), Some(conn_ip)).await;
                forward_event(client.clone(), event).await;
            }
            Err(e) => error!("UDP recv error: {}", e),
        }
    }
}

async fn handle_http(
    stream: &mut tokio::net::TcpStream,
    addr: SocketAddr,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
    client: std::sync::Arc<reqwest::Client>,
) -> Result<()> {
    let conn_ip = addr.ip().to_string();
    let mut buf = [0u8; 65536];
    let n = stream.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);

    if request.starts_with("POST /ingest") || request.contains("\"events\"") {
        let body_start = request.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
        let body = &request[body_start..];

        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(events) = json.get("events").and_then(|e| e.as_array()) {
                info!("HTTP received batch of {} events from {}", events.len(), conn_ip);
                for event in events {
                    let processed = process_event(event, normalizer.clone(), Some(conn_ip.clone())).await;
                    forward_event(client.clone(), processed).await;
                }
            }
        }

        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}";
        stream.write_all(response.as_bytes()).await?;
    } else {
        let response = "HTTP/1.1 400 Bad Request\r\n\r\n";
        stream.write_all(response.as_bytes()).await?;
    }

    Ok(())
}

async fn parse_and_process(
    data: &str,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
    conn_ip: Option<String>,
) -> serde_json::Value {
    let mut event = parsers::syslog::parse_syslog(data);
    // If parser didn't find an IP in the payload, use the connection IP
    if event.get("src_ip").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        if let Some(ref ip) = conn_ip {
            event["src_ip"] = serde_json::json!(ip);
        }
    }
    // Always record the connection IP as conn_ip for reference
    if let Some(ref ip) = conn_ip {
        event["conn_ip"] = serde_json::json!(ip);
    }
    process_event(&event, normalizer, conn_ip).await
}

async fn process_event(
    event: &serde_json::Value,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
    conn_ip: Option<String>,
) -> serde_json::Value {
    let mut norm = normalizer.lock().await;

    fn hash_source(s: &str) -> u32 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        s.hash(&mut hasher);
        (hasher.finish() & 0xFFFFFFFF) as u32
    }

    let source_id = event.get("source")
        .and_then(|s| s.as_str())
        .map(hash_source)
        .unwrap_or(0) as u16;

    let timestamp_str = event.get("timestamp")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();

    let timestamp = chrono::DateTime::parse_from_rfc3339(&timestamp_str)
        .ok()
        .map(|dt| dt.timestamp_nanos_opt().unwrap_or(0) as u64)
        .unwrap_or_else(|| std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64);

    let (t_event, _t_ingest, _t_delta, _clock_anomaly) = norm.normalize_event(timestamp, source_id);

    let severity_str = event.get("severity").and_then(|s| s.as_str()).unwrap_or("info");
    let severity = match severity_str {
        "debug" => 0.0_f32,
        "info" => 0.2,
        "warn" | "warning" | "notice" => 0.4,
        "error" | "alert" => 0.6,
        "critical" | "fatal" => 0.8,
        "emergency" | "panic" => 1.0,
        _ => 0.2,
    };

    let category_str = event.get("category").and_then(|c| c.as_str()).unwrap_or("system");
    let category: f32 = match category_str {
        "auth" => 0.1,
        "network" => 0.2,
        "file" => 0.3,
        "process" => 0.4,
        "system" => 0.5,
        _ => 0.5,
    };

    let subcategory = event.get("subcategory").and_then(|s| s.as_f64()).unwrap_or(0.1) as f32;
    let result_code = event.get("result").and_then(|r| r.as_f64()).unwrap_or(0.0) as f32;

    let message = event.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
    let source = event.get("source").and_then(|s| s.as_str()).unwrap_or("unknown").to_string();
    let src_host = event.get("src_host").and_then(|s| s.as_str()).unwrap_or("").to_string();

    // Resolve src_ip: payload-extracted > conn_ip fallback
    let src_ip = {
        let from_payload = event.get("src_ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !from_payload.is_empty() {
            from_payload
        } else {
            conn_ip.clone().unwrap_or_default()
        }
    };

    info!(
        "Processed event: source_id={}, t_event={:.4}, severity={}, category={}, src_ip={}",
        source_id, t_event, severity, category, src_ip
    );

    let now = chrono::Utc::now().to_rfc3339();
    serde_json::json!({
        "message": message,
        "source": source,
        "src_host": src_host,
        "src_ip": src_ip,
        "timestamp": if timestamp_str.is_empty() { now } else { timestamp_str },
        "severity": severity,
        "category": category,
        "subcategory": subcategory,
        "result": result_code,
        "t_event": t_event,
    })
}
