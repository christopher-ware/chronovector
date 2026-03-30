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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("ingestion=debug,info")
        .init();

    info!("Starting ChronoVector ingestion service");
    info!("TCP listener on port {}", TCP_PORT);
    info!("UDP listener on port {}", UDP_PORT);
    info!("HTTP listener on port {}", HTTP_PORT);

    let normalizer = std::sync::Arc::new(tokio::sync::Mutex::new(normalizer::TimeNormalizer::new()));

    let tcp_handle = normalizer.clone();
    let tcp_listener = TcpListener::bind(format!("0.0.0.0:{}", TCP_PORT)).await?;
    let tcp_join = tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, addr)) => {
                    let normalizer = tcp_handle.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_tcp(stream, addr, normalizer).await {
                            error!("TCP handler error: {}", e);
                        }
                    });
                }
                Err(e) => error!("TCP accept error: {}", e),
            }
        }
    });

    let udp_handle = normalizer.clone();
    let udp_socket = UdpSocket::bind(format!("0.0.0.0:{}", UDP_PORT)).await?;
    let udp_join = tokio::spawn(async move {
        if let Err(e) = run_udp(udp_socket, udp_handle).await {
            error!("UDP error: {}", e);
        }
    });

    let http_handle = normalizer.clone();
    let http_listener = TcpListener::bind(format!("0.0.0.0:{}", HTTP_PORT)).await?;
    let http_join = tokio::spawn(async move {
        loop {
            match http_listener.accept().await {
                Ok((mut stream, addr)) => {
                    let normalizer = http_handle.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_http(&mut stream, addr, normalizer).await {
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

async fn handle_tcp(
    mut stream: tokio::net::TcpStream,
    addr: SocketAddr,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
) -> Result<()> {
    let mut buf = [0u8; 65536];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let data = String::from_utf8_lossy(&buf[..n]);
                info!("TCP received {} bytes from {}", n, addr);
                parse_and_process(data.as_ref(), normalizer.clone()).await;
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
) -> Result<()> {
    let mut buf = [0u8; 65536];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, addr)) => {
                let data = String::from_utf8_lossy(&buf[..n]);
                info!("UDP received {} bytes from {}", n, addr);
                parse_and_process(data.as_ref(), normalizer.clone()).await;
            }
            Err(e) => error!("UDP recv error: {}", e),
        }
    }
}

async fn handle_http(
    stream: &mut tokio::net::TcpStream,
    addr: SocketAddr,
    normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>,
) -> Result<()> {
    let mut buf = [0u8; 65536];
    let n = stream.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);

    if request.starts_with("POST /ingest") || request.contains("\"events\"") {
        let body_start = request.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
        let body = &request[body_start..];

        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(events) = json.get("events").and_then(|e| e.as_array()) {
                info!("HTTP received batch of {} events", events.len());
                for event in events {
                    process_event(event, normalizer.clone()).await;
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

async fn parse_and_process(data: &str, normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>) {
    let event = parsers::syslog::parse_syslog(data);
    process_event(&event, normalizer).await;
}

async fn process_event(event: &serde_json::Value, normalizer: std::sync::Arc<tokio::sync::Mutex<normalizer::TimeNormalizer>>) {
    let mut normalizer = normalizer.lock().await;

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

    let timestamp = event.get("timestamp")
        .and_then(|t| t.as_str())
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|dt| dt.timestamp_nanos_opt().unwrap_or(0) as u64)
        .unwrap_or_else(|| std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64);

    let (t_event, t_ingest, t_delta, clock_anomaly) = normalizer.normalize_event(timestamp, source_id);

    let severity = match event.get("severity").and_then(|s| s.as_str()) {
        Some("debug") => 0.0,
        Some("info") => 0.2,
        Some("warn") | Some("warning") => 0.4,
        Some("error") => 0.6,
        Some("critical") | Some("fatal") => 0.8,
        Some("emergency") | Some("panic") => 1.0,
        _ => 0.2,
    };

    let category = match event.get("category").and_then(|c| c.as_str()) {
        Some("auth") => 0.1,
        Some("network") => 0.2,
        Some("file") => 0.3,
        Some("process") => 0.4,
        Some("system") => 0.5,
        _ => 0.5,
    };

    info!(
        "Processed event: source_id={}, t_event={:.4}, severity={}, category={}",
        source_id, t_event, severity, category
    );
}
