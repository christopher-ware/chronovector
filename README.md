# ChronoVector — Time-Spined Vector SIEM Engine
## Claude Code Build Specification — MVP/POC on Proxmox

---

## Project Overview

Build a working MVP of a novel SIEM (Security Information and Event Management) engine
that replaces traditional log indexing with a **time-spined primitive vector space**.
The core innovation: every ingested log event is decomposed into a fixed-width primitive
vector where **time is the universal primary axis**, all dimensions are normalized
primitives, and queries are **geometric hypervolume intersections** rather than SQL
predicate scans. An AI/LLM layer sits on top for natural language querying and
incident summarization.

This is a **Proxmox-hosted deployment** running as a set of services inside an
Ubuntu 24.04 LVM container or VM on the Proxmox host.

---

## Repository Structure

```
chronovector/
├── README.md
├── docker-compose.yml
├── .env.example
├── Makefile
│
├── ingestion/                    # Event intake pipeline
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── listener.rs           # TCP/UDP syslog + JSON intake
│       ├── normalizer.rs         # Time normalization + skew correction
│       ├── decomposer.rs         # Primitive decomposition engine
│       ├── parsers/
│       │   ├── mod.rs
│       │   ├── syslog.rs         # RFC 3164 / RFC 5424
│       │   ├── windows_evtx.rs   # Windows Event Log JSON
│       │   ├── json_generic.rs   # Generic JSON log format
│       │   ├── cef.rs            # Common Event Format (firewalls)
│       │   └── nginx.rs          # Web server access logs
│       └── schema.rs             # Vector dictionary definition
│
├── vectorstore/                  # Core vector storage engine
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs               # gRPC service entry
│       ├── store.rs              # Memory-mapped partition manager
│       ├── partition.rs          # Single time-partition management
│       ├── query.rs              # Geometric hypervolume query engine
│       ├── simd_scan.rs          # SIMD-accelerated dimension scanning
│       ├── compression.rs        # LZ4 compression for warm/cold tiers
│       ├── tier_manager.rs       # Hot/warm/cold tier lifecycle
│       └── proto/
│           └── vectorstore.proto # gRPC API definition
│
├── rawstore/                     # Immutable raw log storage
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── segments.rs           # Append-only segment files
│       ├── index.rs              # record_id → (segment, offset) index
│       ├── hasher.rs             # SHA-256 segment integrity hashing
│       └── retriever.rs          # Bulk record fetch by ID list
│
├── alertengine/                  # Streaming geometric alert evaluation
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── rules.rs              # Alert rule definition + loading
│       ├── evaluator.rs          # Continuous partition scan
│       ├── actions.rs            # Webhook / stdout / file actions
│       └── rules.d/
│           ├── brute_force.json
│           ├── lateral_movement.json
│           ├── data_exfil.json
│           └── privilege_escalation.json
│
├── aiquery/                      # LLM query translation + synthesis
│   ├── pyproject.toml
│   └── src/
│       ├── main.py               # FastAPI service
│       ├── translator.py         # NL → geometric query translation
│       ├── synthesizer.py        # LLM result summarization
│       ├── ollama_client.py      # Local Ollama integration
│       ├── anthropic_client.py   # Anthropic API fallback
│       └── grounding.py          # Evidence citation builder
│
├── api/                          # REST API gateway
│   ├── pyproject.toml
│   └── src/
│       ├── main.py               # FastAPI REST gateway
│       ├── routes/
│       │   ├── query.py          # Query endpoints
│       │   ├── alerts.py         # Alert management
│       │   ├── sources.py        # Source registration
│       │   ├── compliance.py     # Audit/compliance exports
│       │   └── health.py         # Health + metrics
│       ├── auth.py               # API key + JWT auth
│       └── models.py             # Pydantic request/response models
│
├── dashboard/                    # Web UI
│   ├── package.json
│   └── src/
│       ├── App.tsx
│       ├── components/
│       │   ├── VectorSpaceView.tsx    # 3D projection of vector space
│       │   ├── EventTimeline.tsx      # Time-axis event stream
│       │   ├── AlertFeed.tsx          # Live alert feed
│       │   ├── QueryInterface.tsx     # NL query input + results
│       │   ├── SourceHealth.tsx       # Ingestion source status
│       │   └── ComplianceReport.tsx   # SOC2 report generator
│       └── lib/
│           ├── api.ts
│           └── vectormath.ts         # Client-side query geometry
│
├── deploy/                       # Proxmox deployment
│   ├── proxmox_setup.sh          # Host preparation script
│   ├── vm_create.sh              # Create + configure the VM/CT
│   ├── install.sh                # Full service installation
│   ├── systemd/
│   │   ├── chronovector-ingestion.service
│   │   ├── chronovector-vectorstore.service
│   │   ├── chronovector-rawstore.service
│   │   ├── chronovector-alertengine.service
│   │   ├── chronovector-aiquery.service
│   │   └── chronovector-api.service
│   └── nginx/
│       └── chronovector.conf     # Reverse proxy config
│
└── tests/
    ├── integration/
    │   ├── test_ingest_pipeline.rs
    │   ├── test_vector_query.rs
    │   └── test_alert_detection.rs
    ├── load/
    │   └── event_generator.py    # Synthetic event load generator
    └── fixtures/
        ├── sample_syslog.txt
        ├── sample_windows_evtx.json
        └── sample_cef.txt
```

---

## Component 1 — Vector Dictionary Schema

### Primitive Vector Layout (68 bytes per event)

```rust
/// The universal primitive vector. Every ingested event maps to this.
/// Total: 544 bits = 68 bytes per event record.
#[repr(C, packed)]
pub struct PrimitiveVector {
    // ── TIME SPINE (primary axis) ──────────────────────────────────────────
    /// Normalized event time: (t_event_ns - BASE_EPOCH_NS) / EPOCH_RANGE_NS
    /// Range: [0.0, 1.0]. Resolution: ~1 microsecond across 10-year range.
    pub t_event: f32,           // 4 bytes — DIM 0

    /// Normalized ingest time (system clock at receipt)
    pub t_ingest: f32,          // 4 bytes — DIM 1

    /// Signed normalized clock delta: (t_ingest - t_event) / MAX_DELTA_NS
    /// Negative = source clock ahead of ingest host
    pub t_delta: f32,           // 4 bytes — DIM 2

    /// Clock anomaly score: sigma distance from source's normal delta
    /// 0.0 = normal, 1.0 = highly anomalous (possible log tampering)
    pub clock_anomaly: f32,     // 4 bytes — DIM 3

    // ── SOURCE IDENTITY ────────────────────────────────────────────────────
    /// Registered source ID (u16 enum from source registry)
    /// Normalized: source_id / MAX_SOURCES
    pub source_id: f32,         // 4 bytes — DIM 4

    // ── EVENT CLASSIFICATION ────────────────────────────────────────────────
    /// Severity: 0.0=debug, 0.2=info, 0.4=warn, 0.6=error, 0.8=critical, 1.0=fatal
    pub severity: f32,          // 4 bytes — DIM 5

    /// Event category (auth, network, file, process, system, etc.)
    /// Normalized enum from taxonomy registry
    pub event_category: f32,    // 4 bytes — DIM 6

    /// Event subcategory (login_success, login_failure, connection_new, etc.)
    pub event_subcategory: f32, // 4 bytes — DIM 7

    // ── NETWORK PRIMITIVES ─────────────────────────────────────────────────
    /// Source IP: each octet normalized octet/255.0
    pub src_ip_oct1: f32,       // 4 bytes — DIM 8
    pub src_ip_oct2: f32,       // 4 bytes — DIM 9
    pub src_ip_oct3: f32,       // 4 bytes — DIM 10
    pub src_ip_oct4: f32,       // 4 bytes — DIM 11

    /// Destination IP: each octet normalized
    pub dst_ip_oct1: f32,       // 4 bytes — DIM 12
    pub dst_ip_oct2: f32,       // 4 bytes — DIM 13
    pub dst_ip_oct3: f32,       // 4 bytes — DIM 14
    pub dst_ip_oct4: f32,       // 4 bytes — DIM 15

    /// Ports: normalized port/65535.0
    pub src_port: f32,          // 4 bytes — DIM 16
    pub dst_port: f32,          // 4 bytes — DIM 17

    /// Protocol: IANA protocol number / 255.0
    pub protocol: f32,          // 4 bytes — DIM 18

    // ── IDENTITY PRIMITIVES ────────────────────────────────────────────────
    /// User identity: murmur3_hash(username) normalized to [0.0, 1.0]
    pub user_id_hash: f32,      // 4 bytes — DIM 19

    /// Process/host hash: murmur3_hash(process_name or hostname)
    pub process_hash: f32,      // 4 bytes — DIM 20

    // ── VOLUME PRIMITIVES ──────────────────────────────────────────────────
    /// Bytes in: log2(bytes_in + 1) / log2(MAX_BYTES)
    pub bytes_in: f32,          // 4 bytes — DIM 21

    /// Bytes out: log2(bytes_out + 1) / log2(MAX_BYTES)
    pub bytes_out: f32,         // 4 bytes — DIM 22

    // ── RESULT ───────────────────────────────────────────────────────────
    /// Result/status code normalized: 0.0=success, 0.5=partial, 1.0=failure
    pub result_code: f32,       // 4 bytes — DIM 23

    // ── PAYLOAD FINGERPRINT (Locality-Sensitive Hash) ──────────────────────
    /// 4 LSH dimensions of the raw payload text
    /// Semantically similar payloads will be close in this subspace
    pub payload_lsh_0: f32,     // 4 bytes — DIM 24
    pub payload_lsh_1: f32,     // 4 bytes — DIM 25
    pub payload_lsh_2: f32,     // 4 bytes — DIM 26
    pub payload_lsh_3: f32,     // 4 bytes — DIM 27

    // ── DERIVED BEHAVIORAL DIMENSIONS (computed async) ────────────────────
    /// Distance from this user's behavioral centroid (0.0=normal, 1.0=extreme)
    pub behavioral_delta: f32,  // 4 bytes — DIM 28

    /// Proximity to known threat intelligence clusters (0.0=clean, 1.0=known bad)
    pub threat_proximity: f32,  // 4 bytes — DIM 29

    // ── GEO ───────────────────────────────────────────────────────────────
    /// Geographic region enum / MAX_REGIONS (from MaxMind GeoLite2)
    pub geo_region: f32,        // 4 bytes — DIM 30

    // ── RECONSTRUCTION POINTER ────────────────────────────────────────────
    /// record_id encoded as f32 bits (u64 packed as two f32 if needed)
    /// Points to raw log in rawstore. The ONLY link back to source data.
    pub record_id_hi: f32,      // 4 bytes — DIM 31 (high 32 bits of u64)
    pub record_id_lo: f32,      // 4 bytes — DIM 32 (low 32 bits of u64)
    // ─────────────────────────────────────────────────────────────────────
    // TOTAL: 33 × 4 bytes = 132 bytes
}

/// Constants for normalization
pub const BASE_EPOCH_NS: u64 = 1_700_000_000_000_000_000; // ~Nov 2023
pub const EPOCH_RANGE_NS: f64 = 315_360_000_000_000_000.0; // 10 years in ns
pub const MAX_DELTA_NS: f64 = 3_600_000_000_000.0;         // 1 hour max delta
pub const MAX_BYTES: f64 = 1_073_741_824.0;                 // 1GB max transfer
```

---

## Service Port Map

```
Port  5140  TCP  - Syslog TCP intake
Port  5141  UDP  - Syslog UDP intake
Port  8080  TCP  - HTTP JSON batch ingest (internal)
Port  50051 gRPC - VectorStore service (internal)
Port  50052 gRPC - RawStore service (internal)
Port  50053 gRPC - AlertEngine service (internal)
Port  8001  TCP  - AIQuery service (internal FastAPI)
Port  8000  TCP  - API Gateway (internal FastAPI)
Port  80    TCP  - Nginx (public, dashboard + API proxy)
Port  9090  TCP  - Prometheus metrics (restricted)
```

---

## Performance Targets (MVP Acceptance Criteria)

```
INGESTION:
  [ ] 5,000 events/second sustained for 60 seconds (load test)
  [ ] Zero events dropped during 10,000 eps burst (10 seconds)
  [ ] Events queryable within 5 seconds of ingest

QUERY:
  [ ] Time range query (last hour) returns in < 200ms
  [ ] Full hot tier scan (48h) returns in < 2 seconds
  [ ] Record reconstruction (100 records) in < 100ms

ALERTING:
  [ ] Brute force pattern (10 failures/60s) detected in < 15 seconds
  [ ] Alert includes at least 5 cited record IDs

AI QUERY:
  [ ] Natural language query produces valid geometric bounds
  [ ] LLM summary cites at least one record_id per factual claim
  [ ] End-to-end NL query → summary in < 60 seconds (local LLM)

STORAGE:
  [ ] 10M events stored in < 1GB compressed warm tier
  [ ] Hot tier size < 500MB for 1 hour of 5,000 eps

COMPLIANCE:
  [ ] Each raw log segment has SHA-256 hash
  [ ] Audit endpoint returns full event trail with hashes
  [ ] record_id correctly reconstructs original raw event
```
