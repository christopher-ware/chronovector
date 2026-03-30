use serde::{Deserialize, Serialize};

pub const BASE_EPOCH_NS: u64 = 1_700_000_000_000_000_000;
pub const EPOCH_RANGE_NS: f64 = 315_360_000_000_000_000.0;
pub const MAX_DELTA_NS: f64 = 3_600_000_000_000.0;
pub const MAX_BYTES: f64 = 1_073_741_824.0;
pub const MAX_SOURCES: u16 = 65535;
pub const NUM_DIMENSIONS: usize = 33;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PrimitiveVector {
    pub t_event: f32,
    pub t_ingest: f32,
    pub t_delta: f32,
    pub clock_anomaly: f32,
    pub source_id: f32,
    pub severity: f32,
    pub event_category: f32,
    pub event_subcategory: f32,
    pub src_ip_oct1: f32,
    pub src_ip_oct2: f32,
    pub src_ip_oct3: f32,
    pub src_ip_oct4: f32,
    pub dst_ip_oct1: f32,
    pub dst_ip_oct2: f32,
    pub dst_ip_oct3: f32,
    pub dst_ip_oct4: f32,
    pub src_port: f32,
    pub dst_port: f32,
    pub protocol: f32,
    pub user_id_hash: f32,
    pub process_hash: f32,
    pub bytes_in: f32,
    pub bytes_out: f32,
    pub result_code: f32,
    pub payload_lsh_0: f32,
    pub payload_lsh_1: f32,
    pub payload_lsh_2: f32,
    pub payload_lsh_3: f32,
    pub behavioral_delta: f32,
    pub threat_proximity: f32,
    pub geo_region: f32,
    pub record_id_hi: f32,
    pub record_id_lo: f32,
}

impl PrimitiveVector {
    pub fn new() -> Self {
        unsafe { std::mem::zeroed() }
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                self as *const _ as *const u8,
                std::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<&Self> {
        if bytes.len() != std::mem::size_of::<PrimitiveVector>() {
            return None;
        }
        unsafe {
            Some(&*(bytes.as_ptr() as *const PrimitiveVector))
        }
    }

    pub fn set_record_id(&mut self, id: u64) {
        self.record_id_hi = (id >> 32) as f32;
        self.record_id_lo = (id & 0xFFFFFFFF) as f32;
    }

    pub fn get_record_id(&self) -> u64 {
        let hi = self.record_id_hi.to_bits() as u64;
        let lo = self.record_id_lo.to_bits() as u64;
        (hi << 32) | lo
    }
}

impl Default for PrimitiveVector {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct QueryBounds {
    pub dims: Vec<Option<(f32, f32)>>,
}

impl QueryBounds {
    pub fn new() -> Self {
        Self { dims: vec![None; NUM_DIMENSIONS] }
    }

    pub fn set_time_range(&mut self, t_start_ns: u64, t_end_ns: u64) {
        if self.dims.len() > 0 {
            self.dims[0] = Some((
                normalize_time(t_start_ns),
                normalize_time(t_end_ns),
            ));
        }
    }

    pub fn set_severity_min(&mut self, min: f32) {
        if self.dims.len() > 5 {
            self.dims[5] = Some((min, 1.0));
        }
    }

    pub fn set_ip_range(&mut self, oct1: u8, oct2: Option<u8>, oct3: Option<u8>, oct4: Option<u8>) {
        if self.dims.len() > 11 {
            self.dims[8] = Some((oct1 as f32 / 255.0, oct1 as f32 / 255.0));
            if let Some(o) = oct2 {
                self.dims[9] = Some((o as f32 / 255.0, o as f32 / 255.0));
            }
            if let Some(o) = oct3 {
                self.dims[10] = Some((o as f32 / 255.0, o as f32 / 255.0));
            }
            if let Some(o) = oct4 {
                self.dims[11] = Some((o as f32 / 255.0, o as f32 / 255.0));
            }
        }
    }

    pub fn set_result_range(&mut self, min: f32, max: f32) {
        if self.dims.len() > 23 {
            self.dims[23] = Some((min, max));
        }
    }

    pub fn set_category_range(&mut self, min: f32, max: f32) {
        if self.dims.len() > 6 {
            self.dims[6] = Some((min, max));
        }
    }
}

impl Default for QueryBounds {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalize_time(t_ns: u64) -> f32 {
    let offset = t_ns.saturating_sub(BASE_EPOCH_NS);
    (offset as f64 / EPOCH_RANGE_NS).min(1.0) as f32
}

pub fn normalize_delta(delta_ns: i64) -> f32 {
    let clamped = delta_ns.clamp(-(MAX_DELTA_NS as i64), MAX_DELTA_NS as i64);
    (clamped as f64 / MAX_DELTA_NS / 2.0 + 0.5) as f32
}

pub fn normalize_port(port: u16) -> f32 {
    port as f32 / 65535.0
}

pub fn normalize_ip_octet(octet: u8) -> f32 {
    octet as f32 / 255.0
}
