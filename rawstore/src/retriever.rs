use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct RecordRetriever {
    segments_path: std::path::PathBuf,
}

impl RecordRetriever {
    pub fn new(segments_path: std::path::PathBuf) -> Self {
        Self { segments_path }
    }

    pub fn retrieve(&self, record_id: u64) -> Option<Vec<u8>> {
        let segment = (record_id >> 32) as u32;
        let offset = (record_id & 0xFFFFFFFF) as u64;

        let path = self.segments_path.join(format!("segment_{:08x}.raw", segment));

        let mut file = File::open(path.as_path()).ok()?;

        file.seek(SeekFrom::Start(offset)).ok()?;

        let mut len_buf = [0u8; 4];
        if file.read_exact(&mut len_buf).is_err() {
            return None;
        }

        let len = u32::from_le_bytes(len_buf) as usize;
        let mut data = vec![0u8; len];
        file.read_exact(&mut data).ok()?;

        Some(data)
    }
}
