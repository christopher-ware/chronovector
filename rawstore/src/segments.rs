use std::fs::{File, OpenOptions};
use std::io::{Write, Seek, SeekFrom};
use sha2::{Sha256, Digest};

const SEGMENT_MAGIC: &[u8; 4] = b"CVRS";
const SEGMENT_VERSION: u32 = 1;
const SEGMENT_SIZE: usize = 256 * 1024 * 1024;

pub struct SegmentManager {
    segments_path: std::path::PathBuf,
    current_segment: u32,
    current_offset: u32,
    current_file: Option<File>,
}

impl SegmentManager {
    pub fn new(segments_path: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&segments_path).ok();
        Self {
            segments_path,
            current_segment: 0,
            current_offset: 0,
            current_file: None,
        }
    }

    pub fn append(&mut self, data: &[u8]) -> std::result::Result<u64, std::io::Error> {
        if self.current_offset + 4 + data.len() as u32 > SEGMENT_SIZE as u32 {
            self.rotate_segment()?;
        }

        if self.current_file.is_none() {
            self.rotate_segment()?;
        }

        let file = self.current_file.as_mut().unwrap();

        let len_bytes = (data.len() as u32).to_le_bytes();
        file.write_all(&len_bytes)?;
        file.write_all(data)?;

        let record_id = ((self.current_segment as u64) << 32) | (self.current_offset as u64);
        self.current_offset += 4 + data.len() as u32;

        Ok(record_id)
    }

    fn rotate_segment(&mut self) -> std::result::Result<(), std::io::Error> {
        if let Some(mut file) = self.current_file.take() {
            file.flush()?;
        }

        self.current_segment += 1;
        self.current_offset = 0;

        let path = self.segments_path.join(format!("segment_{:08x}.raw", self.current_segment));

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;

        file.write_all(SEGMENT_MAGIC)?;
        file.write_all(&SEGMENT_VERSION.to_le_bytes())?;
        file.write_all(&self.current_segment.to_le_bytes())?;

        self.current_file = Some(file);

        Ok(())
    }
}
