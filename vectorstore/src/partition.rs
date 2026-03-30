use cv_schema::{PrimitiveVector, QueryBounds, NUM_DIMENSIONS};
use memmap2::MmapMut;
use std::path::PathBuf;

pub struct Partition {
    pub time_start: u64,
    pub time_end: u64,
    pub tier: Tier,
    mmap: Option<MmapMut>,
    count: usize,
    capacity: usize,
    time_index: Vec<(f32, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tier {
    Hot,
    Warm,
    Cold,
}

impl Partition {
    pub fn new(path: PathBuf, time_start: u64, time_end: u64, capacity: usize) -> Self {
        let file_size = capacity * std::mem::size_of::<PrimitiveVector>();

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("Failed to create partition file");

        file.set_len(file_size as u64).expect("Failed to set file size");

        let mmap = unsafe {
            MmapMut::map_mut(&file).expect("Failed to memory map partition")
        };

        Self {
            time_start,
            time_end,
            tier: Tier::Hot,
            mmap: Some(mmap),
            count: 0,
            capacity,
            time_index: Vec::new(),
        }
    }

    pub fn insert(&mut self, vec: &PrimitiveVector) -> Option<u64> {
        if self.count >= self.capacity {
            return None;
        }

        let offset = self.count * std::mem::size_of::<PrimitiveVector>();

        if let Some(ref mut mmap) = self.mmap {
            let ptr = unsafe {
                mmap.as_mut_ptr().add(offset) as *mut PrimitiveVector
            };
            unsafe {
                std::ptr::write(ptr, *vec);
            }
            self.count += 1;

            if self.count % 4096 == 0 {
                self.time_index.push((vec.t_event, offset));
            }

            Some((self.time_start << 32) | (offset as u64))
        } else {
            None
        }
    }

    pub fn query(&self, bounds: &QueryBounds) -> Vec<u64> {
        let mut results = Vec::new();

        if let Some(ref mmap) = self.mmap {
            let vectors = unsafe {
                std::slice::from_raw_parts(
                    mmap.as_ptr() as *const PrimitiveVector,
                    self.count,
                )
            };

            for (i, vec) in vectors.iter().enumerate() {
                if self.matches_bounds(vec, bounds) {
                    let record_id = (self.time_start << 32) | ((i * std::mem::size_of::<PrimitiveVector>()) as u64);
                    results.push(record_id);
                }
            }
        }

        results
    }

    fn matches_bounds(&self, vec: &PrimitiveVector, bounds: &QueryBounds) -> bool {
        for (dim_idx, range) in bounds.dims.iter().enumerate() {
            if let Some((min, max)) = range {
                let value = self.get_dimension(vec, dim_idx);
                if value < *min || value > *max {
                    return false;
                }
            }
        }
        true
    }

    fn get_dimension(&self, vec: &PrimitiveVector, dim: usize) -> f32 {
        let slice = unsafe {
            std::slice::from_raw_parts(
                vec as *const PrimitiveVector as *const f32,
                NUM_DIMENSIONS,
            )
        };
        slice[dim]
    }
}

use anyhow;
