use std::collections::BTreeMap;

pub struct RecordIndex {
    index: BTreeMap<u64, (u32, u32)>,
}

impl RecordIndex {
    pub fn new() -> Self {
        Self {
            index: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, record_id: u64, segment: u32, offset: u32) {
        self.index.insert(record_id, (segment, offset));
    }

    pub fn lookup(&self, record_id: u64) -> Option<(u32, u32)> {
        self.index.get(&record_id).copied()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let data = serde_json::to_vec(&self.index).unwrap();
        std::fs::write(path, data)
    }

    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        let data = std::fs::read(path)?;
        let index = serde_json::from_slice(&data).unwrap();
        Ok(Self { index })
    }
}

impl Default for RecordIndex {
    fn default() -> Self {
        Self::new()
    }
}
