use crate::partition::{Partition, Tier};
use std::path::PathBuf;
use std::collections::HashMap;

pub struct TierManager {
    hot_partitions: HashMap<u64, Partition>,
    warm_partitions: HashMap<u64, Partition>,
    cold_partitions: HashMap<u64, Partition>,
    data_path: PathBuf,
}

impl TierManager {
    pub fn new(data_path: PathBuf) -> Self {
        Self {
            hot_partitions: HashMap::new(),
            warm_partitions: HashMap::new(),
            cold_partitions: HashMap::new(),
            data_path,
        }
    }

    pub fn get_or_create_partition(&mut self, timestamp: u64) -> &mut Partition {
        let hour = timestamp / (3600 * 1_000_000_000);

        if !self.hot_partitions.contains_key(&hour) {
            let path = self.data_path.join("hot").join(format!("{}.vec", hour));
            let partition = Partition::new(path, hour * 3600 * 1_000_000_000, (hour + 1) * 3600 * 1_000_000_000, 10_000_000);
            self.hot_partitions.insert(hour, partition);
        }

        self.hot_partitions.get_mut(&hour).unwrap()
    }

    pub fn promote_to_warm(&mut self, hour: u64) {
        if let Some(partition) = self.hot_partitions.remove(&hour) {
            let mut p = partition;
            p.tier = Tier::Warm;
            self.warm_partitions.insert(hour, p);
        }
    }

    pub fn promote_to_cold(&mut self, hour: u64) {
        if let Some(partition) = self.warm_partitions.remove(&hour) {
            let mut p = partition;
            p.tier = Tier::Cold;
            self.cold_partitions.insert(hour, p);
        }
    }
}
