use sha2::{Sha256, Digest};

pub fn compute_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&result);
    arr
}

pub fn verify_hash(data: &[u8], expected: &[u8; 32]) -> bool {
    compute_hash(data) == *expected
}
