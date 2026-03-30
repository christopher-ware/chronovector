use cv_schema::{PrimitiveVector, QueryBounds};

pub struct QueryEngine;

impl QueryEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn execute(&self, bounds: &QueryBounds) -> Vec<u64> {
        Vec::new()
    }
}

impl Default for QueryEngine {
    fn default() -> Self {
        Self::new()
    }
}
