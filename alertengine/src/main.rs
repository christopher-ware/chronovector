mod rules;
mod evaluator;
mod actions;

use anyhow::Result;
use tracing::info;

const ALERTENGINE_PORT: u16 = 50053;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("alertengine=debug,info")
        .init();

    info!("Starting ChronoVector alertengine service");
    info!("gRPC listener on port {}", ALERTENGINE_PORT);

    tokio::signal::ctrl_c().await?;
    info!("Shutting down alertengine");

    Ok(())
}

pub use rules::{AlertRule, RuleLoader};
pub use evaluator::AlertEvaluator;
pub use actions::{AlertAction, ActionExecutor};
