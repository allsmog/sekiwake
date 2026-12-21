use std::sync::Arc;

use strands::models::Model;

/// Single reusable fake model factory for all unit and integration tests.
pub fn fake_model(turns: impl IntoIterator<Item = strands::testing::MockTurn>) -> Arc<dyn Model> {
    Arc::new(strands::testing::MockModel::from_turns(turns))
}
