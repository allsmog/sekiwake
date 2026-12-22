use std::sync::Arc;

use strands::models::Model;

/// Single reusable fake model factory for all unit and integration tests.
pub fn fake_model(turns: impl IntoIterator<Item = strands::testing::MockTurn>) -> Arc<dyn Model> {
    Arc::new(strands::testing::MockModel::from_turns(turns))
}

/// The same fake model, plus a handle for reading back the prompts it was sent.
pub fn fake_model_with_log(
    turns: impl IntoIterator<Item = strands::testing::MockTurn>,
) -> (Arc<dyn Model>, strands::testing::MockModel) {
    let model = strands::testing::MockModel::from_turns(turns);
    (Arc::new(model.clone()), model)
}
