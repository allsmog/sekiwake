use std::sync::Arc;

use strands::models::Model;
use strands::testing::{MockModel, MockTurn};

/// Single reusable fake model factory for all unit and integration tests.
/// Returns the concrete model so a test can also inspect the requests it received.
pub fn fake_model(turns: impl IntoIterator<Item = MockTurn>) -> Arc<MockModel> {
    Arc::new(MockModel::from_turns(turns))
}

/// The same fake model, plus a handle for reading back the prompts it was sent.
pub fn fake_model_with_log(
    turns: impl IntoIterator<Item = MockTurn>,
) -> (Arc<dyn Model>, MockModel) {
    let model = MockModel::from_turns(turns);
    (Arc::new(model.clone()), model)
}
