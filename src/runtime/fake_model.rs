use std::sync::Arc;

use strands::testing::{MockModel, MockTurn};

/// Single reusable fake model factory for all unit and integration tests.
/// Returns the concrete model so a test can also inspect the requests it received.
pub fn fake_model(turns: impl IntoIterator<Item = MockTurn>) -> Arc<MockModel> {
    Arc::new(MockModel::from_turns(turns))
}
