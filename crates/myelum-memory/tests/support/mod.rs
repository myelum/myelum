//! Shared fixture for integration tests that dispatch one raw request through the app.

use engram::app::AppDispatcher;
use engram::contract::decode_and_validate_request;
use serde_json::Value;

/// Dispatches one raw request value; returns the parsed envelope and exit code.
pub fn run_json(app: &mut AppDispatcher, req_val: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&req_val).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    let res = app.dispatch(req);
    let parsed: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    (parsed, res.exit_code)
}
