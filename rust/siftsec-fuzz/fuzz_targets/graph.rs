#![no_main]
// SPDX-License-Identifier: Apache-2.0
use libfuzzer_sys::fuzz_target;
use _core::graph::evaluate_payload_json;

fuzz_target!(|data: &[u8]| {
    // Bound input size; lossy UTF-8 keeps arbitrary bytes on the pure path.
    let end = data.len().min(64 * 1024);
    let text = String::from_utf8_lossy(&data[..end]);
    let _ = evaluate_payload_json(&text);
});
