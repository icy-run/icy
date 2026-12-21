#![no_main]

use libfuzzer_sys::fuzz_target;

// Fuzz the Ring-0 strict JSON parser: it must reject duplicate keys, trailing
// data, and malformed input without panicking, and canonicalization must hold
// for every accepted document.
fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        if let Ok(value) = icy_canon::parse_strict_unique_json(input) {
            let _ = icy_canon::canonical_json_bytes(&value);
        }
    }
});
