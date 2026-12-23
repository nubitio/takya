#![no_main]

use libfuzzer_sys::fuzz_target;
use takya_res::roundtrip_pb;

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    let _ = roundtrip_pb(data);
});
