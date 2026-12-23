#![no_main]

use libfuzzer_sys::fuzz_target;
use takya_dex::{parse_container, verify_container, write_container};

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    if let Ok(files) = parse_container(data) {
        let _ = verify_container(data);
        if let Ok(written) = write_container(&files) {
            let _ = parse_container(&written);
            let _ = verify_container(&written);
        }
    }
});
