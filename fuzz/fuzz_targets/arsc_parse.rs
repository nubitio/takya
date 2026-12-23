#![no_main]

use libfuzzer_sys::fuzz_target;
use takya_res::{parse_arsc, write_arsc};

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    if let Ok(table) = parse_arsc(data) {
        let _ = write_arsc(&table);
    }
});
