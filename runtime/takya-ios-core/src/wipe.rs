//! Explicit wipe of sensitive buffers after vault operations.

use std::sync::atomic::{Ordering, compiler_fence};

/// Overwrite `buf` with zeros and keep the stores from being optimized away.
pub fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite a fixed 32-byte key.
pub fn wipe_key(key: &mut [u8; 32]) {
    wipe_bytes(key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_clears_the_buffer() {
        let mut buf = [0x5au8; 16];
        wipe_bytes(&mut buf);
        assert_eq!(buf, [0u8; 16]);
    }
}
