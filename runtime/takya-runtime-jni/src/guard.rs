//! Keeps a panic of this library inside it.
//!
//! The library runs inside the app that embeds it. A panic that unwinds to an
//! `extern "system"` function aborts the process, so a defect here, or a vault that was
//! tampered with in a way a bounds check missed, would take the host app down with a native
//! crash and no Java stack. The entries that decode data (strings, assets, class payloads,
//! the VM) already report an error as a Java exception: a panic becomes that error.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// Run `body` and turn a panic into the error of the call.
pub(crate) fn no_panic<T, E: From<String>>(
    what: &str,
    body: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => result,
        Err(_) => Err(E::from(format!("Takya native runtime failed in {what}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_the_error_of_the_call() {
        let values: Vec<u8> = Vec::new();
        let result: Result<u8, String> = no_panic("the test", || Ok(values[3]));
        assert_eq!(
            result,
            Err("Takya native runtime failed in the test".to_string())
        );
    }

    #[test]
    fn results_pass_through() {
        assert_eq!(no_panic::<_, String>("ok", || Ok(7)), Ok(7));
        assert_eq!(
            no_panic::<u8, String>("err", || Err("own error".into())),
            Err("own error".to_string())
        );
    }
}
