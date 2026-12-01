//! cargo +nightly fuzz run autofill -- -runs=10000000
//! Any violation of the autofill invariant (flarepass_core::spec) aborts with the case.
#![no_main]
use flarepass_core::spec::{Choices, case, check_item, host_pool};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let pool = host_pool();
    let (item, target, never_fill) = case(&mut Choices::new(data), pool);
    if let Some(violation) = check_item(&item, &target, &never_fill) {
        panic!("{violation}\n  rules: {:?} {:?}\n  page: {target}\n  never_fill: {never_fill:?}", item.uris, item.domains);
    }
});
