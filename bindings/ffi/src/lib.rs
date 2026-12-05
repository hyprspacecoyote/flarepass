//! Swift's only route into vault logic: `call(requestJson) -> responseJson` over
//! `flarepass_core::bridge`. See `ios/Shared/Core.swift` for the typed wrapper.
uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn call(request_json: String) -> String {
    flarepass_core::bridge::call(&request_json)
}
