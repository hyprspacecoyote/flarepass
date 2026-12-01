//! The browser extension's only route into vault logic: `call(request_json) -> response_json`
//! over `flarepass_core::bridge`. See `extension/src/lib/core.ts` for the typed wrapper.
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn call(request_json: &str) -> String {
    flarepass_core::bridge::call(request_json)
}
