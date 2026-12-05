//! NDJSON front end over `flarepass_core::bridge::call` for the differential oracle:
//! one JSON request per stdin line, one JSON response per stdout line.
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let _ = writeln!(out, "{}", flarepass_core::bridge::call(line));
        let _ = out.flush();
    }
}
