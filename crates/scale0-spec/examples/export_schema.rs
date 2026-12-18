// SPDX-License-Identifier: Apache-2.0
//! Prints the JSON Schema of `scale0.toml`. Used to regenerate `schemas/scale0.schema.json`:
//! `cargo run -q -p scale0-spec --example export_schema > schemas/scale0.schema.json`

#![allow(clippy::print_stdout)]

fn main() {
    let rendered = serde_json::to_string_pretty(&scale0_spec::json_schema()).unwrap_or_default();
    println!("{rendered}");
}
