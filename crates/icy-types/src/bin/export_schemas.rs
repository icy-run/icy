#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;

use icy_types::schema::{all_schemas, render_schema_json};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = match env::args_os().nth(1) {
        Some(arg) => PathBuf::from(arg),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("schemas"),
    };

    fs::create_dir_all(&out_dir)?;

    let schemas = all_schemas();
    for (name, schema) in &schemas {
        let path = out_dir.join(format!("{name}.schema.json"));
        let json = render_schema_json(schema)?;
        fs::write(&path, json)?;
        println!("wrote {}", path.display());
    }

    Ok(())
}
