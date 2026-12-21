use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use icy_types::schema::{all_schemas, render_schema_json};

#[test]
fn exported_schema_snapshots_match_byte_for_byte() {
    let schemas_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("schemas");

    let schemas = all_schemas();
    let mut expected_files = BTreeSet::new();

    for (name, schema) in &schemas {
        let filename = format!("{name}.schema.json");
        let path = schemas_dir.join(&filename);
        let expected = render_schema_json(schema).expect("schema rendering must succeed");
        let actual = fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "missing schema snapshot {} ({err}); run `cargo run -p icy-types --bin export-schemas`",
                path.display()
            )
        });
        assert_eq!(
            actual, expected,
            "schema snapshot mismatch for {filename}; regenerate with `cargo run -p icy-types --bin export-schemas`"
        );
        expected_files.insert(filename);
    }

    let mut actual_files = BTreeSet::new();
    for entry in fs::read_dir(&schemas_dir).expect("schemas directory must exist") {
        let entry = entry.expect("readable directory entry");
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.ends_with(".schema.json") {
            actual_files.insert(file_name);
        }
    }

    assert_eq!(
        actual_files,
        expected_files,
        "stale or unexpected .schema.json files found in {}",
        schemas_dir.display()
    );
}
