//! Embeds the locked connetto-schema documents, so a harness binary runs on a
//! machine without the checkout it was built from.

use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let documents = [
        ("core_roles.sql", connetto_schema_source::bootstrap()),
        ("core_slices.sql", connetto_schema_source::slices()),
        ("layer_roles.sql", connetto_schema_source::layer_bootstrap()),
        ("layer_slices.sql", connetto_schema_source::layer_slices()),
        ("layer_install.sql", connetto_schema_source::layer_install()),
    ];
    for (name, document) in documents {
        let document =
            document.unwrap_or_else(|err| panic!("reading connetto-schema's {name}: {err}"));
        std::fs::write(out.join(name), document)
            .unwrap_or_else(|err| panic!("writing {name}: {err}"));
    }
    println!("cargo:rerun-if-changed=build.rs");
}
