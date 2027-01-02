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
    ];
    for (name, document) in documents {
        let document =
            document.unwrap_or_else(|err| panic!("reading connetto-schema's {name}: {err}"));
        std::fs::write(out.join(name), document)
            .unwrap_or_else(|err| panic!("writing {name}: {err}"));
    }
    let privileged = connetto_schema_source::root().join("layers/connetto/privileged");
    let embedded = out.join("privileged");
    std::fs::create_dir_all(&embedded).expect("creating the privileged script directory");
    for script in ["install.sql", "add-major.sql", "drop-major.sql"] {
        std::fs::copy(privileged.join(script), embedded.join(script))
            .unwrap_or_else(|err| panic!("copying privileged/{script}: {err}"));
    }
    let roots = connetto_schema_source::root();
    for (name, document) in [
        ("recipes.sql", "roots/fixture/up.sql"),
        ("recipes_generated.sql", "roots/fixture/generated.sql"),
        (
            "recipes_generated_server_only.sql",
            "roots/fixture/generated_server_only.sql",
        ),
        ("schema_test_functions.sql", "tests/fixture.sql"),
    ] {
        std::fs::copy(roots.join(document), out.join(name))
            .unwrap_or_else(|err| panic!("copying {document}: {err}"));
    }
    println!("cargo:rerun-if-changed=build.rs");
}
