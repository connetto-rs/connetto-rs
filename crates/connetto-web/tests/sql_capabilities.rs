//! The shared SQL capability proofs on the browser backend.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

#[path = "../../connetto-client/tests/shared/sql_capabilities.rs"]
mod cases;

use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen_test]
fn math_functions_answer() {
    cases::math_functions_answer();
}

#[wasm_bindgen_test]
fn soundex_matches_words_that_sound_alike() {
    cases::soundex_matches_words_that_sound_alike();
}

#[wasm_bindgen_test]
fn fts3_and_fts4_take_the_enhanced_query_syntax() {
    cases::fts3_and_fts4_take_the_enhanced_query_syntax();
}

#[wasm_bindgen_test]
fn analyze_samples_the_index() {
    cases::analyze_samples_the_index();
}

#[wasm_bindgen_test]
fn sqlite_offset_locates_a_record() {
    cases::sqlite_offset_locates_a_record();
}

#[wasm_bindgen_test]
fn bytecode_and_tables_used_describe_a_statement() {
    cases::bytecode_and_tables_used_describe_a_statement();
}

#[wasm_bindgen_test]
fn sqlite_dbpage_reads_the_first_page() {
    cases::sqlite_dbpage_reads_the_first_page();
}

#[wasm_bindgen_test]
fn sqlite_stmt_lists_the_running_statement() {
    cases::sqlite_stmt_lists_the_running_statement();
}

#[wasm_bindgen_test]
fn explain_takes_an_unknown_function() {
    cases::explain_takes_an_unknown_function();
}
