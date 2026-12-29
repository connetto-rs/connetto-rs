//! The shared SQL capability proofs on the native backend.

#[path = "../shared/sql_capabilities.rs"]
mod cases;

#[test]
fn math_functions_answer() {
    cases::math_functions_answer();
}

#[test]
fn soundex_matches_words_that_sound_alike() {
    cases::soundex_matches_words_that_sound_alike();
}

#[test]
fn fts3_and_fts4_take_the_enhanced_query_syntax() {
    cases::fts3_and_fts4_take_the_enhanced_query_syntax();
}

#[test]
fn analyze_samples_the_index() {
    cases::analyze_samples_the_index();
}

#[test]
fn sqlite_offset_locates_a_record() {
    cases::sqlite_offset_locates_a_record();
}

#[test]
fn bytecode_and_tables_used_describe_a_statement() {
    cases::bytecode_and_tables_used_describe_a_statement();
}

#[test]
fn sqlite_dbpage_reads_the_first_page() {
    cases::sqlite_dbpage_reads_the_first_page();
}

#[test]
fn sqlite_stmt_lists_the_running_statement() {
    cases::sqlite_stmt_lists_the_running_statement();
}

#[test]
fn explain_takes_an_unknown_function() {
    cases::explain_takes_an_unknown_function();
}
