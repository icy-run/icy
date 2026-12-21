//! Compile-fail tests proving at the Rust type level that [`TrustedPromptInput`]
//! CANNOT be constructed from [`UntrustedObservation`] and that [`UntrustedObservation`]
//! CANNOT be passed to [`IntentCompiler`].

#[test]
fn type_level_control_plane_isolation_compile_fail() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/*.rs");
}
