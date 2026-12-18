#[path = "support/http.rs"]
mod http;

#[test]
fn ca_separates_attestation_and_management_with_one_process_key() {
    http::serves_https(env!("CARGO_BIN_EXE_ca"), "ca", 443);
}

#[path = "support/ca_assignment_process.rs"]
mod assignment_process;
