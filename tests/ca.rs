#[path = "support/http.rs"]
mod http;

#[test]
fn https_loop_uses_the_process_key_without_client_authentication() {
    http::serves_https(env!("CARGO_BIN_EXE_ca"), "ca", 443);
}

#[path = "support/ca_assignment_process.rs"]
mod assignment_process;
