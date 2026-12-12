//! Help is an answer, not an error; an unknown command says so.

use std::process::Command;

fn authz(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_authz")).args(args).output().unwrap()
}

#[test]
fn help_prints_usage_to_stdout_and_succeeds() {
    for flag in ["--help", "-h", "help"] {
        let out = authz(&[flag]);
        assert!(out.status.success(), "{flag}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("authz proxy --policy"), "{flag}");
    }
}

#[test]
fn unknown_command_is_named_and_fails() {
    let out = authz(&["proxi"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command `proxi`"));
}

#[test]
fn repin_without_pin_is_refused() {
    let out = authz(&["proxy", "--policy", "unused.yaml", "--repin", "--", "true"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--repin needs --pin"));
}
