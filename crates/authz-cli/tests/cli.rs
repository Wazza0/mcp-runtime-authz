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

// A dangling symlink passes an exists() check; the write must still refuse to follow it.
#[cfg(unix)]
#[test]
fn init_out_never_follows_a_symlink() {
    let dir = std::env::temp_dir().join(format!("authz-init-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (link, target) = (dir.join("policy.yaml"), dir.join("elsewhere.yaml"));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let bin = env!("CARGO_BIN_EXE_authz");
    let out = authz(&["init", "--out", link.to_str().unwrap(), "--", bin, "serve-tools"]);
    assert!(!out.status.success());
    assert!(!target.exists(), "followed the symlink and wrote {}", target.display());
    std::fs::remove_dir_all(&dir).unwrap();
}
