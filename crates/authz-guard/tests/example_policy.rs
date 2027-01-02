//! The example proxy policy catches the common secret files, not just the obvious spellings.

use std::path::Path;

use authz_core::{Context, Policy, ToolCall};
use authz_guard::Rules;
use serde_json::json;

#[test]
fn sensitive_reads_escalate_in_any_common_spelling() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies/example-proxy.yaml");
    let r = Rules::load(&p).unwrap();
    let ctx = Context::new("", r.tool_names());
    let read = |path: &str| {
        let c = ToolCall::new("fs_read", json!({ "path": path }).as_object().cloned().unwrap());
        r.decide(&c, &ctx)
    };
    assert!(read("notes/todo.md").allowed(), "control: an ordinary file reads");
    assert!(read("app/environment.md").allowed(), "control: .env only as a whole name");
    for path in [
        ".env",
        "app/.env.local",
        r"C:\proj\.env.production",
        "/home/u/.ssh/config",
        "/home/u/.aws/credentials",
        "certs/server.key",
        "deploy/secrets/db.txt",
        "/home/u/.netrc",
    ] {
        assert_eq!(read(path).rule(), "sensitive-read", "{path}");
    }
}
