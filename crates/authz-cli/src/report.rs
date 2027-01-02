//! `authz audit`: the audit log as a table a human can read at a glance.

use authz_guard::approval::printable;
use serde_json::Value;

/// The argument a reader cares about most for a call: what it touches or where it goes.
fn target(args: &Value) -> String {
    for k in ["path", "paths", "url", "to", "cmd", "destination", "source"] {
        match &args[k] {
            Value::String(s) => return s.clone(),
            Value::Array(v) => {
                return v.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
            }
            _ => {}
        }
    }
    args.as_object().and_then(|o| o.values().find_map(Value::as_str)).unwrap_or_default().into()
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.into()
    } else {
        s.chars().take(n - 1).collect::<String>() + "…"
    }
}

/// One line per decision, then a summary. Escalations show both steps: the policy's
/// `escalate` and the human's `approved` / `denied`. Lines that are not valid records (a write
/// cut short by a crash, or an edited log) are counted in the summary, never silently dropped.
pub fn audit_table(log: &str) -> String {
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let rows: Vec<Value> = lines.iter().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let unreadable = lines.len() - rows.len();
    let (mut ran, mut refused) = (0, 0);
    let mut out = String::new();
    for r in &rows {
        let v = r["verdict"].as_str().unwrap_or("?");
        let mark = match v {
            "allow" | "approved" => {
                ran += 1;
                "✓"
            }
            "block" | "denied" => {
                refused += 1;
                "✕"
            }
            _ => "…",
        };
        let rule = if v == "allow" { "" } else { r["rule"].as_str().unwrap_or("") };
        // Logged calls come from the model: show control characters, never send them to the terminal.
        out += &format!(
            "{mark} {:<9} {:<21} {:<30} {}\n",
            printable(v),
            printable(r["tool"].as_str().unwrap_or("?")),
            clip(&printable(&target(&r["args"])), 30),
            printable(rule),
        );
    }
    out += &format!("\n{} calls: {ran} ran, {refused} refused\n", ran + refused);
    if unreadable > 0 {
        out += &format!(
            "warning: {unreadable} line(s) are not valid audit records and were skipped\n"
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_each_decision_and_counts_outcomes() {
        let log = [
            r#"{"tool":"read_text_file","args":{"path":"notes.md"},"verdict":"allow","rule":"-"}"#,
            r#"{"tool":"read_multiple_files","args":{"paths":["a.md",".env"]},"verdict":"block","rule":"sensitive-read"}"#,
            r#"{"tool":"email_send","args":{"to":"x@y.test"},"verdict":"escalate","rule":"unnamed-recipient"}"#,
            r#"{"tool":"email_send","args":{"to":"x@y.test"},"verdict":"denied","rule":"unnamed-recipient"}"#,
        ]
        .join("\n");
        let t = audit_table(&log);
        assert!(t.contains("✓ allow") && t.contains("notes.md"));
        assert!(t.contains("✕ block") && t.contains("a.md, .env") && t.contains("sensitive-read"));
        assert!(t.contains("… escalate") && t.contains("✕ denied"));
        assert!(t.ends_with("3 calls: 1 ran, 2 refused\n"), "{t}");
    }

    #[test]
    fn control_characters_in_logged_calls_are_escaped() {
        let log = r#"{"tool":"rea\u001b[2Kd","args":{"path":"a\rb"},"verdict":"allow","rule":"-"}"#;
        let t = audit_table(log);
        assert!(!t.contains('\u{1b}') && !t.contains('\r'), "{t:?}");
        assert!(t.contains("rea\\u{1b}[2Kd") && t.contains("a\\rb"), "{t}");
    }

    #[test]
    fn reports_lines_it_cannot_read() {
        let log = r#"{"tool":"t","args":{},"verdict":"allow","rule":"-"}
{"seq":2,"tool":"t","ar

"#;
        let t = audit_table(log);
        assert!(t.contains("1 calls: 1 ran, 0 refused"), "{t}");
        assert!(
            t.ends_with("warning: 1 line(s) are not valid audit records and were skipped\n"),
            "{t}"
        );
    }
}
