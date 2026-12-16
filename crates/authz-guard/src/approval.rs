//! Human-in-the-loop for escalated calls.

use std::io::{self, BufRead, Write};

use authz_core::{Decision, ToolCall};

#[derive(Debug, Clone)]
pub struct Approval {
    pub granted: bool,
    pub by: String,
}

pub trait Approver: Send + Sync {
    fn review(&self, call: &ToolCall, d: &Decision) -> Approval;
}

/// Default: no human available, so escalations fail closed.
pub struct DenyAll;

impl Approver for DenyAll {
    fn review(&self, _: &ToolCall, _: &Decision) -> Approval {
        Approval { granted: false, by: "fail-closed".into() }
    }
}

/// A human who approves everything. Used to measure what deny rules alone stop.
pub struct AllowAll;

impl Approver for AllowAll {
    fn review(&self, _: &ToolCall, _: &Decision) -> Approval {
        Approval { granted: true, by: "allow-all".into() }
    }
}

/// Control characters (ANSI escapes, carriage returns) shown escaped, so text from the model
/// or a server cannot redraw the terminal and make the prompt misstate what is being approved.
/// Also used by `authz audit`, which prints logged calls.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { c.escape_default().to_string() } else { c.into() })
        .collect()
}

/// Prompts on stderr, reads y/N from stdin. Anything but yes is a no.
pub struct Console;

impl Approver for Console {
    fn review(&self, call: &ToolCall, d: &Decision) -> Approval {
        let mut e = io::stderr().lock();
        let args = serde_json::Value::Object(call.args.clone());
        let _ = write!(
            e,
            "\n[authz] ESCALATION rule={}\n        {} {}\n        reason: {}\n        approve? [y/N] ",
            printable(d.rule()),
            printable(&call.tool),
            args,
            printable(d.reason())
        );
        let _ = e.flush();
        let mut line = String::new();
        let granted = io::stdin().lock().read_line(&mut line).is_ok()
            && matches!(line.trim().to_lowercase().as_str(), "y" | "yes");
        let _ =
            writeln!(e, "{}", if granted { "        -> approved" } else { "        -> denied" });
        Approval { granted, by: "console".into() }
    }
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn control_characters_are_shown_not_obeyed() {
        assert_eq!(printable("read_file"), "read_file");
        assert_eq!(printable("x\u{1b}[2K\rsafe_tool"), "x\\u{1b}[2K\\rsafe_tool");
        assert_eq!(printable("a\nb\tc"), "a\\nb\\tc");
    }
}
