//! What the user sees.

use crate::model::{Level, Section};
use anstyle::{AnsiColor, Style};
use serde_json::{Value, json};
use std::fmt::Write;

const RED: Style = AnsiColor::Red.on_default().bold();
const YELLOW: Style = AnsiColor::Yellow.on_default().bold();
const GREEN: Style = AnsiColor::Green.on_default();
const CYAN: Style = AnsiColor::Cyan.on_default().bold();
const DIM: Style = Style::new().dimmed();
const BOLD: Style = Style::new().bold();

/// Text from servers cannot move the cursor or hide lines.
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

fn mark(level: Level) -> (Style, &'static str) {
    match level {
        Level::Good => (GREEN, "✓"),
        Level::Info => (DIM, "·"),
        Level::Warn => (YELLOW, "!"),
        Level::Bad => (RED, "✗"),
    }
}

pub fn text(target: &str, sections: &[Section], verbose: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{BOLD}{}{BOLD:#}", clean(target));
    for s in sections {
        let _ = writeln!(out, "\n{CYAN}{}{CYAN:#}", s.title);
        if let Some(why) = &s.error {
            let _ = writeln!(out, "  {DIM}could not check: {}{DIM:#}", clean(why));
            continue;
        }
        let width = s
            .facts
            .iter()
            .map(|(n, _)| n.chars().count())
            .max()
            .unwrap_or(0)
            .min(16);
        for (name, value) in &s.facts {
            let _ = writeln!(
                out,
                "  {DIM}{:<width$}{DIM:#}  {}",
                clean(name),
                clean(value)
            );
        }
        for f in &s.findings {
            if f.level == Level::Info && !verbose {
                continue;
            }
            let (style, symbol) = mark(f.level);
            let _ = writeln!(out, "  {style}{symbol}{style:#} {}", clean(&f.text));
        }
    }
    let count = |level| {
        sections
            .iter()
            .flat_map(|s| &s.findings)
            .filter(|f| f.level == level)
            .count()
    };
    let (bad, warn, info) = (count(Level::Bad), count(Level::Warn), count(Level::Info));
    let mut parts = Vec::new();
    if bad > 0 {
        parts.push(format!(
            "{RED}{bad} problem{}{RED:#}",
            if bad == 1 { "" } else { "s" }
        ));
    }
    if warn > 0 {
        parts.push(format!(
            "{YELLOW}{warn} warning{}{YELLOW:#}",
            if warn == 1 { "" } else { "s" }
        ));
    }
    if parts.is_empty() && sections.iter().all(|s| s.error.is_some()) {
        parts.push(format!("{YELLOW}nothing could be checked{YELLOW:#}"));
    } else if parts.is_empty() {
        parts.push(format!("{GREEN}no problems found{GREEN:#}"));
    }
    if info > 0 && !verbose {
        parts.push(format!("{DIM}{info} notes (--verbose){DIM:#}"));
    }
    let _ = writeln!(out, "\n{}", parts.join(", "));
    out
}

pub fn json(target: &str, sections: &[Section]) -> Value {
    json!({
        "target": target,
        "sections": sections.iter().map(|s| json!({
            "title": s.title,
            "error": s.error,
            "facts": s.facts.iter().map(|(n, v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
            "findings": s.findings.iter().map(|f| json!({"level": f.level.word(), "text": f.text})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_only_with_verbose() {
        let mut s = Section::new("Email");
        s.fact("SPF", "v=spf1 -all");
        s.bad("anyone can send mail");
        s.info("no MTA-STS");
        let plain =
            anstream::adapter::strip_str(&text("example.com", &[s.clone()], false)).to_string();
        assert!(plain.contains("  ✗ anyone can send mail"));
        assert!(!plain.contains("MTA-STS"));
        assert!(
            plain.ends_with("1 problem, 1 notes (--verbose)\n"),
            "{plain}"
        );
        let all = anstream::adapter::strip_str(&text("example.com", &[s], true)).to_string();
        assert!(all.contains("· no MTA-STS"));
    }
}
