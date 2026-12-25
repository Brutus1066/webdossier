//! The real program, offline: only what is decided before anything is asked.

use std::process::{Command, Output};

fn run(args: &[&str]) -> (Option<i32>, String) {
    let Output { status, stdout, stderr } =
        Command::new(env!("CARGO_BIN_EXE_webdossier")).args(args).env("NO_COLOR", "1").output().unwrap();
    (status.code(), format!("{}{}", String::from_utf8_lossy(&stdout), String::from_utf8_lossy(&stderr)))
}

#[test]
fn what_cannot_be_looked_at_is_refused_before_asking() {
    for (target, why) in [
        ("localhost", "not a domain name"),
        ("192.0.2.1", "give a domain name"),
        ("https://user:secret@x.example/", "leave logins out"),
        ("ftp://x.example", "not a web address"),
    ] {
        let (code, text) = run(&[target]);
        assert_eq!(code, Some(2), "{text}");
        assert!(text.contains(why) && !text.contains("secret"), "{text}");
    }
}

#[test]
fn help_tells_the_exit_codes() {
    let (code, text) = run(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(text.contains("Exit codes") && text.contains("--passive"), "{text}");
}
