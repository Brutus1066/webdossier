use anstream::{eprintln, print};
use clap::{Parser, ValueEnum};
use std::process::ExitCode;
use std::time::Duration;
use webdossier::dns::{Lookup, SystemDns};
use webdossier::http::{Https, Web};
use webdossier::model::{Level, Section};
use webdossier::{domain, mail, report, tls, web};

/// Everything about a website in one command.
///
/// Looks at the domain's registration, address, DNS, email security, TLS
/// certificate and versions, redirects, security headers, cookies, CORS,
/// robots.txt and security.txt, files that should not be public, and what
/// the site is built with. No API keys and nothing to set up.
///
/// Only check sites you own or are allowed to test.
#[derive(Parser)]
#[command(version, about, long_about)]
struct Cli {
    /// Domains or addresses, such as example.com or https://shop.example.com
    #[arg(required = true)]
    targets: Vec<String>,
    /// Skip the checks that ask the site for anything beyond its pages and
    /// well-known files: the exposed-file and CORS checks.
    #[arg(long)]
    passive: bool,
    /// Also show notes, not only problems and warnings.
    #[arg(short, long)]
    verbose: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Exit with 1 when something at this level or worse is found.
    #[arg(long, value_enum, default_value = "never")]
    fail_on: FailOn,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Never,
    Warn,
    Bad,
}

struct Target {
    host: String,
    port: u16,
    /// https://host[:port]
    base: String,
    plain: String,
}

fn target(input: &str) -> Result<Target, String> {
    let rest = input
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(format!("{input}: leave logins out of the address"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h,
            p.parse::<u16>()
                .map_err(|_| format!("{input}: not a valid port"))?,
        ),
        _ => (authority, 443),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let valid = !host.is_empty()
        && host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !valid {
        return Err(format!("{input}: not a domain name"));
    }
    let suffix = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    Ok(Target {
        base: format!("https://{host}{suffix}"),
        plain: format!("http://{host}/"),
        host,
        port,
    })
}

fn dossier(
    t: &Target,
    lookup: &dyn Lookup,
    web: &dyn Web,
    unverified: &dyn Web,
    passive: bool,
) -> Vec<Section> {
    let now = jiff::Timestamp::now().as_second();
    // A name that does not exist gets no further looks.
    let missing = |kind| lookup.lookup(&t.host, kind) == webdossier::dns::Answer::Missing;
    if missing("A") && missing("AAAA") {
        let (registration, _) = domain::registration(web, &t.host, now);
        return vec![
            registration,
            Section::failed("Address", format!("{} does not exist in DNS", t.host)),
        ];
    }
    std::thread::scope(|scope| {
        let registration = scope.spawn(|| {
            let (section, registered) = domain::registration(web, &t.host, now);
            let zone = registered.unwrap_or_else(|| t.host.trim_start_matches("www.").to_string());
            let dns = mail::dns(lookup, &zone);
            let email = mail::mail(lookup, &zone);
            (section, dns, email)
        });
        let address = scope.spawn(|| domain::address(lookup, web, &t.host));
        let tls_look = scope.spawn(|| tls::section(tls::inspect(&t.host, t.port), &t.host, now));
        let archived = scope.spawn(|| domain::first_archived(web, &t.host));
        let site = scope.spawn(|| {
            let plain = web::visit(web, &t.plain);
            let home = format!("{}/", t.base);
            let mut secure = web::visit(web, &home);
            // A refused certificate is the TLS section's news; the site
            // itself can still be looked at.
            let mut refused = false;
            if matches!(&secure, Err(why) if why.contains("certificate is refused")) {
                secure = web::visit(unverified, &home);
                refused = secure.is_ok();
            }
            let web: &dyn Web = if refused { unverified } else { web };
            let mut sections = vec![web::site(web, &t.host, plain, &secure)];
            if refused {
                sections[0].bad("browsers refuse its certificate; it was read without checking it");
            }
            if let Ok(page) = &secure {
                let https = page.url.starts_with("https://");
                sections.push(web::headers(&page.reply, https));
                if let Some(cookies) = web::cookies(&page.reply, https) {
                    sections.push(cookies);
                }
                let tech = web::technology(&page.reply);
                if !tech.is_empty() {
                    sections[0].fact("built with", tech.join(", "));
                }
                let origin: String = page.url.split('/').take(3).collect::<Vec<_>>().join("/");
                std::thread::scope(|inner| {
                    let files = inner.spawn(|| web::files(web, &origin));
                    let cors = inner.spawn(|| (!passive).then(|| web::cors(web, &page.url)));
                    let exposed = inner.spawn(|| (!passive).then(|| web::exposed(web, &origin)));
                    if let Ok(Some(c)) = cors.join() {
                        sections.push(c);
                    }
                    if let Ok(f) = files.join() {
                        sections.push(f);
                    }
                    if let Ok(Some(e)) = exposed.join() {
                        sections.push(e);
                    }
                });
            }
            sections
        });

        let (mut registration, dns, email) = registration.join().unwrap_or_else(|_| {
            (
                Section::failed("Domain", "the check stopped"),
                Section::failed("DNS", "the check stopped"),
                Section::failed("Email", "the check stopped"),
            )
        });
        if let Ok(Some(first)) = archived.join() {
            registration.fact("first archived", first);
        }
        let mut all = vec![registration];
        all.push(
            address
                .join()
                .unwrap_or_else(|_| Section::failed("Address", "the check stopped")),
        );
        all.push(dns);
        all.push(email);
        all.push(
            tls_look
                .join()
                .unwrap_or_else(|_| Section::failed("TLS", "the check stopped")),
        );
        all.extend(
            site.join()
                .unwrap_or_else(|_| vec![Section::failed("Website", "the check stopped")]),
        );
        all
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut targets = Vec::new();
    for input in &cli.targets {
        match target(input) {
            Ok(t) => targets.push(t),
            Err(why) => {
                eprintln!("{why}");
                return ExitCode::from(2);
            }
        }
    }
    let lookup = match SystemDns::new() {
        Ok(l) => l,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::from(2);
        }
    };
    let web = Https::new(Duration::from_secs(20), true);
    let unverified = Https::new(Duration::from_secs(20), false);
    let mut worst = None;
    let mut unreachable = false;
    let mut documents = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let sections = dossier(t, &lookup, &web, &unverified, cli.passive);
        unreachable |= sections
            .iter()
            .all(|s| s.error.is_some() || s.title == "Domain");
        worst = worst.max(sections.iter().filter_map(Section::worst).max());
        if cli.json {
            documents.push(report::json(&t.host, &sections));
        } else {
            if i > 0 {
                println!();
            }
            print!("{}", report::text(&t.host, &sections, cli.verbose));
        }
    }
    if cli.json {
        let value = if documents.len() == 1 {
            documents.remove(0)
        } else {
            serde_json::Value::Array(documents)
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    }
    let fail = match cli.fail_on {
        FailOn::Never => false,
        FailOn::Warn => worst >= Some(Level::Warn),
        FailOn::Bad => worst >= Some(Level::Bad),
    };
    ExitCode::from(if unreachable {
        2
    } else if fail {
        1
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_read_leniently() {
        let t = target("https://Shop.Example.com:8443/path?q=1").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("shop.example.com", 8443));
        assert_eq!(t.base, "https://shop.example.com:8443");
        let t = target("example.com.").unwrap();
        assert_eq!(
            (t.base.as_str(), t.plain.as_str()),
            ("https://example.com", "http://example.com/")
        );
        assert!(target("user:pw@example.com").is_err());
        assert!(target("localhost").is_err());
        assert!(target("ex ample.com").is_err());
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
