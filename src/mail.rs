//! DNS records and what they say about mail: can someone send mail as this
//! domain?

use crate::dns::{Answer, Lookup};
use crate::model::Section;

pub fn dns(lookup: &dyn Lookup, domain: &str) -> Section {
    let mut s = Section::new("DNS");
    let ns = lookup.lookup(domain, "NS");
    if let Answer::Failed(why) = &ns {
        return Section::failed("DNS", why.clone());
    }
    if ns == Answer::Missing {
        return Section::failed("DNS", format!("{domain} does not exist in DNS"));
    }
    s.fact("name servers", ns.records().join(", "));
    let mx = lookup.lookup(domain, "MX");
    let null_mx = mx.records().iter().any(|r| r.ends_with(" ."));
    if null_mx {
        s.fact("mail servers", "none (a null MX: it accepts no mail)");
    } else {
        s.fact("mail servers", mx.records().join(", "));
    }
    let caa = lookup.lookup(domain, "CAA");
    s.fact("CAA", caa.records().join(", "));
    let txt = lookup.lookup(domain, "TXT");
    let mut verifications: Vec<&str> = txt
        .records()
        .iter()
        .filter_map(|t| verification(t))
        .collect();
    verifications.dedup();
    if let Answer::Failed(why) = &txt {
        s.info(format!("could not read its TXT records: {why}"));
    }
    s.fact("verified with", verifications.join(", "));

    match ns.records().len() {
        0 => {}
        1 => s.warn("only one name server: if it fails, the domain disappears"),
        _ => {}
    }
    if caa.records().is_empty() {
        s.info("no CAA record: any certificate authority may issue certificates for it");
    } else {
        s.good("CAA limits which authorities may issue certificates");
    }
    s
}

/// Services that ask domain owners to prove ownership with a TXT record.
fn verification(txt: &str) -> Option<&'static str> {
    const KNOWN: &[(&str, &str)] = &[
        ("google-site-verification=", "Google"),
        ("MS=", "Microsoft 365"),
        ("facebook-domain-verification=", "Facebook"),
        ("apple-domain-verification=", "Apple"),
        ("atlassian-domain-verification=", "Atlassian"),
        ("docusign=", "DocuSign"),
        ("stripe-verification=", "Stripe"),
        ("adobe-idp-site-verification=", "Adobe"),
        ("zoom-domain-verification", "Zoom"),
        ("slack-domain-verification=", "Slack"),
        ("openai-domain-verification=", "OpenAI"),
        ("anthropic-domain-verification", "Anthropic"),
        ("hubspot-developer-verification=", "HubSpot"),
        ("dropbox-domain-verification=", "Dropbox"),
        ("_github-challenge", "GitHub"),
        ("globalsign-domain-verification=", "GlobalSign"),
        ("cisco-ci-domain-verification=", "Cisco"),
        ("onetrust-domain-verification=", "OneTrust"),
        ("miro-verification=", "Miro"),
        ("notion-domain-verification=", "Notion"),
        ("canva-site-verification=", "Canva"),
        ("yandex-verification:", "Yandex"),
        ("have-i-been-pwned-verification=", "Have I Been Pwned"),
    ];
    KNOWN
        .iter()
        .find(|(prefix, _)| txt.starts_with(prefix))
        .map(|(_, name)| *name)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Spf {
    pub all: Option<char>,
    /// Terms that cost a DNS lookup at the top level; includes cost more.
    pub lookups: usize,
    pub redirect: bool,
}

pub fn parse_spf(record: &str) -> Spf {
    let mut spf = Spf {
        all: None,
        lookups: 0,
        redirect: false,
    };
    for term in record.split_whitespace().skip(1) {
        let lower = term.to_ascii_lowercase();
        let (qualifier, mechanism) = match lower.chars().next() {
            Some(q @ ('+' | '-' | '~' | '?')) => (q, &lower[1..]),
            _ => ('+', lower.as_str()),
        };
        let name = mechanism.split([':', '/', '=']).next().unwrap_or("");
        match name {
            "all" => spf.all = Some(qualifier),
            "include" | "a" | "mx" | "ptr" | "exists" => spf.lookups += 1,
            "redirect" => {
                spf.lookups += 1;
                spf.redirect = true;
            }
            _ => {}
        }
    }
    spf
}

pub fn tag<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim())
    })
}

pub fn mail(lookup: &dyn Lookup, domain: &str) -> Section {
    let mut s = Section::new("Email");
    let mx = lookup.lookup(domain, "MX");
    let null_mx = mx.records().iter().any(|r| r.ends_with(" ."));
    let receives = !mx.records().is_empty() && !null_mx;
    let txt = lookup.lookup(domain, "TXT");
    if let Answer::Failed(why) = &txt {
        return Section::failed("Email", format!("could not read its TXT records: {why}"));
    }
    let spf: Vec<&String> = txt
        .records()
        .iter()
        .filter(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        .collect();
    let dmarc_txt = lookup.lookup(&format!("_dmarc.{domain}"), "TXT");
    if let Answer::Failed(why) = &dmarc_txt {
        return Section::failed("Email", format!("could not read its DMARC record: {why}"));
    }
    let dmarc: Vec<&String> = dmarc_txt
        .records()
        .iter()
        .filter(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();

    if null_mx {
        s.info("a null MX record says the domain receives no mail");
    }
    let mut spf_strict = false;
    match spf.as_slice() {
        [] => s.warn("no SPF record: receivers cannot tell which servers may send its mail"),
        [record] => {
            s.fact("SPF", record.as_str());
            let parsed = parse_spf(record);
            match parsed.all {
                Some('+') => {
                    s.bad("SPF ends in +all: any server in the world may send as this domain")
                }
                Some('?') => s.warn("SPF ends in ?all, which protects nothing"),
                Some('~') => {
                    s.info("SPF ends in ~all: other servers' mail is only marked, not refused")
                }
                Some('-') => {
                    spf_strict = true;
                    s.good("SPF refuses mail from other servers (-all)");
                }
                _ if parsed.redirect => {}
                _ => s.warn("SPF has no all term, which protects nothing"),
            }
            if parsed.lookups > 10 {
                s.bad(format!(
                    "SPF needs at least {} DNS lookups; over 10 makes it fail everywhere",
                    parsed.lookups
                ));
            }
        }
        _ => s.bad("more than one SPF record: receivers treat that as no SPF at all"),
    }
    let mut dmarc_strict = false;
    match dmarc.as_slice() {
        [] => s.warn("no DMARC record: mail pretending to come from it is not refused"),
        [record] => {
            s.fact("DMARC", record.as_str());
            match tag(record, "p").map(str::to_ascii_lowercase).as_deref() {
                Some("reject") => {
                    dmarc_strict = true;
                    s.good("DMARC asks receivers to refuse mail that fails (p=reject)");
                }
                Some("quarantine") => {
                    dmarc_strict = true;
                    s.good("DMARC asks receivers to put failing mail in spam (p=quarantine)");
                }
                Some("none") => s.warn("DMARC p=none only reports: spoofed mail still arrives"),
                _ => s.warn("DMARC record without a valid policy"),
            }
            if let Some(pct) = tag(record, "pct").and_then(|p| p.parse::<u8>().ok())
                && pct < 100
            {
                s.info(format!("DMARC applies to only {pct}% of failing mail"));
            }
            if tag(record, "rua").is_none() {
                s.info("DMARC sends no reports (no rua)");
            }
        }
        _ => s.bad("more than one DMARC record: receivers ignore them all"),
    }
    if !spf_strict && !dmarc_strict && (spf.is_empty() || dmarc.is_empty()) {
        s.bad("anyone can send mail that appears to come from this domain");
    }
    if !receives && !(spf_strict && dmarc_strict) && !null_mx {
        s.info("a domain that sends no mail is safest with v=spf1 -all and DMARC p=reject");
    }
    if receives {
        let sts = lookup.lookup(&format!("_mta-sts.{domain}"), "TXT");
        if sts.records().iter().any(|t| t.starts_with("v=STSv1")) {
            s.good("MTA-STS makes other servers deliver its mail encrypted");
        } else {
            s.info("no MTA-STS: mail to it can be sent unencrypted if an attacker interferes");
        }
        let rpt = lookup.lookup(&format!("_smtp._tls.{domain}"), "TXT");
        if rpt.records().iter().any(|t| t.starts_with("v=TLSRPTv1")) {
            s.fact("TLS reports", "yes (TLS-RPT)");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::fake::FakeDns;
    use crate::model::Level;

    fn levels(s: &Section) -> Vec<(Level, String)> {
        s.findings
            .iter()
            .map(|f| (f.level, f.text.clone()))
            .collect()
    }

    #[test]
    fn spf_terms() {
        let spf = parse_spf("v=spf1 ip4:1.2.3.4 include:_spf.google.com a mx -all");
        assert_eq!(
            spf,
            Spf {
                all: Some('-'),
                lookups: 3,
                redirect: false
            }
        );
        assert_eq!(parse_spf("v=spf1 redirect=_spf.example.com").lookups, 1);
        assert_eq!(parse_spf("v=spf1 +all").all, Some('+'));
        assert_eq!(
            tag("v=DMARC1; p=reject; rua=mailto:x@y", "p"),
            Some("reject")
        );
    }

    #[test]
    fn a_well_protected_domain() {
        let mut dns = FakeDns::default();
        dns.set("example.com", "MX", &["10 mx.example.com"]);
        dns.set(
            "example.com",
            "TXT",
            &[
                "v=spf1 include:_spf.google.com -all",
                "google-site-verification=x",
            ],
        );
        dns.set(
            "_dmarc.example.com",
            "TXT",
            &["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        );
        dns.set("_mta-sts.example.com", "TXT", &["v=STSv1; id=1"]);
        let s = mail(&dns, "example.com");
        assert_eq!(s.worst(), Some(Level::Good), "{:?}", levels(&s));
    }

    #[test]
    fn a_spoofable_domain() {
        let mut dns = FakeDns::default();
        dns.set("shop.example", "MX", &["10 mx.shop.example"]);
        dns.set("shop.example", "TXT", &["v=spf1 include:a include:b ~all"]);
        let s = mail(&dns, "shop.example");
        let found = levels(&s);
        assert!(
            found
                .iter()
                .any(|(l, t)| *l == Level::Bad && t.contains("anyone can send")),
            "{found:?}"
        );
        assert!(found.iter().any(|(_, t)| t.contains("no DMARC")));
        assert!(found.iter().any(|(_, t)| t.contains("MTA-STS")));
    }

    #[test]
    fn dns_facts() {
        let mut dns = FakeDns::default();
        dns.set(
            "example.com",
            "NS",
            &["a.iana-servers.net", "b.iana-servers.net"],
        );
        dns.set(
            "example.com",
            "TXT",
            &["google-site-verification=x", "MS=ms123"],
        );
        let s = dns_section(&dns);
        assert!(
            s.facts
                .iter()
                .any(|(n, v)| n == "verified with" && v == "Google, Microsoft 365")
        );
        assert!(levels(&s).iter().any(|(_, t)| t.contains("no CAA")));
    }

    fn dns_section(lookup: &dyn Lookup) -> Section {
        dns(lookup, "example.com")
    }
}
