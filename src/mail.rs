//! DNS records and what they say about mail: can someone send mail as this
//! domain?

use crate::dns::{Answer, Lookup};
use crate::http::Web;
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
    s.fact("domain", domain);
    s.fact("name servers", ns.records().join(", "));
    let mx = lookup.lookup(domain, "MX");
    if let Answer::Failed(why) = &mx {
        s.unread(format!("its mail servers: {why}"));
    }
    let null_mx = mx.records().iter().any(|r| r.ends_with(" ."));
    if null_mx {
        s.fact("mail servers", "none (a null MX: it accepts no mail)");
    } else {
        s.fact("mail servers", mx.records().join(", "));
    }
    let caa = lookup.lookup(domain, "CAA");
    s.fact("CAA", caa.records().join(", "));
    let txt = lookup.lookup(domain, "TXT");
    let mut verifications: Vec<&str> = txt.records().iter().filter_map(|t| verification(t)).collect();
    verifications.sort();
    verifications.dedup();
    if let Answer::Failed(why) = &txt {
        s.unread(format!("its TXT records: {why}"));
    }
    s.fact("verified with", verifications.join(", "));

    if ns.records().len() == 1 {
        s.warn("only one name server: if it fails, the domain disappears");
    }
    if let Answer::Failed(why) = &caa {
        s.unread(format!("CAA: {why}"));
    } else if caa.records().is_empty() {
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
    KNOWN.iter().find(|(prefix, _)| txt.starts_with(prefix)).map(|(_, name)| *name)
}

/// What a record says after `version`, when it is one of that kind.
fn after<'a>(txt: &'a str, version: &str) -> Option<&'a str> {
    let (start, rest) = txt.split_at_checked(version.len())?;
    (start.eq_ignore_ascii_case(version) && !rest.starts_with(|c: char| c.is_ascii_alphanumeric())).then_some(rest)
}

fn only(answer: &Answer, version: &str) -> Vec<String> {
    answer.records().iter().filter(|t| after(t.trim_start(), version).is_some()).cloned().collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Spf {
    pub all: Option<char>,
    /// Terms that cost a DNS lookup, with the record to read next (include and redirect).
    pub lookups: Vec<Option<String>>,
    pub redirect: Option<String>,
}

pub fn parse_spf(record: &str) -> Spf {
    let mut spf = Spf::default();
    for term in record.split_whitespace().skip(1) {
        let lower = term.to_ascii_lowercase();
        let (qualifier, mechanism) = match lower.chars().next() {
            Some(q @ ('+' | '-' | '~' | '?')) => (q, &lower[1..]),
            _ => ('+', lower.as_str()),
        };
        let name = mechanism.split([':', '/', '=']).next().unwrap_or("");
        let target = mechanism.get(name.len() + 1..).map(|t| t.trim_end_matches('.').to_string());
        match name {
            "all" => spf.all = Some(qualifier),
            "include" => spf.lookups.push(target),
            "a" | "mx" | "ptr" | "exists" => spf.lookups.push(None),
            "redirect" => spf.redirect = target,
            _ => {}
        }
    }
    // With an `all` term, redirect= is ignored (RFC 7208 6.1).
    if spf.all.is_some() {
        spf.redirect = None;
    } else if spf.redirect.is_some() {
        spf.lookups.push(spf.redirect.clone());
    }
    spf
}

/// Counting stops here: over 10 is broken whatever the number.
const MANY: usize = 30;

/// Counts the DNS lookups a receiver makes, through every include, and collects what is
/// broken on the way. An error when a record could not be read.
fn count_lookups(
    lookup: &dyn Lookup,
    spf: &Spf,
    path: &mut Vec<String>,
    count: &mut usize,
    broken: &mut Vec<String>,
) -> Result<(), String> {
    for target in &spf.lookups {
        *count += 1;
        let Some(name) = target.as_ref().filter(|t| !t.contains('%') && *count <= MANY) else { continue };
        if path.contains(name) {
            broken.push(format!("{name} includes itself"));
            continue;
        }
        let answer = lookup.lookup(name, "TXT");
        if let Answer::Failed(why) = &answer {
            return Err(format!("the SPF record of {name}: {why}"));
        }
        match only(&answer, "v=spf1").as_slice() {
            [] if answer == Answer::Missing => broken.push(format!("{name} does not exist")),
            [] => broken.push(format!("{name} has no SPF record")),
            [one] => {
                path.push(name.clone());
                count_lookups(lookup, &parse_spf(one), path, count, broken)?;
                path.pop();
            }
            _ => broken.push(format!("{name} has more than one SPF record")),
        }
    }
    Ok(())
}

pub fn tag<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim())
    })
}

/// The policy receivers apply (RFC 9989): a record without a valid one counts as `none` when
/// it asks for reports, and `t=y` asks for one step less.
fn dmarc_policy(record: &str, inherited: bool) -> Option<&'static str> {
    let named = |t: &str| tag(record, t).map(str::to_ascii_lowercase);
    let policy = inherited.then(|| named("sp")).flatten().or_else(|| named("p"));
    let is_test = named("t").as_deref() == Some("y");
    match policy.as_deref() {
        Some("reject") if is_test => Some("quarantine"),
        Some("reject") => Some("reject"),
        Some("quarantine") if !is_test => Some("quarantine"),
        Some("quarantine" | "none") => Some("none"),
        _ => tag(record, "rua").map(|_| "none"),
    }
}

/// The domain's DMARC records, or the one of the domain above it.
fn dmarc_records(lookup: &dyn Lookup, domain: &str) -> Result<(String, Vec<String>), String> {
    let mut name = domain;
    let mut above = (domain.to_string(), Vec::new());
    loop {
        let answer = lookup.lookup(&format!("_dmarc.{name}"), "TXT");
        if let Answer::Failed(why) = answer {
            return Err(format!("the DMARC record of {name}: {why}"));
        }
        let records = only(&answer, "v=DMARC1");
        if name == domain && !records.is_empty() {
            return Ok((domain.to_string(), records));
        }
        // Further up, a name with several records counts as one without.
        if records.len() == 1 {
            above = (name.to_string(), records);
        }
        match name.split_once('.') {
            Some((_, up)) if up.contains('.') => name = up,
            _ => return Ok(above),
        }
    }
}

pub fn mail(lookup: &dyn Lookup, web: &dyn Web, domain: &str) -> Section {
    let mut s = Section::new("Email");
    let mx = lookup.lookup(domain, "MX");
    if let Answer::Failed(why) = &mx {
        s.unread(format!("its mail servers: {why}"));
    }
    let null_mx = mx.records().iter().any(|r| r.ends_with(" ."));
    let receives = !mx.records().is_empty() && !null_mx;
    let txt = lookup.lookup(domain, "TXT");
    if null_mx {
        s.info("a null MX record says the domain receives no mail");
    }
    let mut spf_strict = false;
    if let Answer::Failed(why) = &txt {
        s.unread(format!("its SPF record: {why}"));
    } else {
        spf_strict = spf(lookup, domain, &only(&txt, "v=spf1"), &mut s);
    }
    let mut dmarc_strict = false;
    match dmarc_records(lookup, domain) {
        Err(why) => s.unread(why),
        Ok((from, records)) => dmarc_strict = dmarc(domain, &from, &records, &mut s),
    }
    if !receives && !(spf_strict && dmarc_strict) && !null_mx && mx == Answer::Empty {
        s.info("a domain that sends no mail is safest with v=spf1 -all and DMARC p=reject");
    }
    if receives {
        mta_sts(lookup, web, domain, mx.records(), &mut s);
        let rpt = lookup.lookup(&format!("_smtp._tls.{domain}"), "TXT");
        if !only(&rpt, "v=TLSRPTv1").is_empty() {
            s.fact("TLS reports", "yes (TLS-RPT)");
        }
    }
    s
}

/// Judges SPF; true when it refuses other servers.
fn spf(lookup: &dyn Lookup, domain: &str, records: &[String], s: &mut Section) -> bool {
    let record = match records {
        [] => {
            s.warn("no SPF record: receivers cannot tell which servers may send its mail");
            return false;
        }
        [record] => record,
        _ => {
            s.bad("more than one SPF record: receivers treat that as no SPF at all");
            return false;
        }
    };
    s.fact("SPF", record.as_str());
    // redirect= hands the whole decision to another record.
    let mut parsed = parse_spf(record);
    let (mut count, mut broken) = (0, Vec::new());
    if let Err(why) = count_lookups(lookup, &parsed, &mut vec![domain.to_string()], &mut count, &mut broken) {
        s.unread(why);
    } else if count > 0 {
        s.fact("SPF lookups", if count > MANY { format!("more than {MANY}") } else { count.to_string() });
    }
    for _ in 0..10 {
        let Some(to) = parsed.redirect.take() else { break };
        match only(&lookup.lookup(&to, "TXT"), "v=spf1").as_slice() {
            [one] => parsed = parse_spf(one),
            _ => break,
        }
    }
    let is_broken = count > 10 || !broken.is_empty();
    if count > 10 {
        s.bad("SPF needs more than 10 DNS lookups, so receivers treat it as broken");
    }
    broken.dedup();
    for why in &broken {
        s.bad(format!("SPF is broken: {why}"));
    }
    match parsed.all {
        Some('+') => s.bad("SPF ends in +all: any server in the world may send as this domain"),
        Some('?') => s.warn("SPF ends in ?all, which protects nothing"),
        Some('~') => s.info("SPF ends in ~all: other servers' mail is only marked, not refused"),
        Some(_) if !is_broken => {
            s.good("SPF refuses mail from other servers (-all)");
            return true;
        }
        Some(_) => {}
        None if is_broken => {}
        None => s.warn("SPF has no all term, which protects nothing"),
    }
    false
}

/// Judges DMARC; true when mail that fails is refused or put in spam. Only DMARC looks at the
/// sender that people see: SPF alone does not stop someone from using the name there.
fn dmarc(domain: &str, from: &str, records: &[String], s: &mut Section) -> bool {
    const ANYONE: &str = "anyone can send mail that appears to come from this domain";
    let record = match records {
        [] => {
            s.bad(format!("no DMARC record: {ANYONE}"));
            return false;
        }
        [record] => record,
        _ => {
            s.bad(format!("more than one DMARC record, which receivers ignore: {ANYONE}"));
            return false;
        }
    };
    let inherited = from != domain;
    s.fact("DMARC", if inherited { format!("{record} (from {from})") } else { record.clone() });
    if tag(record, "rua").is_none() {
        s.info("DMARC sends no reports (no rua)");
    }
    match dmarc_policy(record, inherited) {
        Some("reject") => s.good("DMARC asks receivers to refuse mail that fails (p=reject)"),
        Some("quarantine") => s.good("DMARC asks receivers to put failing mail in spam (p=quarantine)"),
        Some(_) => {
            s.warn("DMARC only reports: spoofed mail still arrives");
            return false;
        }
        None => {
            s.bad(format!("the DMARC record has no valid policy: {ANYONE}"));
            return false;
        }
    }
    true
}

/// MTA-STS works only when its policy can be read and names the mail servers (RFC 8461).
fn mta_sts(lookup: &dyn Lookup, web: &dyn Web, domain: &str, mx: &[String], s: &mut Section) {
    let record = lookup.lookup(&format!("_mta-sts.{domain}"), "TXT");
    if let Answer::Failed(why) = &record {
        return s.unread(format!("MTA-STS: {why}"));
    }
    if only(&record, "v=STSv1").is_empty() {
        return s.info("no MTA-STS: mail to it can be sent unencrypted if an attacker interferes");
    }
    let reply = match web.get(&format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"), &[], 64 * 1024) {
        Ok(reply) if reply.status == 200 => reply,
        Ok(reply) => return s.warn(format!("MTA-STS is announced, but its policy file answers {} instead of 200", reply.status)),
        Err(why) => return s.warn(format!("MTA-STS is announced, but its policy file cannot be read: {why}")),
    };
    let text = reply.text();
    let values = |name: &str| -> Vec<String> {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim() == name)
            .map(|(_, v)| v.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect()
    };
    let allowed = values("mx");
    let covers = |host: &str| {
        allowed.iter().any(|p| match p.strip_prefix("*.") {
            Some(rest) => host.split_once('.').is_some_and(|(_, up)| up == rest),
            None => p == host,
        })
    };
    let left_out: Vec<&str> = mx.iter().filter_map(|m| m.split_whitespace().nth(1)).filter(|m| !covers(m)).collect();
    match (values("version").first().map(String::as_str), values("mode").first().map(String::as_str)) {
        (Some("stsv1"), Some("enforce")) if left_out.is_empty() => s.good("MTA-STS makes other servers deliver its mail encrypted"),
        (Some("stsv1"), Some("enforce")) => {
            s.bad(format!("the MTA-STS policy leaves out {}: many senders refuse to deliver there", left_out.join(", ")))
        }
        (Some("stsv1"), Some("testing")) => s.info("MTA-STS is in testing mode, which protects nothing yet"),
        (Some("stsv1"), Some("none")) => s.info("MTA-STS is switched off (mode: none)"),
        _ => s.warn("MTA-STS is announced, but its policy file is not a valid policy"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::fake::FakeDns;
    use crate::http::fake::Fake;
    use crate::model::Level;

    fn levels(s: &Section) -> Vec<(Level, String)> {
        s.findings.iter().map(|f| (f.level, f.text.clone())).collect()
    }

    #[test]
    fn spf_terms() {
        let spf = parse_spf("v=spf1 ip4:1.2.3.4 include:_spf.google.com. a mx -all");
        assert_eq!(spf, Spf { all: Some('-'), lookups: vec![Some("_spf.google.com".into()), None, None], redirect: None });
        assert_eq!(parse_spf("v=spf1 redirect=_spf.example.com").lookups.len(), 1);
        assert_eq!(parse_spf("v=spf1 redirect=_spf.example.com -all").redirect, None);
        assert_eq!(parse_spf("v=spf1 +all").all, Some('+'));
        assert_eq!(tag("v=DMARC1; p=reject; rua=mailto:x@y", "p"), Some("reject"));
        assert!(after("v=spf10", "v=spf1").is_none() && after("Köln ü", "v=spf1").is_none() && after("V=SPF1", "v=spf1").is_some());
    }

    #[test]
    fn lookups_are_counted_through_every_include() {
        let mut dns = FakeDns::default();
        dns.set("x.example", "TXT", &["v=spf1 include:a.example include:b.example -all"]);
        for name in ["a.example", "b.example"] {
            dns.set(name, "TXT", &["v=spf1 include:c.example a mx ~all"]);
        }
        dns.set("c.example", "TXT", &["v=spf1 exists:%{i}.c.example -all"]);
        let s = mail(&dns, &Fake::default(), "x.example");
        assert!(s.facts.contains(&("SPF lookups".into(), "10".into())), "{:?}", s.facts);
        assert!(levels(&s).iter().any(|(_, t)| t.contains("SPF refuses")));
        dns.set("c.example", "TXT", &["v=spf1 a mx -all"]);
        let s = mail(&dns, &Fake::default(), "x.example");
        assert!(levels(&s).iter().any(|(l, t)| *l == Level::Bad && t.contains("more than 10")), "{:?}", levels(&s));
        dns.set("c.example", "TXT", &["v=spf1 include:a.example -all"]);
        assert!(levels(&mail(&dns, &Fake::default(), "x.example")).iter().any(|(_, t)| t.contains("includes itself")));
        dns.answers.insert(("b.example".into(), "TXT".into()), Answer::Missing);
        assert!(levels(&mail(&dns, &Fake::default(), "x.example")).iter().any(|(_, t)| t == "SPF is broken: b.example does not exist"));
        dns.answers.insert(("a.example".into(), "TXT".into()), Answer::Failed("no answer".into()));
        let s = mail(&dns, &Fake::default(), "x.example");
        assert!(s.is_unread(), "{:?}", s.unread);
    }

    #[test]
    fn only_dmarc_protects_the_sender_people_see() {
        let judged = |records: &[(&str, &str)]| {
            let mut dns = FakeDns::default();
            dns.set("shop.x.example", "TXT", &["v=spf1 -all"]);
            for (name, record) in records {
                dns.set(&format!("_dmarc.{name}"), "TXT", &[record]);
            }
            let s = mail(&dns, &Fake::default(), "shop.x.example");
            s.findings
                .iter()
                .find(|f| f.text.contains("DMARC") && !f.text.contains("rua") && !f.text.contains("safest"))
                .map(|f| f.level)
                .unwrap()
        };
        assert_eq!(judged(&[]), Level::Bad);
        assert_eq!(judged(&[("x.example", "v=DMARC1; p=reject")]), Level::Good);
        assert_eq!(judged(&[("x.example", "v=DMARC1; p=reject; sp=none")]), Level::Warn);
        assert_eq!(judged(&[("shop.x.example", "v=DMARC1; p=quarantine; t=y"), ("x.example", "v=DMARC1; p=reject")]), Level::Warn);
        assert_eq!(judged(&[("shop.x.example", "v=DMARC1; rua=mailto:a@x.example")]), Level::Warn);
        assert_eq!(judged(&[("shop.x.example", "v=DMARC1")]), Level::Bad);
    }

    #[test]
    fn mta_sts_is_only_good_with_a_policy_that_works() {
        let mut dns = FakeDns::default();
        dns.set("x.example", "MX", &["10 mx.x.example"]);
        dns.set("_mta-sts.x.example", "TXT", &["v=STSv1; id=1"]);
        let level = |status: u16, body: &str| {
            let web = Fake::default();
            web.answer("https://mta-sts.x.example/.well-known/mta-sts.txt", status, &[], body);
            mail(&dns, &web, "x.example").findings.iter().find(|f| f.text.contains("MTA-STS")).map(|f| f.level).unwrap()
        };
        let policy = "version: STSv1\r\nmode: enforce\r\nmx: *.x.example\r\nmax_age: 86400\r\n";
        assert_eq!(level(200, policy), Level::Good);
        assert_eq!(level(200, &policy.replace("*.x", "old.x")), Level::Bad);
        assert_eq!(level(200, &policy.replace("enforce", "testing")), Level::Info);
        assert_eq!(level(404, ""), Level::Warn);
        assert_eq!(level(200, "<html>"), Level::Warn);
    }

    #[test]
    fn a_well_protected_domain() {
        let mut dns = FakeDns::default();
        dns.set("example.com", "MX", &["10 mx.example.com"]);
        dns.set("example.com", "TXT", &["v=spf1 include:_spf.google.com -all", "google-site-verification=x"]);
        dns.set("_dmarc.example.com", "TXT", &["v=DMARC1; p=reject; rua=mailto:d@example.com"]);
        dns.set("_mta-sts.example.com", "TXT", &["v=STSv1; id=1"]);
        dns.set("_spf.google.com", "TXT", &["v=spf1 ip4:1.2.3.0/24 ~all"]);
        let web = Fake::default();
        web.answer(
            "https://mta-sts.example.com/.well-known/mta-sts.txt",
            200,
            &[],
            "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 1\n",
        );
        let s = mail(&dns, &web, "example.com");
        assert_eq!(s.worst(), Some(Level::Good), "{:?}", levels(&s));
    }

    #[test]
    fn a_spoofable_domain() {
        let mut dns = FakeDns::default();
        dns.set("shop.example", "MX", &["10 mx.shop.example"]);
        dns.set("shop.example", "TXT", &["v=spf1 include:a include:b ~all"]);
        let s = mail(&dns, &Fake::default(), "shop.example");
        let found = levels(&s);
        assert!(found.iter().any(|(l, t)| *l == Level::Bad && t.contains("anyone can send mail")), "{found:?}");
        assert!(found.iter().any(|(_, t)| t.contains("no DMARC")));
        assert!(found.iter().any(|(_, t)| t.contains("MTA-STS")));
    }

    #[test]
    fn dns_facts() {
        let mut dns = FakeDns::default();
        dns.set("example.com", "NS", &["a.iana-servers.net", "b.iana-servers.net"]);
        dns.set("example.com", "TXT", &["google-site-verification=x", "MS=ms123"]);
        let s = dns_section(&dns);
        assert!(s.facts.iter().any(|(n, v)| n == "verified with" && v == "Google, Microsoft 365"));
        assert!(levels(&s).iter().any(|(_, t)| t.contains("no CAA")));
    }

    fn dns_section(lookup: &dyn Lookup) -> Section {
        dns(lookup, "example.com")
    }
}
