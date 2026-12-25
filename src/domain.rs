//! Who registered the domain and the address, through RDAP (the successor of
//! WHOIS), and how long the site has been around.

use crate::http::{Reply, Web, location};
use crate::model::Section;
use serde_json::Value;

/// Follows redirects over https only, as RDAP and the archive use them.
pub fn follow(web: &dyn Web, url: &str, limit: u64) -> Result<Reply, String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let reply = web.get(&url, &[("Accept", "application/rdap+json, application/json")], limit)?;
        if !matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
            return Ok(reply);
        }
        let to = reply.header("location").ok_or("a redirect without a destination")?;
        url = location(&url, to).ok_or("a redirect that cannot be followed")?;
        if !url.starts_with("https://") {
            return Err("a redirect away from https".into());
        }
    }
    Err("too many redirects".into())
}

fn date(value: &str) -> String {
    value.get(..10).unwrap_or(value).to_string()
}

fn event(json: &Value, action: &str) -> Option<String> {
    json["events"].as_array()?.iter().find(|e| e["eventAction"].as_str() == Some(action)).and_then(|e| e["eventDate"].as_str()).map(date)
}

/// The name in an entity's vCard.
fn entity_name(entity: &Value) -> Option<String> {
    let card = entity["vcardArray"].get(1)?.as_array()?;
    card.iter()
        .find(|field| field[0].as_str() == Some("fn"))
        .and_then(|field| field[3].as_str())
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
}

fn entity_with_role(json: &Value, role: &str) -> Option<String> {
    json["entities"].as_array()?.iter().find_map(|e| {
        let has = e["roles"].as_array().is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)));
        if has { entity_name(e) } else { None }
    })
}

/// Days from now to an RDAP date; negative when past.
fn days_until(date: &str, now: i64) -> Option<i64> {
    let at = format!("{}T00:00:00Z", date.get(..10)?).parse::<jiff::Timestamp>().ok()?.as_second();
    Some((at - now).div_euclid(86_400))
}

/// The RDAP service for a top-level domain, from IANA's bootstrap list.
pub fn rdap_service(web: &dyn Web, tld: &str) -> Result<Option<String>, String> {
    let reply = follow(web, "https://data.iana.org/rdap/dns.json", 1024 * 1024)?;
    if reply.status != 200 {
        return Err(format!("IANA's RDAP list answered {}", reply.status));
    }
    let json: Value = serde_json::from_slice(&reply.body).map_err(|_| "IANA's RDAP list is unreadable")?;
    let services = json["services"].as_array().cloned().unwrap_or_default();
    for service in &services {
        let tlds = service[0].as_array().cloned().unwrap_or_default();
        if tlds.iter().any(|t| t.as_str().is_some_and(|t| t.eq_ignore_ascii_case(tld))) {
            let urls: Vec<&str> = service[1].as_array().map(|a| a.iter().filter_map(|u| u.as_str()).collect()).unwrap_or_default();
            let url = urls.iter().find(|u| u.starts_with("https://"));
            return Ok(url.map(|u| if u.ends_with('/') { u.to_string() } else { format!("{u}/") }));
        }
    }
    Ok(None)
}

/// The registered domain: the longest name ending the host that RDAP knows.
pub fn registration(web: &dyn Web, host: &str, now: i64) -> (Section, Option<String>) {
    let labels: Vec<&str> = host.split('.').collect();
    let tld = labels.last().copied().unwrap_or("");
    let base = match rdap_service(web, tld) {
        Ok(Some(base)) => base,
        Ok(None) => {
            // A lasting state, not something that went wrong.
            let mut s = Section::new("Domain");
            s.fact("registry", format!("the .{tld} registry publishes no registration data (RDAP)"));
            return (s, None);
        }
        Err(why) => return (Section::failed("Domain", why), None),
    };
    let mut last_error = String::from("no registration data found");
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let url = format!("{base}domain/{candidate}");
        match follow(web, &url, 512 * 1024) {
            Ok(reply) if reply.status == 200 => {
                let Ok(json) = serde_json::from_slice::<Value>(&reply.body) else {
                    last_error = "the RDAP service's answer is unreadable".into();
                    break;
                };
                return (describe(&json, &candidate, now), Some(candidate));
            }
            // Some registries answer 400 for names nobody can register with them.
            Ok(reply) if matches!(reply.status, 400 | 404 | 422) => {
                last_error = format!("{candidate} is not registered, or its registry has no record of it");
            }
            Ok(reply) => {
                last_error = format!("the RDAP service answered {}", reply.status);
                break;
            }
            Err(why) => {
                last_error = why;
                break;
            }
        }
    }
    (Section::failed("Domain", last_error), None)
}

fn describe(json: &Value, domain: &str, now: i64) -> Section {
    let mut s = Section::new("Domain");
    s.fact("domain", json["ldhName"].as_str().unwrap_or(domain).to_ascii_lowercase());
    if let Some(registrar) = entity_with_role(json, "registrar") {
        s.fact("registrar", registrar);
    }
    let created = event(json, "registration");
    if let Some(created) = &created {
        s.fact("registered", created.clone());
        if let Some(days) = days_until(created, now)
            && -days < 90
        {
            s.warn(format!("registered only {} days ago: new domains are common in phishing", -days));
        }
    }
    if let Some(changed) = event(json, "last changed") {
        s.fact("last changed", changed);
    }
    if let Some(expires) = event(json, "expiration") {
        s.fact("expires", expires.clone());
        match days_until(&expires, now) {
            Some(days) if days < 0 => s.bad("the registration has expired"),
            Some(days) if days < 10 => s.bad(format!("the registration expires in {days} days")),
            Some(days) if days < 30 => s.warn(format!("the registration expires in {days} days")),
            _ => {}
        }
    }
    let status: Vec<&str> = json["status"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    s.fact("status", status.join(", "));
    for (state, means) in [
        ("redemption period", "it was not renewed and will be deleted"),
        ("pending delete", "it is about to be deleted"),
        ("client hold", "the registrar has switched it off"),
        ("server hold", "the registry has switched it off"),
    ] {
        if status.iter().any(|s| s.eq_ignore_ascii_case(state)) {
            s.bad(format!("the registration says \"{state}\": {means}"));
        }
    }
    if !status.is_empty() && !status.iter().any(|v| v.contains("transfer prohibited") || *v == "locked") {
        s.info("no transfer lock: the domain could be moved to another registrar more easily");
    }
    match json["secureDNS"]["delegationSigned"].as_bool() {
        Some(true) => s.good("DNSSEC signs its DNS answers"),
        Some(false) => s.info("no DNSSEC: DNS answers for it are not signed"),
        None => {}
    }
    s
}

/// Who holds the address: the network name and organisation from RDAP.
pub fn network(web: &dyn Web, ip: &str) -> Option<(String, String)> {
    let reply = follow(web, &format!("https://rdap.arin.net/registry/ip/{ip}"), 512 * 1024).ok()?;
    if reply.status != 200 {
        return None;
    }
    let json: Value = serde_json::from_slice(&reply.body).ok()?;
    let name = json["name"].as_str().unwrap_or("").to_string();
    let org = ["registrant", "administrative", "abuse"].iter().find_map(|role| entity_with_role(&json, role)).unwrap_or_default();
    Some((name, org))
}

/// The domain a name belongs to when its registry tells nothing: the nearest name above it
/// that has name servers of its own.
pub fn zone(lookup: &dyn crate::dns::Lookup, host: &str) -> String {
    let mut name = host;
    loop {
        if !lookup.lookup(name, "NS").records().is_empty() {
            return name.to_string();
        }
        match name.split_once('.') {
            Some((_, up)) if up.contains('.') => name = up,
            _ => return host.trim_start_matches("www.").to_string(),
        }
    }
}

/// The first capture in the Internet Archive.
pub fn first_archived(web: &dyn Web, host: &str) -> Option<String> {
    let url = format!("https://web.archive.org/cdx/search/cdx?url={host}&limit=1&fl=timestamp&output=json");
    let reply = follow(web, &url, 64 * 1024).ok()?;
    let json: Value = serde_json::from_slice(&reply.body).ok()?;
    let stamp = json.get(1)?.get(0)?.as_str()?;
    (stamp.len() >= 8).then(|| format!("{}-{}-{}", &stamp[..4], &stamp[4..6], &stamp[6..8]))
}

/// Where the name points and who holds the addresses.
pub fn address(lookup: &dyn crate::dns::Lookup, web: &dyn Web, host: &str) -> Section {
    use crate::dns::Answer;
    let mut s = Section::new("Address");
    let v4 = lookup.lookup(host, "A");
    let v6 = lookup.lookup(host, "AAAA");
    if v4 == Answer::Missing && v6 == Answer::Missing {
        return Section::failed("Address", format!("{host} does not exist in DNS"));
    }
    if let Answer::Records(alias) = lookup.lookup(host, "CNAME") {
        s.fact("alias of", alias.join(", "));
    }
    s.fact("IPv4", v4.records().join(", "));
    s.fact("IPv6", v6.records().join(", "));
    let first = v4.records().first().or(v6.records().first()).cloned();
    for (kind, answer) in [("IPv4", &v4), ("IPv6", &v6)] {
        if let Answer::Failed(why) = answer {
            s.unread(format!("its {kind} address: {why}"));
        }
    }
    match &first {
        None if s.is_unread() => {}
        None => s.bad("the name has no address"),
        Some(ip) => {
            if let Answer::Records(names) = lookup.lookup(ip, "PTR") {
                s.fact("reverse DNS", names.join(", "));
            }
            if let Some((name, org)) = network(web, ip) {
                let held = match (name.is_empty(), org.is_empty()) {
                    (false, false) => format!("{org} ({name})"),
                    (true, false) => org,
                    _ => name,
                };
                s.fact("network", held);
            }
        }
    }
    if v6.records().is_empty() && first.is_some() && !matches!(v6, Answer::Failed(_)) {
        s.info("no IPv6 address");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;
    use crate::model::Level;

    const NOW: i64 = 1_796_947_200; // 2026-12-11

    #[test]
    fn rdap_is_found_for_the_registered_domain() {
        let web = Fake::default();
        web.answer(
            "https://data.iana.org/rdap/dns.json",
            200,
            &[],
            r#"{"services":[[["net","com"],["http://rdap.verisign.com/com/v1/","https://rdap.verisign.com/com/v1/"]],[["org"],["https://rdap.pir.org/"]]]}"#,
        );
        web.answer(
            "https://rdap.verisign.com/com/v1/domain/example.com",
            200,
            &[],
            r#"{"ldhName":"EXAMPLE.COM","status":["client delete prohibited","client transfer prohibited"],
                "events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},
                          {"eventAction":"expiration","eventDate":"2026-12-16T04:00:00Z"}],
                "secureDNS":{"delegationSigned":true},
                "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","RESERVED-IANA"]]]}]}"#,
        );
        let (s, domain) = registration(&web, "www.example.com", NOW);
        assert_eq!(domain.as_deref(), Some("example.com"));
        assert!(s.facts.contains(&("registrar".into(), "RESERVED-IANA".into())));
        assert!(s.facts.contains(&("domain".into(), "example.com".into())));
        let texts: Vec<_> = s.findings.iter().map(|f| (f.level, f.text.as_str())).collect();
        assert!(texts.contains(&(Level::Bad, "the registration expires in 5 days")), "{texts:?}");
        assert!(texts.iter().any(|(l, _)| *l == Level::Good));
        let asked = web.asked.lock().unwrap();
        assert_eq!(asked[1].0, "https://rdap.verisign.com/com/v1/domain/www.example.com");
    }

    #[test]
    fn a_registry_that_refuses_the_longer_name() {
        let web = Fake::default();
        web.answer("https://data.iana.org/rdap/dns.json", 200, &[], r#"{"services":[[["org"],["https://r.example/"]]]}"#);
        web.answer("https://r.example/domain/www.x.org", 400, &[], "");
        web.answer("https://r.example/domain/x.org", 200, &[], r#"{"status":["redemption period"]}"#);
        let (s, domain) = registration(&web, "www.x.org", NOW);
        assert_eq!(domain.as_deref(), Some("x.org"));
        assert_eq!(s.worst(), Some(Level::Bad));
    }

    #[test]
    fn the_domain_without_a_registry() {
        let mut dns = crate::dns::fake::FakeDns::default();
        dns.set("x.de", "NS", &["ns1.x.de"]);
        assert_eq!(zone(&dns, "shop.x.de"), "x.de");
        assert_eq!(zone(&dns, "www.y.de"), "y.de");
    }

    #[test]
    fn a_lookup_that_fails_is_no_missing_address() {
        let mut dns = crate::dns::fake::FakeDns::default();
        dns.answers.insert(("x.org".into(), "A".into()), crate::dns::Answer::Failed("no answer".into()));
        let s = address(&dns, &Fake::default(), "x.org");
        assert!(s.is_unread() && s.findings.is_empty(), "{s:?}");
    }

    #[test]
    fn archive_dates() {
        let web = Fake::default();
        web.answer(
            "https://web.archive.org/cdx/search/cdx?url=example.com&limit=1&fl=timestamp&output=json",
            200,
            &[],
            r#"[["timestamp"],["20020120142510"]]"#,
        );
        assert_eq!(first_archived(&web, "example.com").as_deref(), Some("2002-01-20"));
    }
}
