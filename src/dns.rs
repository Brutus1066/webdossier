//! DNS through the system's own servers, with fixed time limits.

use std::net::IpAddr;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Records(Vec<String>),
    /// The name exists but has no records of this kind.
    Empty,
    /// The name does not exist.
    Missing,
    Failed(String),
}

impl Answer {
    pub fn records(&self) -> &[String] {
        match self {
            Self::Records(r) => r,
            _ => &[],
        }
    }
}

/// Lets tests answer in the resolver's place.
pub trait Lookup: Sync {
    /// Record kinds: A, AAAA, NS, MX, TXT, CAA, CNAME, PTR.
    fn lookup(&self, name: &str, kind: &str) -> Answer;
}

pub struct SystemDns {
    resolver: hickory_resolver::TokioResolver,
    runtime: tokio::runtime::Runtime,
    /// For answers too big for UDP on networks that block DNS over TCP.
    doh: ureq::Agent,
}

impl SystemDns {
    pub fn new() -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("could not start DNS lookups: {e}"))?;
        let resolver = runtime.block_on(async {
            let mut builder = hickory_resolver::Resolver::builder_tokio()
                .map_err(|e| format!("could not read the DNS settings: {e}"))?;
            let options = builder.options_mut();
            options.timeout = TIMEOUT;
            options.attempts = 2;
            options.ndots = 0;
            // Big TXT answers (SPF, verifications) fit in one UDP reply; many
            // home routers do not answer DNS over TCP.
            options.edns0 = true;
            builder
                .build()
                .map_err(|e| format!("could not start DNS lookups: {e}"))
        })?;
        let doh = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(TIMEOUT * 2))
            .build()
            .into();
        Ok(Self {
            resolver,
            runtime,
            doh,
        })
    }
}

const DOH: &str = "https://cloudflare-dns.com/dns-query";

/// Reads a DNS-over-HTTPS JSON answer.
pub fn doh_answer(body: &str, kind: &str) -> Answer {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body) else {
        return Answer::Failed("an unreadable DNS-over-HTTPS answer".into());
    };
    let code = match kind {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "CAA" => 257,
        _ => 0,
    };
    match json["Status"].as_u64() {
        Some(0) => {}
        Some(3) => return Answer::Missing,
        _ => return Answer::Failed("the DNS-over-HTTPS service could not answer".into()),
    }
    let mut records: Vec<String> = json["Answer"]
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|r| r["type"].as_u64() == Some(code))
        .filter_map(|r| r["data"].as_str())
        .map(|data| match kind {
            // "part one" "part two" is one record.
            "TXT" => data
                .trim()
                .trim_matches('"')
                .split("\" \"")
                .collect::<String>()
                .replace("\\\"", "\""),
            "NS" | "CNAME" | "PTR" => host(data),
            "MX" => match data.split_once(' ') {
                Some((pref, name)) => format!("{pref} {}", exchange(name)),
                None => data.to_string(),
            },
            _ => data.to_string(),
        })
        .collect();
    records.sort();
    records.dedup();
    if records.is_empty() {
        Answer::Empty
    } else {
        Answer::Records(records)
    }
}

impl SystemDns {
    fn over_https(&self, name: &str, kind: &str) -> Answer {
        let response = self
            .doh
            .get(DOH)
            .query("name", name)
            .query("type", kind)
            .header("Accept", "application/dns-json")
            .call();
        match response {
            Ok(mut r) => match r.body_mut().read_to_string() {
                Ok(body) => doh_answer(&body, kind),
                Err(_) => Answer::Failed("the DNS-over-HTTPS answer was cut off".into()),
            },
            Err(e) => Answer::Failed(format!("DNS-over-HTTPS failed: {e}")),
        }
    }
}

impl Lookup for SystemDns {
    fn lookup(&self, name: &str, kind: &str) -> Answer {
        let answer = self.system(name, kind);
        match &answer {
            // Long answers get cut short, time out or fail on some networks
            // (home routers, WSL); DNS-over-HTTPS gets through.
            Answer::Failed(_) if kind != "PTR" => match self.over_https(name, kind) {
                Answer::Failed(_) => answer,
                other => other,
            },
            _ => answer,
        }
    }
}

impl SystemDns {
    fn system(&self, name: &str, kind: &str) -> Answer {
        use hickory_resolver::net::{DnsError, NetError};
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::{RData, RecordType};

        let kind = match kind {
            "A" => RecordType::A,
            "AAAA" => RecordType::AAAA,
            "NS" => RecordType::NS,
            "MX" => RecordType::MX,
            "TXT" => RecordType::TXT,
            "CAA" => RecordType::CAA,
            "CNAME" => RecordType::CNAME,
            "PTR" => RecordType::PTR,
            other => return Answer::Failed(format!("unknown record kind {other}")),
        };
        let query = if kind == RecordType::PTR {
            match name.parse::<IpAddr>() {
                Ok(ip) => hickory_resolver::proto::rr::Name::from(ip),
                Err(_) => return Answer::Failed("not an address".into()),
            }
        } else {
            match hickory_resolver::proto::rr::Name::from_ascii(format!("{name}.")) {
                Ok(fqdn) => fqdn,
                Err(_) => return Answer::Failed("not a valid name".into()),
            }
        };
        let resolver = self.resolver.clone();
        let result = self.runtime.block_on(async move {
            tokio::time::timeout(TIMEOUT * 3, resolver.lookup(query, kind)).await
        });
        match result {
            Ok(Ok(found)) => {
                let mut records: Vec<String> = found
                    .answers()
                    .iter()
                    .filter(|r| r.record_type() == kind)
                    .map(|r| match &r.data {
                        RData::A(a) => a.0.to_string(),
                        RData::AAAA(a) => a.0.to_string(),
                        RData::NS(n) => host(&n.0.to_ascii()),
                        RData::CNAME(n) => host(&n.0.to_ascii()),
                        RData::PTR(n) => host(&n.0.to_ascii()),
                        RData::MX(mx) => {
                            format!("{} {}", mx.preference, exchange(&mx.exchange.to_ascii()))
                        }
                        RData::TXT(txt) => txt
                            .txt_data
                            .iter()
                            .map(|part| String::from_utf8_lossy(part).into_owned())
                            .collect::<String>(),
                        other => other.to_string(),
                    })
                    .collect();
                records.sort();
                records.dedup();
                if records.is_empty() {
                    Answer::Empty
                } else {
                    Answer::Records(records)
                }
            }
            Ok(Err(NetError::Dns(DnsError::NoRecordsFound(none)))) => {
                if none.response_code == ResponseCode::NXDomain {
                    Answer::Missing
                } else {
                    Answer::Empty
                }
            }
            Ok(Err(e)) => Answer::Failed(format!("lookup failed: {e}")),
            Err(_) => Answer::Failed("no answer in time".into()),
        }
    }
}

fn host(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// An MX exchange; "." is a null MX, which says no mail is accepted.
fn exchange(name: &str) -> String {
    let h = host(name);
    if h.is_empty() { ".".into() } else { h }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_over_https_answers() {
        let body = r#"{"Status":0,"Answer":[
            {"name":"github.com","type":16,"data":"\"v=spf1 ip4:192.30.252.0/22 include:_netblocks.google.com \" \"-all\""},
            {"name":"github.com","type":16,"data":"\"MS=ms58704441\""},
            {"name":"github.com","type":5,"data":"other.example."}]}"#;
        assert_eq!(
            doh_answer(body, "TXT"),
            Answer::Records(vec![
                "MS=ms58704441".into(),
                "v=spf1 ip4:192.30.252.0/22 include:_netblocks.google.com -all".into()
            ])
        );
        assert_eq!(doh_answer(r#"{"Status":3}"#, "TXT"), Answer::Missing);
        assert_eq!(
            doh_answer(
                r#"{"Status":0,"Answer":[{"type":15,"data":"10 MX.Example.COM."}]}"#,
                "MX"
            ),
            Answer::Records(vec!["10 mx.example.com".into()])
        );
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct FakeDns {
        pub answers: BTreeMap<(String, String), Answer>,
    }

    impl FakeDns {
        pub fn set(&mut self, name: &str, kind: &str, records: &[&str]) {
            let answer = if records.is_empty() {
                Answer::Empty
            } else {
                Answer::Records(records.iter().map(|r| r.to_string()).collect())
            };
            self.answers.insert((name.into(), kind.into()), answer);
        }
    }

    impl Lookup for FakeDns {
        fn lookup(&self, name: &str, kind: &str) -> Answer {
            self.answers
                .get(&(name.to_string(), kind.to_string()))
                .cloned()
                .unwrap_or(Answer::Empty)
        }
    }
}
