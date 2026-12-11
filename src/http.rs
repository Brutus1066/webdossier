//! Every web request goes through here: bounded in time and size, and no
//! automatic redirects, so each step of a redirect can be looked at.

use std::io::Read;
use std::time::Duration;

/// Pages and files are only looked at, never kept: their start is enough.
pub const MAX_BODY: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub status: u16,
    /// Lower-case names, in the order sent; a name can come more than once.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Lets tests answer in the network's place.
pub trait Web: Sync {
    fn get(&self, url: &str, headers: &[(&str, &str)], limit: u64) -> Result<Reply, String>;
}

pub struct Https {
    agent: ureq::Agent,
}

impl Https {
    /// `verify: false` reads sites whose certificate is refused, only to look
    /// at them; the TLS section reports the certificate itself.
    pub fn new(timeout: Duration, verify: bool) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .disable_verification(!verify)
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(false)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(timeout))
            .user_agent(concat!(
                "webdossier/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/Brutus1066/webdossier)"
            ))
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl Web for Https {
    fn get(&self, url: &str, headers: &[(&str, &str)], limit: u64) -> Result<Reply, String> {
        let ask = || {
            let mut request = self.agent.get(url);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request.call()
        };
        // Some servers drop a client's extra connections: one more try.
        let response = match ask() {
            Err(ureq::Error::Io(_) | ureq::Error::ConnectionFailed) => {
                std::thread::sleep(Duration::from_millis(1500));
                ask()
            }
            other => other,
        }
        .map_err(connection_error)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = Vec::new();
        // A body cut off early is still worth looking at.
        let _ = response
            .into_body()
            .into_reader()
            .take(limit.min(MAX_BODY))
            .read_to_end(&mut body);
        Ok(Reply {
            status,
            headers,
            body,
        })
    }
}

fn connection_error(error: ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "no answer in time".into(),
        ureq::Error::HostNotFound => "the name does not resolve".into(),
        ureq::Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            "TLS failed: the certificate is refused".into()
        }
        ureq::Error::Io(e) => format!("could not connect ({})", e.kind()),
        ureq::Error::Tls(e) => format!("TLS failed: {e}"),
        ureq::Error::Rustls(e) => format!("TLS failed: {e}"),
        other => format!("could not connect: {other}"),
    }
}

/// Where a redirect points, made absolute.
pub fn location(from: &str, to: &str) -> Option<String> {
    if to.starts_with("https://") || to.starts_with("http://") {
        return Some(to.to_string());
    }
    let scheme_end = from.find("://")? + 3;
    let host_end = from[scheme_end..]
        .find('/')
        .map_or(from.len(), |i| i + scheme_end);
    if let Some(rest) = to.strip_prefix("//") {
        return Some(format!("{}{rest}", &from[..scheme_end]));
    }
    if to.starts_with('/') {
        return Some(format!("{}{to}", &from[..host_end]));
    }
    let dir_end = from
        .rfind('/')
        .filter(|i| *i >= host_end)
        .unwrap_or(from.len());
    Some(format!("{}/{to}", &from[..dir_end]))
}

#[cfg(test)]
pub mod fake {
    //! A network that answers from a list, for tests.

    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Fake {
        /// (exact URL, answer); an answer is used every time it matches.
        pub answers: Mutex<Vec<(String, Result<Reply, String>)>>,
        pub asked: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl Fake {
        pub fn answer(&self, url: &str, status: u16, headers: &[(&str, &str)], body: &str) {
            let reply = Reply {
                status,
                headers: headers
                    .iter()
                    .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
                    .collect(),
                body: body.as_bytes().to_vec(),
            };
            self.answers.lock().unwrap().push((url.into(), Ok(reply)));
        }
    }

    impl Web for Fake {
        fn get(&self, url: &str, headers: &[(&str, &str)], _: u64) -> Result<Reply, String> {
            let sent = headers.iter().map(|(n, v)| format!("{n}: {v}")).collect();
            self.asked.lock().unwrap().push((url.into(), sent));
            let answers = self.answers.lock().unwrap();
            match answers.iter().find(|(u, _)| u == url) {
                Some((_, answer)) => answer.clone(),
                None => Ok(Reply {
                    status: 404,
                    ..Reply::default()
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_targets_are_made_absolute() {
        let from = "https://a.example/x/page?q=1";
        assert_eq!(location(from, "/login").unwrap(), "https://a.example/login");
        assert_eq!(
            location(from, "//b.example/").unwrap(),
            "https://b.example/"
        );
        assert_eq!(location(from, "next").unwrap(), "https://a.example/x/next");
        assert_eq!(
            location("https://a.example", "next").unwrap(),
            "https://a.example/next"
        );
        assert_eq!(
            location(from, "http://c.example/").unwrap(),
            "http://c.example/"
        );
    }
}
