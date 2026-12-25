//! What servers send is not to be trusted: broken input may give odd facts, never a crash.

use webdossier::dns::{Answer, Lookup, doh_answer};
use webdossier::http::{Reply, Web, host_of, location};
use webdossier::{domain, mail, report, web};

const SEEDS: [&str; 10] = [
    "v=spf1 include:a.example ip4:1.2.3.4/33 redirect=b.example a:%{i}.x mx/24//64 -all",
    "v=DMARC1; p=reject; sp=quarantine; t=y; rua=mailto:a@x.org",
    "version: STSv1\r\nmode: enforce\r\nmx: *.x.org\r\nmax_age: 86400\r\n",
    "Contact: mailto:a@x.org\nExpires: 2027-01-01T00:00:00Z\n",
    "User-agent: *\nDisallow: /admin$\nSitemap: https://x.org/s.xml",
    r#"{"Status":0,"Answer":[{"type":16,"data":"\"a\" \"b\""},{"type":15,"data":"10 mx."}]}"#,
    r#"{"ldhName":"X","status":["client hold"],"services":[[["org"],["https://r.example/"]]],"events":[{"eventAction":"expiration","eventDate":"2027-01-01"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","A"]]]}]}"#,
    r#"<title>a</title><meta name="generator" content="WordPress 6">"#,
    "session=a; Secure; SameSite=None",
    "https://x.org:8443/a?b#c",
];
const PIECES: [&str; 14] = ["ü", "é", "日", "\0", ";", "=", ":", ".", "%", "\r\n", "*.", "\"", "99999999999999999999", "//"];

/// Answers every question with the same text.
struct Same(String);

impl Web for Same {
    fn get(&self, _: &str, _: &[(&str, &str)], _: u64) -> Result<Reply, String> {
        let names = ["set-cookie", "server", "content-security-policy", "strict-transport-security", "access-control-allow-origin"];
        Ok(Reply {
            status: 200,
            headers: names.iter().map(|n| (n.to_string(), self.0.clone())).collect(),
            body: self.0.clone().into_bytes(),
        })
    }
}

impl Lookup for Same {
    fn lookup(&self, _: &str, _: &str) -> Answer {
        Answer::Records(vec![self.0.clone()])
    }
}

#[test]
fn broken_input_is_no_crash() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    for _ in 0..1_500 {
        let mut b = SEEDS[random(SEEDS.len())].as_bytes().to_vec();
        for _ in 0..random(5) {
            let at = random(b.len() + 1);
            match random(4) {
                0 => b.truncate(at),
                1 => drop(b.splice(at..at, PIECES[random(PIECES.len())].bytes())),
                2 if at < b.len() => b[at] = random(256) as u8,
                _ => {
                    let end = at + random(b.len() - at + 1);
                    b.drain(at..end);
                }
            }
        }
        let text = String::from_utf8_lossy(&b).into_owned();
        let same = Same(text.clone());
        let _ = (doh_answer(&text, "TXT"), doh_answer(&text, "MX"), host_of(&text), location("https://x.org/a", &text), web::title(&text));
        let reply = same.get("", &[], 0).unwrap();
        let mut sections = vec![
            mail::dns(&same, "x.org"),
            mail::mail(&same, &same, "a.x.org"),
            domain::registration(&same, "www.x.org", 1_800_000_000).0,
            domain::address(&same, &same, "x.org"),
            web::headers(&reply, true),
            web::cors(&same, "https://x.org/"),
            web::files(&same, "https://x.org"),
            web::exposed(&same, "https://x.org"),
            web::site("x.org", Some(web::visit(&same, "http://x.org/")), &web::visit(&same, "https://x.org/")),
        ];
        sections.extend(web::cookies(&reply, true));
        let _ = (domain::first_archived(&same, "x.org"), web::technology(&reply), report::json("x.org", &sections));
        let shown = report::text("x.org", &sections, true);
        assert!(!shown.contains(['\0', '\r']), "{shown:?}");
    }
}
