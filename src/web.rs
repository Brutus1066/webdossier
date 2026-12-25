//! The website: redirects, headers, cookies, CORS, well-known files, files
//! that should not be public, and what it is built with.

use crate::http::{Reply, Web, host_of, location};
use crate::model::Section;
use regex::Regex;
use std::sync::LazyLock;

pub struct Page {
    pub url: String,
    pub reply: Reply,
    /// Every address visited, with its status.
    pub chain: Vec<(String, u16)>,
}

/// Follows a site's redirects by hand, keeping each step.
pub fn visit(web: &dyn Web, start: &str) -> Result<Page, String> {
    let mut url = start.to_string();
    let mut chain = Vec::new();
    for _ in 0..10 {
        let reply = web.get(&url, &[("Accept", "text/html,*/*")], 1024 * 1024)?;
        chain.push((url.clone(), reply.status));
        if matches!(reply.status, 301 | 302 | 303 | 307 | 308)
            && let Some(to) = reply.header("location").and_then(|l| location(&url, l))
        {
            let host = host_of(&to);
            if host != host_of(&url)
                && let Some(why) = web.off_limits(&host)
            {
                return Err(why);
            }
            url = to;
            continue;
        }
        return Ok(Page { url, reply, chain });
    }
    Err("more than 10 redirects".into())
}

static TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());

pub fn title(html: &str) -> Option<String> {
    let raw = TITLE.captures(html)?.get(1)?.as_str();
    let text: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = text.replace("&amp;", "&").replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">");
    (!text.is_empty()).then(|| text.chars().take(120).collect())
}

/// An address without what follows `?`: sign-in pages put one-time tokens there, and reports
/// get shared.
fn shown(address: &str) -> String {
    match address.split_once('?') {
        Some((start, _)) => format!("{start}?..."),
        None => address.to_string(),
    }
}

/// Whether an address belongs to the site that was asked about. A redirect can lead to someone
/// else's site, such as a login service, which nobody allowed us to test.
pub fn is_same_site(host: &str, address: &str) -> bool {
    let bare = host.strip_prefix("www.").unwrap_or(host);
    let there = host_of(address);
    there == bare || there.strip_suffix(bare).is_some_and(|rest| rest.ends_with('.'))
}

/// Why the answer is not the site's own page, when it is not.
pub fn not_the_page(reply: &Reply) -> Option<String> {
    if reply.header("cf-mitigated").is_some() {
        Some("the site answered with a check for bots instead of its page".into())
    } else if reply.status >= 400 {
        Some(format!("the site answered {} instead of its page", reply.status))
    } else {
        None
    }
}

/// `plain` is None when a port was given: http on port 80 is then another matter.
pub fn site(host: &str, plain: Option<Result<Page, String>>, secure: &Result<Page, String>) -> Section {
    let mut s = Section::new("Website");
    let page = match secure {
        Ok(page) => page,
        Err(why) => match &plain {
            Some(Ok(p)) if p.reply.status < 400 => {
                s.fact("address", p.url.clone());
                s.bad(format!("no working https ({why}); the site is only served over plain http"));
                return s;
            }
            _ => return Section::failed("Website", why.clone()),
        },
    };
    s.fact("address", shown(&page.url));
    s.fact("status", page.reply.status.to_string());
    if page.chain.len() > 1 {
        let steps: Vec<String> = page.chain.iter().map(|(u, c)| format!("{} ({c})", shown(u))).collect();
        s.fact("redirects", steps.join(" → "));
    }
    if let Some(t) = title(&page.reply.text()) {
        s.fact("title", t);
    }
    if let Some(server) = page.reply.header("server") {
        s.fact("server", server.to_string());
    }
    if !page.url.starts_with("https://") {
        s.bad("https redirects back to plain http");
    }
    if let Some(why) = not_the_page(&page.reply) {
        s.unread(why);
    }
    let final_host = host_of(&page.url);
    if final_host != host {
        if is_same_site(host, &page.url) {
            s.info(format!("the site lives at {final_host}"));
        } else {
            s.info(format!("it leads to another site ({final_host}), whose headers and cookies are not judged"));
        }
    }
    match plain {
        Some(Ok(p)) if p.url.starts_with("https://") => {
            s.good("plain http redirects to https");
            if p.chain.len() > 1 && p.chain[1].0.starts_with("https://") {
                let first = host_of(&p.chain[1].0);
                if first != host {
                    s.info(format!("http first redirects to another name ({first}), so HSTS for {host} is never set"));
                }
            }
        }
        Some(Ok(p)) if p.reply.status < 400 => s.warn("plain http serves the site without redirecting to https"),
        _ => {}
    }
    s
}

fn hsts(value: &str) -> (u64, bool, bool) {
    let mut age = 0;
    let lower = value.to_ascii_lowercase();
    for part in lower.split(';') {
        if let Some((name, v)) = part.split_once('=')
            && name.trim() == "max-age"
        {
            age = v.trim().trim_matches('"').parse().unwrap_or(0);
        }
    }
    (age, lower.contains("includesubdomains"), lower.contains("preload"))
}

static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+\.\d+").unwrap());

pub fn headers(reply: &Reply, https: bool) -> Section {
    let mut s = Section::new("Security headers");
    let has = |name: &str| reply.header(name).is_some();
    if https {
        match reply.header("strict-transport-security") {
            None => s.warn("no Strict-Transport-Security: every visit can be downgraded to http"),
            Some(value) => {
                let (age, subdomains, preload) = hsts(value);
                s.fact("HSTS", value.to_string());
                if age == 0 {
                    s.warn("HSTS is switched off (max-age=0)");
                } else if age < 15_552_000 {
                    let length = if age >= 86_400 { format!("{} days", age / 86_400) } else { format!("{} minutes", age / 60) };
                    s.warn(format!("HSTS max-age is {length}; six months or more is advised"));
                } else {
                    s.good("HSTS is set");
                }
                if preload && subdomains && age >= 31_536_000 {
                    s.good("HSTS is ready for the browsers' preload list");
                }
            }
        }
    }
    // Several CSP headers are all enforced; the shared rules judge them together.
    let all_csp = reply.all("content-security-policy");
    let joined = all_csp.join(", ");
    let csp = (!all_csp.is_empty()).then_some(joined.as_str());
    match csp {
        None => {
            if has("content-security-policy-report-only") {
                s.warn("Content-Security-Policy is report-only, so it blocks nothing");
            } else {
                s.warn("no Content-Security-Policy: nothing limits injected scripts");
            }
        }
        Some(policy) => {
            s.fact("CSP", policy.chars().take(160).collect::<String>());
            let weak = kindware_core::headers::csp_weaknesses(policy);
            if weak.is_empty() {
                s.good("Content-Security-Policy is set");
            }
            for w in weak {
                if w.contains("eval") {
                    s.info(format!("the CSP says {w}"));
                } else {
                    s.warn(format!("the CSP is weak: {w}"));
                }
            }
        }
    }
    if !kindware_core::headers::frame_protected(reply.header("x-frame-options"), csp) {
        s.warn("no X-Frame-Options or frame-ancestors: other sites can frame it (clickjacking)");
    }
    if reply.header("x-content-type-options").is_none_or(|v| !v.eq_ignore_ascii_case("nosniff")) {
        s.warn("no X-Content-Type-Options: nosniff");
    }
    if !has("referrer-policy") {
        s.info("no Referrer-Policy: full addresses may leak to other sites");
    }
    if !has("permissions-policy") {
        s.info("no Permissions-Policy");
    }
    if let Some(server) = reply.header("server")
        && VERSION.is_match(server)
    {
        s.info(format!("the Server header tells its version: {server}"));
    }
    for leak in kindware_core::headers::LEAKY_HEADERS {
        if let Some(value) = reply.header(leak) {
            s.warn(format!("{leak}: {value} tells attackers what to try"));
        }
    }
    s
}

pub fn cookies(reply: &Reply, https: bool) -> Option<Section> {
    let all = reply.all("set-cookie");
    if all.is_empty() {
        return None;
    }
    let mut s = Section::new("Cookies");
    for cookie in all {
        let mut parts = cookie.split(';');
        let name = parts.next().and_then(|p| p.split('=').next()).unwrap_or("").trim().to_string();
        let flags: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
        let flag = |f: &str| flags.iter().any(|x| x == f || x.starts_with(&format!("{f}=")));
        let mut shown = Vec::new();
        for f in ["secure", "httponly", "samesite"] {
            if flag(f) {
                shown.push(flags.iter().find(|x| x.starts_with(f)).cloned().unwrap_or_default());
            }
        }
        s.fact(&name, if shown.is_empty() { "no flags".into() } else { shown.join(", ") });
        let session = kindware_core::headers::looks_like_session_cookie(&name);
        if https && !flag("secure") {
            if session {
                s.bad(format!("{name} looks like a session cookie and lacks Secure"));
            } else {
                s.warn(format!("{name} lacks Secure"));
            }
        }
        if session && !flag("httponly") {
            s.warn(format!("{name} looks like a session cookie and lacks HttpOnly: scripts can read it"));
        }
        if flags.iter().any(|x| x == "samesite=none") && !flag("secure") {
            s.warn(format!("{name} has SameSite=None without Secure: browsers refuse it"));
        } else if !flag("samesite") {
            s.info(format!("{name} has no SameSite"));
        }
    }
    Some(s)
}

const ORIGIN: &str = "https://webdossier-origin-check.example";

pub fn cors(web: &dyn Web, url: &str) -> Section {
    let mut s = Section::new("CORS");
    let mut tried = 0;
    for origin in [ORIGIN, "null"] {
        let Ok(reply) = web.get(url, &[("Origin", origin)], 4096) else {
            continue;
        };
        tried += 1;
        let allowed = reply.header("access-control-allow-origin").unwrap_or("");
        let credentials = reply.header("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if allowed == origin {
            let who = if origin == "null" { "the null origin (sandboxed pages)" } else { "any origin" };
            if credentials {
                s.bad(format!("it trusts {who} with credentials: any website can read logged-in users' answers"));
            } else {
                s.warn(format!("it echoes {who} back in Access-Control-Allow-Origin"));
            }
            return s;
        }
        if allowed == "*" && origin == ORIGIN {
            s.fact("allows", "every origin (*), without credentials");
        }
    }
    if tried > 0 && s.findings.is_empty() {
        s.good("it does not trust other websites' origins");
    } else if tried == 0 {
        return Section::failed("CORS", "could not ask");
    }
    s
}

fn is_html(body: &[u8]) -> bool {
    let start = String::from_utf8_lossy(&body[..body.len().min(512)]).to_ascii_lowercase();
    let start = start.trim_start();
    start.starts_with("<!doctype") || start.starts_with("<html") || start.contains("<head") || start.contains("<body")
}

/// A text file, or None when the site has none there. An error when the answer does not say.
fn read(web: &dyn Web, url: &str, limit: u64) -> Result<Option<Reply>, String> {
    let reply = web.get(url, &[], limit)?;
    if !is_an_answer(&reply) {
        return Err(format!("the site answered {}", reply.status));
    }
    Ok((reply.status == 200 && !is_html(&reply.body)).then_some(reply))
}

/// Whether the site itself answered. "Slow down", a server error or a check for bots says
/// nothing about the file.
fn is_an_answer(reply: &Reply) -> bool {
    reply.status < 500 && reply.status != 429 && reply.header("cf-mitigated").is_none()
}

static INTERESTING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|[/._-])(admin|administrator|api|internal|private|backups?|staging|dev|test|debug|config|secrets?|login|dashboard|uploads?|old|tmp|graphql|console|manage|wp-admin)([/._?$-]|$)")
        .unwrap()
});

pub fn files(web: &dyn Web, base: &str) -> Section {
    let mut s = Section::new("Files");
    let robots = read(web, &format!("{base}/robots.txt"), 256 * 1024);
    if let Err(why) = &robots {
        s.unread(format!("robots.txt: {why}"));
    } else if let Ok(Some(reply)) = &robots {
        let text = reply.text();
        let disallowed: Vec<&str> = text
            .lines()
            .filter_map(|l| {
                let (key, value) = l.split_once(':')?;
                key.trim().eq_ignore_ascii_case("disallow").then(|| value.trim())
            })
            .filter(|v| !v.is_empty() && *v != "/")
            .collect();
        let mut interesting: Vec<&str> = disallowed.iter().copied().filter(|p| INTERESTING.is_match(p)).collect();
        let mut seen = std::collections::BTreeSet::new();
        interesting.retain(|p| seen.insert(p.trim_end_matches('$')));
        s.fact("robots.txt", format!("{} disallowed paths", disallowed.len()));
        if !interesting.is_empty() {
            let more = interesting.len().saturating_sub(10);
            let mut list = interesting.iter().take(10).copied().collect::<Vec<_>>().join("  ");
            if more > 0 {
                list.push_str(&format!("  (+{more})"));
            }
            s.fact("worth a look", list);
        }
        let sitemaps: Vec<&str> = text
            .lines()
            .filter_map(|l| {
                let (key, value) = l.split_once(':')?;
                key.trim().eq_ignore_ascii_case("sitemap").then(|| value.trim())
            })
            .collect();
        s.fact("sitemaps", sitemaps.join(", "));
    } else {
        s.fact("robots.txt", "none");
    }

    let mut security = None;
    let mut unread = None;
    for path in ["/.well-known/security.txt", "/security.txt"] {
        match read(web, &format!("{base}{path}"), 64 * 1024) {
            Ok(Some(reply)) if reply.text().to_ascii_lowercase().contains("contact:") => {
                security = Some((path, reply.text()));
                break;
            }
            Ok(_) => {}
            Err(why) => unread = Some(why),
        }
    }
    match security {
        None if unread.is_some() => s.unread(format!("security.txt: {}", unread.unwrap_or_default())),
        None => s.info("no security.txt: researchers have no clear way to report problems"),
        Some((path, text)) => {
            let field = |name: &str| {
                text.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                })
            };
            s.fact("security.txt", path.to_string());
            if let Some(contact) = field("contact") {
                s.fact("report to", contact);
            }
            if let Some(policy) = field("policy") {
                s.fact("policy", policy);
            }
            match field("expires").and_then(|e| e.parse::<jiff::Timestamp>().ok()) {
                Some(when) if when < jiff::Timestamp::now() => s.warn("security.txt has expired (its Expires date has passed)"),
                Some(_) => s.good("security.txt says where to report problems"),
                None => s.info("security.txt has no valid Expires date, which RFC 9116 requires"),
            }
            if path == "/security.txt" {
                s.info("security.txt belongs in /.well-known/");
            }
        }
    }
    s
}

/// A file that should not be public, recognised by what is in it, never by
/// the status code alone.
struct Exposed {
    path: &'static str,
    what: &'static str,
    severe: bool,
    looks_right: fn(&[u8]) -> bool,
}

fn text_has(body: &[u8], needles: &[&str]) -> bool {
    !is_html(body) && {
        let text = String::from_utf8_lossy(body);
        needles.iter().all(|n| text.contains(n))
    }
}

static ENV_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=").unwrap());
static SHA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{40}\s*$").unwrap());

const EXPOSED: &[Exposed] = &[
    Exposed {
        path: "/.git/HEAD",
        what: "a Git repository: its source code and history can be downloaded",
        severe: true,
        looks_right: |b| {
            let t = String::from_utf8_lossy(b);
            t.starts_with("ref: refs/") || SHA.is_match(&t)
        },
    },
    Exposed {
        path: "/.git/config",
        what: "Git settings, often with repository addresses and tokens",
        severe: true,
        looks_right: |b| text_has(b, &["[core]"]),
    },
    Exposed { path: "/.svn/wc.db", what: "a Subversion working copy", severe: true, looks_right: |b| b.starts_with(b"SQLite format 3") },
    Exposed {
        path: "/.hg/requires",
        what: "a Mercurial repository",
        severe: true,
        looks_right: |b| text_has(b, &["revlogv1"]) || text_has(b, &["share-safe"]),
    },
    Exposed {
        path: "/.env",
        what: "an environment file, usually holding passwords and keys",
        severe: true,
        looks_right: |b| !is_html(b) && ENV_LINE.find_iter(&String::from_utf8_lossy(b)).count() >= 2,
    },
    Exposed {
        path: "/.npmrc",
        what: "an npm settings file with a login token",
        severe: true,
        looks_right: |b| text_has(b, &["_authToken"]),
    },
    Exposed { path: "/.aws/credentials", what: "AWS keys", severe: true, looks_right: |b| text_has(b, &["aws_access_key_id"]) },
    Exposed {
        path: "/.vscode/sftp.json",
        what: "an editor's upload settings, often with a password",
        severe: true,
        looks_right: |b| text_has(b, &["\"host\"", "\"username\""]),
    },
    Exposed {
        path: "/wp-config.php.bak",
        what: "a copy of WordPress's settings with the database password",
        severe: true,
        looks_right: |b| text_has(b, &["DB_PASSWORD"]),
    },
    Exposed {
        path: "/wp-config.php~",
        what: "a copy of WordPress's settings with the database password",
        severe: true,
        looks_right: |b| text_has(b, &["DB_PASSWORD"]),
    },
    Exposed {
        path: "/backup.sql",
        what: "a database dump",
        severe: true,
        looks_right: |b| text_has(b, &["CREATE TABLE"]) || text_has(b, &["INSERT INTO"]),
    },
    Exposed {
        path: "/dump.sql",
        what: "a database dump",
        severe: true,
        looks_right: |b| text_has(b, &["CREATE TABLE"]) || text_has(b, &["INSERT INTO"]),
    },
    Exposed { path: "/backup.zip", what: "a backup archive", severe: true, looks_right: |b| b.starts_with(b"PK\x03\x04") },
    Exposed {
        path: "/actuator/env",
        what: "Spring Boot's environment, with settings and often secrets",
        severe: true,
        looks_right: |b| text_has(b, &["propertySources"]),
    },
    Exposed {
        path: "/.DS_Store",
        what: "a macOS folder index that lists file names",
        severe: false,
        looks_right: |b| b.len() > 8 && b[..8] == [0, 0, 0, 1, b'B', b'u', b'd', b'1'],
    },
    Exposed {
        path: "/server-status",
        what: "Apache's status page, showing visitors and requests",
        severe: false,
        looks_right: |b| String::from_utf8_lossy(b).contains("Apache Server Status"),
    },
    Exposed {
        path: "/phpinfo.php",
        what: "phpinfo(), showing the server's whole setup",
        severe: false,
        looks_right: |b| String::from_utf8_lossy(b).contains("<title>PHP ") && String::from_utf8_lossy(b).contains("phpinfo()"),
    },
    Exposed {
        path: "/info.php",
        what: "phpinfo(), showing the server's whole setup",
        severe: false,
        looks_right: |b| String::from_utf8_lossy(b).contains("<title>PHP ") && String::from_utf8_lossy(b).contains("phpinfo()"),
    },
    Exposed { path: "/docker-compose.yml", what: "Docker Compose settings", severe: false, looks_right: |b| text_has(b, &["services:"]) },
    Exposed {
        path: "/crossdomain.xml",
        what: "a Flash policy that lets every site read it",
        severe: false,
        looks_right: |b| text_has(b, &["allow-access-from domain=\"*\""]),
    },
    Exposed {
        path: "/package.json",
        what: "the site's npm dependency list (check it with depclaim)",
        severe: false,
        looks_right: |b| text_has(b, &["\"dependencies\""]) && b.trim_ascii_start().starts_with(b"{"),
    },
    Exposed {
        path: "/composer.json",
        what: "the site's PHP dependency list (check it with depclaim)",
        severe: false,
        looks_right: |b| text_has(b, &["\"require\""]) && b.trim_ascii_start().starts_with(b"{"),
    },
];

pub fn exposed(web: &dyn Web, base: &str) -> Section {
    let mut s = Section::new("Exposed files");
    let next = std::sync::Mutex::new(0usize);
    let found = std::sync::Mutex::new(Vec::new());
    let unread = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                loop {
                    let index = {
                        let mut n = next.lock().unwrap();
                        *n += 1;
                        *n - 1
                    };
                    let Some(item) = EXPOSED.get(index) else {
                        break;
                    };
                    let url = format!("{base}{}", item.path);
                    match web.get(&url, &[], 64 * 1024) {
                        Ok(reply) if reply.status == 200 && (item.looks_right)(&reply.body) => found.lock().unwrap().push(index),
                        Ok(reply) if is_an_answer(&reply) => {}
                        Ok(reply) => unread.lock().unwrap().push(format!("answered {}", reply.status)),
                        Err(why) => unread.lock().unwrap().push(why),
                    }
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap();
    found.sort();
    let unread = unread.into_inner().unwrap();
    if unread.len() == EXPOSED.len() {
        return Section::failed("Exposed files", unread[0].clone());
    }
    if let Some(why) = unread.first() {
        s.unread(format!("{} of {} files: {why}", unread.len(), EXPOSED.len()));
    }
    let git = found.iter().any(|i| EXPOSED[*i].path == "/.git/HEAD");
    for index in found {
        let item = &EXPOSED[index];
        if git && item.path == "/.git/config" {
            continue;
        }
        let text = format!("{}{} is public: {}", base, item.path, item.what);
        if item.severe {
            s.bad(text);
        } else {
            s.warn(text);
        }
    }
    if s.findings.is_empty() && !s.is_unread() {
        s.good(format!("none of {} well-known sensitive files are public", EXPOSED.len()));
    }
    s
}

/// (name, where to look, pattern)
const TECH: &[(&str, &str, &str)] = &[
    ("Cloudflare", "header", r"(?i)^server: cloudflare|^cf-ray:"),
    ("Fastly", "header", r"(?i)^x-served-by: cache-|^fastly-"),
    ("Akamai", "header", r"(?i)^server: akamai|^x-akamai"),
    ("Amazon CloudFront", "header", r"(?i)^via: .*cloudfront|^x-amz-cf-id:"),
    ("Amazon S3", "header", r"(?i)^server: amazons3"),
    ("Vercel", "header", r"(?i)^server: vercel|^x-vercel-id:"),
    ("Netlify", "header", r"(?i)^server: netlify|^x-nf-request-id:"),
    ("GitHub Pages", "header", r"(?i)^server: github\.com"),
    ("Google", "header", r"(?i)^server: (gws|gse|esf|google frontend)"),
    ("nginx", "header", r"(?i)^server: nginx"),
    ("Apache", "header", r"(?i)^server: apache"),
    ("Microsoft IIS", "header", r"(?i)^server: microsoft-iis"),
    ("LiteSpeed", "header", r"(?i)^server: litespeed"),
    ("Caddy", "header", r"(?i)^server: caddy"),
    ("Envoy", "header", r"(?i)^server: envoy"),
    ("PHP", "header", r"(?i)^x-powered-by: php|^set-cookie: phpsessid="),
    ("ASP.NET", "header", r"(?i)^x-powered-by: asp\.net|^x-aspnet-version:|^set-cookie: asp\.net_sessionid="),
    ("Express", "header", r"(?i)^x-powered-by: express"),
    ("Next.js", "header", r"(?i)^x-powered-by: next\.js|^x-nextjs-"),
    ("Java", "header", r"(?i)^set-cookie: jsessionid="),
    ("Laravel", "header", r"(?i)^set-cookie: laravel_session="),
    ("Django", "header", r"(?i)^set-cookie: csrftoken="),
    ("Ruby on Rails", "header", r"(?i)^set-cookie: _[a-z0-9_]+_session=|^x-runtime:"),
    ("Shopify", "header", r"(?i)^x-shopid:|^x-shopify-"),
    ("Wix", "header", r"(?i)^x-wix-"),
    ("Squarespace", "header", r"(?i)^server: squarespace"),
    ("Varnish", "header", r"(?i)^x-varnish:|^via: .*varnish"),
    ("WordPress", "body", r"(?i)/wp-content/|/wp-includes/"),
    ("Drupal", "body", r#"(?i)Drupal\.settings|/sites/default/files/|data-drupal-"#),
    ("Joomla", "body", r#"(?i)/media/jui/|content="Joomla"#),
    ("Ghost", "body", r#"(?i)content="Ghost \d"#),
    ("Next.js", "body", r"/_next/static/"),
    ("Nuxt", "body", r"/_nuxt/|window\.__NUXT__"),
    ("Gatsby", "body", r"___gatsby"),
    ("Astro", "body", r#"(?i)content="Astro v|astro-island"#),
    ("React", "body", r"data-reactroot|react-dom[^\s>]*\.js"),
    ("Vue.js", "body", r"data-v-[0-9a-f]{8}|/vue[^\s>]*\.js"),
    ("Angular", "body", r#"ng-version="|\sng-app[=>\s]"#),
    ("Svelte", "body", r#"class="[^"]*\bsvelte-[a-z0-9]{5,7}\b"#),
    ("jQuery", "body", r"/jquery([.-][0-9.]+)?(\.slim)?(\.min)?\.js"),
    ("Bootstrap", "body", r"/bootstrap(\.bundle)?(\.min)?\.(css|js)"),
    ("Tailwind CSS", "body", r"cdn\.tailwindcss\.com|/tailwind[^\s>]*\.(css|js)"),
    ("Google Analytics", "body", r"googletagmanager\.com/gtag|google-analytics\.com/"),
    ("Google Tag Manager", "body", r"googletagmanager\.com/gtm\.js"),
    ("Plausible", "body", r"plausible\.io/js"),
    ("Hotjar", "body", r"static\.hotjar\.com"),
    ("Sentry", "body", r"\.sentry-cdn\.com/|\.ingest(\.[a-z]+)?\.sentry\.io"),
    ("Stripe", "body", r"js\.stripe\.com"),
    ("reCAPTCHA", "body", r"google\.com/recaptcha"),
    ("hCaptcha", "body", r"hcaptcha\.com"),
    ("Cloudflare Turnstile", "body", r"challenges\.cloudflare\.com/turnstile"),
    ("Intercom", "body", r"widget\.intercom\.io"),
    ("HubSpot", "body", r"js\.hs-scripts\.com|hs-analytics"),
];

static TECH_RES: LazyLock<Vec<(&'static str, &'static str, Regex)>> =
    LazyLock::new(|| TECH.iter().map(|(n, w, p)| (*n, *w, Regex::new(p).unwrap())).collect());

static GENERATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']"#).unwrap());

pub fn technology(reply: &Reply) -> Vec<String> {
    let header_lines: Vec<String> = reply.headers.iter().map(|(n, v)| format!("{n}: {v}")).collect();
    let body = reply.text();
    let mut found: Vec<String> = Vec::new();
    for (name, place, re) in TECH_RES.iter() {
        let hit = if *place == "header" { header_lines.iter().any(|l| re.is_match(l)) } else { re.is_match(&body) };
        if hit && !found.iter().any(|f| f == name) {
            found.push(name.to_string());
        }
    }
    if let Some(generator) = GENERATOR.captures(&body) {
        // "InterRed, http://www.interred.de, InterRed GmbH" is one product.
        let g = generator[1].split(',').next().unwrap_or("").trim().to_string();
        if !g.is_empty() && !g.contains("://") && !found.iter().any(|f| g.starts_with(f.as_str())) {
            found.push(g);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Https;
    use crate::http::fake::Fake;
    use crate::model::Level;

    fn reply(headers: &[(&str, &str)], body: &str) -> Reply {
        Reply {
            status: 200,
            headers: headers.iter().map(|(n, v)| (n.to_ascii_lowercase(), v.to_string())).collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn security_headers_are_judged() {
        let good = reply(
            &[
                ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ],
            "",
        );
        assert_eq!(headers(&good, true).worst(), Some(Level::Good));
        let off = headers(&reply(&[("Strict-Transport-Security", "max-age = 0")], ""), true);
        assert!(off.findings.iter().any(|f| f.text.contains("switched off")));
        let bad = reply(&[("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/7.4.3")], "");
        let s = headers(&bad, true);
        assert_eq!(s.worst(), Some(Level::Warn));
        assert!(s.findings.iter().any(|f| f.text.contains("PHP/7.4.3")));
        let inline = reply(&[("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")], "");
        assert!(headers(&inline, true).findings.iter().any(|f| f.text.contains("inline scripts")));
    }

    #[test]
    fn csp_rules_come_from_the_shared_core() {
        let warns = |hs: &[(&str, &str)]| headers(&reply(hs, ""), true).findings.iter().any(|f| f.text.contains("CSP is weak"));
        // a hash makes browsers ignore 'unsafe-inline'
        assert!(!warns(&[("Content-Security-Policy", "script-src 'sha256-abc' 'unsafe-inline'")]));
        // two headers are both enforced: the strict one holds
        assert!(!warns(&[("Content-Security-Policy", "script-src *"), ("Content-Security-Policy", "default-src 'self'"),]));
        assert!(warns(&[("Content-Security-Policy", "script-src https:")]));
        // frame-ancestors only counts as a directive, not as any text
        let f = headers(&reply(&[("Content-Security-Policy", "default-src 'self' https://frame-ancestors.example")], ""), true);
        assert!(f.findings.iter().any(|f| f.text.contains("clickjacking")));
    }

    #[test]
    fn cookies_flags() {
        let r = reply(&[("Set-Cookie", "sessionid=abc; Path=/"), ("Set-Cookie", "theme=dark; Secure; SameSite=Lax")], "");
        let s = cookies(&r, true).unwrap();
        assert!(s.findings.iter().any(|f| f.level == Level::Bad && f.text.contains("sessionid")));
        assert!(!s.findings.iter().any(|f| f.text.contains("theme lacks")));
    }

    #[test]
    fn cors_reflection_with_credentials_is_bad() {
        let web = Fake::default();
        web.answer(
            "https://api.example/",
            200,
            &[("Access-Control-Allow-Origin", ORIGIN), ("Access-Control-Allow-Credentials", "true")],
            "",
        );
        let s = cors(&web, "https://api.example/");
        assert_eq!(s.worst(), Some(Level::Bad));
        let asked = web.asked.lock().unwrap();
        assert_eq!(asked[0].1, [format!("Origin: {ORIGIN}")]);
    }

    #[test]
    fn exposed_files_need_the_right_content() {
        let web = Fake::default();
        web.answer("https://x.example/.git/HEAD", 200, &[], "ref: refs/heads/main\n");
        web.answer("https://x.example/.git/config", 200, &[], "[core]\n\tbare = false\n");
        // A site that answers every address with its home page.
        web.answer("https://x.example/.env", 200, &[], "<!doctype html><html><body>APP_KEY=1\nDB=2</body>");
        web.answer("https://x.example/package.json", 200, &[], "{\"name\":\"x\",\"dependencies\":{}}");
        let s = exposed(&web, "https://x.example");
        let texts: Vec<_> = s.findings.iter().map(|f| (f.level, f.text.clone())).collect();
        assert_eq!(texts.len(), 2, "{texts:?}");
        assert!(texts[0].1.contains(".git/HEAD") && texts[0].0 == Level::Bad);
        assert!(texts[1].1.contains("depclaim") && texts[1].0 == Level::Warn);
    }

    #[test]
    fn a_site_that_blocks_is_not_a_clean_one() {
        let web = Fake::default();
        for item in EXPOSED.iter().skip(1) {
            web.answer(&format!("https://x.example{}", item.path), 429, &[], "slow down");
        }
        web.answer("https://x.example/robots.txt", 503, &[], "");
        web.answer("https://x.example/.well-known/security.txt", 403, &[("cf-mitigated", "challenge")], "");
        let s = exposed(&web, "https://x.example");
        assert!(s.findings.is_empty() && s.unread == ["21 of 22 files: answered 429"], "{s:?}");
        let s = files(&web, "https://x.example");
        assert!(s.findings.is_empty() && s.unread.len() == 2, "{s:?}");
        assert!(not_the_page(&reply(&[], "")).is_none());
        assert!(not_the_page(&reply(&[("cf-mitigated", "challenge")], "")).is_some());
    }

    #[test]
    fn someone_elses_site_is_told_apart() {
        for (address, same) in [
            ("https://x.example/", true),
            ("https://www.x.example:8443/a", true),
            ("https://login.other.example/x.example", false),
            ("https://notx.example/", false),
        ] {
            assert_eq!(is_same_site("www.x.example", address), same, "{address}");
        }
    }

    #[test]
    fn a_sign_in_token_is_not_shown() {
        let web = Fake::default();
        web.answer("https://x.example/", 302, &[("Location", "https://login.other.example/in?token=secret")], "");
        web.answer("https://login.other.example/in?token=secret", 200, &[], "<title>Sign in</title>");
        let s = site("x.example", None, &visit(&web, "https://x.example/"));
        assert!(!format!("{s:?}").contains("secret"), "{s:?}");
        assert!(s.findings.iter().any(|f| f.text.contains("another site (login.other.example)")));
    }

    #[test]
    fn a_redirect_into_the_local_network_is_not_followed() {
        let web = Https::new(std::time::Duration::from_secs(1), true);
        for host in ["127.0.0.1", "[::1]", "169.254.169.254", "10.0.0.1"] {
            assert!(web.off_limits(host).is_some(), "{host}");
        }
        assert!(web.off_limits("93.184.215.14").is_none());
    }

    #[test]
    fn a_word_on_the_page_is_no_technology() {
        let page = reply(&[], r#"<p>We like tailwind, sentry.io, react-dom, ng-apple and svelte-something-else.</p>"#);
        assert!(technology(&page).is_empty(), "{:?}", technology(&page));
        let page = reply(
            &[],
            r#"<script src="/js/jquery-3.7.1.min.js"></script><link href="/css/bootstrap.min.css"><i class="a svelte-1x2y3z4">"#,
        );
        assert_eq!(technology(&page), ["Svelte", "jQuery", "Bootstrap"]);
    }

    #[test]
    fn files_and_security_txt() {
        let web = Fake::default();
        web.answer(
            "https://x.example/robots.txt",
            200,
            &[],
            "User-agent: *\nDisallow: /admin/\nDisallow: /search\nDisallow: /api/internal\nSitemap: https://x.example/sitemap.xml\n",
        );
        web.answer(
            "https://x.example/.well-known/security.txt",
            200,
            &[],
            "Contact: mailto:security@x.example\nExpires: 2020-01-01T00:00:00Z\n",
        );
        let s = files(&web, "https://x.example");
        assert!(s.facts.contains(&("worth a look".into(), "/admin/  /api/internal".into())), "{:?}", s.facts);
        assert!(s.findings.iter().any(|f| f.text.contains("expired")));
        for (path, hit) in
            [("/composer/Scaffold/README.md", false), ("/old/", true), ("/api", true), ("/apiary", false), ("/wp-admin/", true)]
        {
            assert_eq!(INTERESTING.is_match(path), hit, "{path}");
        }
    }

    #[test]
    fn technology_and_titles() {
        let r = reply(
            &[("Server", "cloudflare"), ("Set-Cookie", "laravel_session=x")],
            r#"<html><head><title> My  Shop &amp; Co </title><meta name="generator" content="WordPress 6.4"><link href="/wp-content/x.css"></head>"#,
        );
        assert_eq!(technology(&r), ["Cloudflare", "Laravel", "WordPress"]);
        assert_eq!(title(&r.text()).as_deref(), Some("My Shop & Co"));
    }

    #[test]
    fn redirects_are_followed_and_kept() {
        let web = Fake::default();
        web.answer("http://x.example/", 301, &[("Location", "https://x.example/")], "");
        web.answer("https://x.example/", 302, &[("Location", "/home")], "");
        web.answer("https://x.example/home", 200, &[], "<title>Home</title>");
        let page = visit(&web, "http://x.example/").unwrap();
        assert_eq!(page.url, "https://x.example/home");
        assert_eq!(page.chain.len(), 3);
        let secure = visit(&web, "https://x.example/");
        let s = site("x.example", Some(Ok(page)), &secure);
        assert!(s.findings.iter().any(|f| f.text.contains("redirects to https")));
    }
}
