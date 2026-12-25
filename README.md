# webdossier

[![RepoShine 100/100](https://img.shields.io/badge/RepoShine-100%2F100-0b6e7a)](https://kindware.dev/reposhine/?repo=Brutus1066/webdossier)

Everything about a website in one command: DNS, email security, TLS, headers, cookies, CORS, exposed files, domain registration and more. No API keys.

![webdossier looking at example.com](https://raw.githubusercontent.com/Brutus1066/webdossier/main/docs/webdossier.png)

The first thing to do with any site, whether you are checking your own or starting on a bug bounty target, is to find out what it is: who registered it, where it is hosted, whether its mail can be forged, how good its TLS is, which headers it forgets, and whether it left its `.git` folder public. That usually takes a dozen tools and websites. webdossier does it in one command, in a few seconds, from one program. There is no server to host, no Docker and no API keys.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/webdossier/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/webdossier/main/install.sh | sh
```

Both check the download's SHA-256 and put `webdossier` on your PATH. Or use `cargo install webdossier --locked` with Rust 1.89 or newer. Every release file has a signed build attestation: `gh attestation verify FILE --repo Brutus1066/webdossier`.

## Usage

```sh
webdossier example.com
webdossier https://shop.example.com:8443      # any address works; the path is ignored
webdossier example.com example.org            # several at once
webdossier example.com --verbose              # notes too, not only problems and warnings
webdossier example.com --passive              # no exposed-file or CORS checks
webdossier example.com --json
webdossier example.com --fail-on bad          # exit 1 on problems, for CI
```

`✗` is a problem, `!` a warning, `✓` something done right and `·` a note (shown with `--verbose`). `?` is something that could not be checked, with the reason: it never counts as good.

Exit codes, the same in every Kindware tool: `0` fine, `1` something at `--fail-on` or worse, `2` something could not be checked.

## What it looks at

| Section | What |
|---|---|
| Domain | Registrar, registration, expiry, status, transfer lock and DNSSEC through RDAP, the successor of WHOIS. The first capture in the Internet Archive. |
| Address | IPv4 and IPv6 addresses, aliases, reverse DNS and the network that holds the address. |
| DNS | Name servers, mail servers, CAA, and the services the domain proves ownership to (Google, Microsoft 365, Atlassian, Stripe and others). |
| Email | SPF (`+all`, `~all`, broken includes, and the 10-lookup limit counted through every include), the DMARC policy or the one of the domain above (RFC 9989), the MTA-STS policy file compared with the mail servers, TLS-RPT, and whether anyone can send mail that appears to come from the domain. |
| TLS | Version, cipher, issuer, names, key, whether its renewal is late, whether browsers trust the certificate, and whether old TLS 1.0 and 1.1 are still accepted. |
| Website | Redirects from http and to the final address, status, title, server, and what it is built with (about 50 servers, frameworks, CDNs and scripts). |
| Security headers | HSTS (and preload readiness), Content-Security-Policy, framing, nosniff, Referrer-Policy, Permissions-Policy, and headers that give versions away. |
| Cookies | Secure, HttpOnly and SameSite, with session cookies judged more strictly. |
| CORS | Whether it trusts any website's origin, or the `null` origin, with credentials: a classic account-takeover finding. |
| Files | robots.txt paths worth a look, sitemaps, and security.txt with its contact and expiry. |
| Exposed files | 22 files that should never be public: `.git`, `.svn`, `.hg`, `.env`, `.npmrc`, AWS credentials, WordPress config backups, database dumps, Spring Boot's `/actuator/env`, `.DS_Store`, server-status, phpinfo and more. |

Each exposed file is recognised by what is in it: `.git/HEAD` must start with `ref:`, a database dump must contain SQL, and so on. Many sites answer every address with their home page and status 200, and tools that trust the status code report all of them. webdossier does not. When a site answers "slow down", a server error or a check for bots, the file counts as not checked, not as absent.

A public `package.json` or `composer.json` is reported too: run [depclaim](https://github.com/Brutus1066/depclaim) on it to see whether any of its dependency names can be claimed.

## How it asks

It uses your computer's DNS servers. Some networks cut long DNS answers short, time out on them or block DNS over TCP. When a question fails that way, only that one question is asked again over DNS-over-HTTPS at Cloudflare.

Registration data comes from each registry's own RDAP service, found through IANA's list. Some, such as those of .de and .io, publish nothing there, and the Domain section says so.

Sections run side by side, so a full look usually takes 2 to 5 seconds. A connection a server drops is tried once more.

## Limits

- It looks at one name. To find a domain's subdomains, use [subwatch](https://github.com/Brutus1066/subwatch).
- It reads pages as a visitor does and never runs their JavaScript. For the endpoints in a site's scripts, use [jsdelta](https://github.com/Brutus1066/jsdelta).
- TLS versions are tested by connecting, not with a full cipher-by-cipher scan like SSL Labs.
- It does not get around logins, firewalls or checks for bots. When the site answers with one, webdossier says so and does not judge that page as the site's own.
- What a site is built with is a good guess from headers and page source, not proof.

Only look at sites you own or are allowed to test. The default look asks the site for its home page, robots.txt, security.txt, 22 well-known file names and two CORS requests: no more than a curious visitor would. `--passive` leaves out the file names and the CORS requests.

When a site leads to another one, such as a login service, that page is only visited, as a browser would: files are asked only from the site you named. Redirects into your own network are not followed.

## Who it talks to

The site itself, your DNS servers (or Cloudflare's, when those fail), IANA and the registries for the domain and its address (RDAP), and the Internet Archive for the date of the first capture. Those learn which name you look at. There is no telemetry and nothing is stored. What follows `?` in an address, where sign-in pages put one-time tokens, is left out of reports.

## Licence

MIT or Apache-2.0, as you like.
