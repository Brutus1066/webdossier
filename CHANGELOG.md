# Changelog

## 0.1.3 - 2026-12-19

- The Content-Security-Policy, framing, leaky-header and session-cookie checks now come from `kindware-core`, the library shared by the Kindware tools, so they give the same answer everywhere.
- Better CSP judging: several CSP headers are read together (all are enforced, so a strict one holds); a nonce, hash or `'strict-dynamic'` makes `'unsafe-inline'` harmless; `script-src https:`, `http:`, `data:` and `*` are reported as allowing scripts from any site.
- Clickjacking: `frame-ancestors` now has to be a real directive, not just appear in the text of the policy.
- Everything else is unchanged.

## 0.1.2 - 2026-12-11

- README: updated RepoShine badge. No change to the program.

## 0.1.1 - 2026-12-11

- README: RepoShine badge. No change to the program.

## 0.1.0 - 2026-12-11

First release.

- Domain registration through RDAP (registrar, dates, transfer lock, DNSSEC)
  and the first capture in the Internet Archive.
- Addresses, reverse DNS and the network that holds them.
- DNS: name servers, mail servers, CAA, and services the domain is verified with.
- Email: SPF, DMARC, MTA-STS and TLS-RPT, and whether anyone can send mail
  as the domain.
- TLS: version, cipher, certificate details and validity, and whether old
  TLS 1.0 and 1.1 are still accepted.
- Website: redirects, security headers, cookies, CORS, robots.txt,
  security.txt and what it is built with.
- Exposed files such as `.git`, `.env` and database dumps, recognised by
  their content, never by the status code alone.
- `--passive`, `--json`, `--fail-on`.
