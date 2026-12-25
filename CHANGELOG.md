# Changelog

## 1.0.0 - 2026-12-25

Fixed:

- **It asked other people's sites for exposed files.** When a site led to another one, such as a login service, the files and CORS requests went there. They now go only to the site you named, and the other site's headers and cookies are not judged as yours.
- **"None of 22 files are public" could be said after a single answer.** Files behind "slow down", a server error or a check for bots now count as not checked. So do robots.txt, security.txt and DNS questions that failed; before, those showed as "none".
- **A domain with SPF `-all` and no DMARC was not reported as open to forged mail.** SPF does not look at the sender people see; only DMARC does.
- SPF lookups are counted through every include, not only at the top. Includes that loop, do not exist or have no record are reported.
- DMARC follows RFC 9989: the record of the domain above counts for a name without one, `sp` and `t=y` count, `pct` does not.
- MTA-STS was called good without reading its policy. The policy file is now read and compared with the mail servers.
- The certificate limits follow its life, so certificates of 45 and 6 days raise no false alarms.
- An error page or a check for bots is no longer judged as if it were the site's own page.
- Registries that answer 400 for a longer name no longer end the search for the domain. Domains whose registry publishes nothing are found through their name servers.
- A site is reached over its other addresses when the first does not answer.
- Fewer wrong guesses about what a site is built with: a word in the text is no longer enough.
- A reader that closes the output early, such as `head`, no longer causes a crash.

Changed:

- **Exit code 2 when anything could not be checked** and nothing at `--fail-on` was found. Before, only when nothing at all could be checked.
- No `Strict-Transport-Security` is a warning, no longer a problem.
- With a port in the address, plain http on port 80 is not looked at.
- JSON: every section has `unchecked`, a list of what could not be read.

New:

- Registration states such as "redemption period" and "client hold" are reported.
- Names with letters such as `ü`.
- Builds and an installer for macOS.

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
