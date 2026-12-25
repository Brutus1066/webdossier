//! The certificate and TLS versions a server offers.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    /// Seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
    pub key: String,
    pub signature: String,
    pub self_signed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Tls {
    pub version: String,
    pub cipher: String,
    pub chain: usize,
    pub certificate: Option<Certificate>,
    /// Why the usual checks refuse it, when they do.
    pub invalid: Option<String>,
    /// None: could not tell.
    pub tls10: Option<bool>,
    pub tls11: Option<bool>,
    /// The server dropped a hello with a post-quantum key share.
    pub classic_only: bool,
}

/// Some servers drop a client's extra connections; one more try after a
/// pause gets through.
fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    connect_once(host, port).or_else(|_| {
        std::thread::sleep(Duration::from_millis(1500));
        connect_once(host, port)
    })
}

fn connect_once(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut addresses: Vec<_> = (host, port).to_socket_addrs().map_err(|_| "the name does not resolve".to_string())?.collect();
    // IPv4 first: many networks still cannot reach IPv6.
    addresses.sort_by_key(|a| a.is_ipv6());
    addresses.dedup();
    let mut stream = Err("the name has no address".to_string());
    for address in addresses.iter().take(3) {
        stream = TcpStream::connect_timeout(address, TIMEOUT).map_err(|e| format!("could not connect to port {port} ({})", e.kind()));
        if stream.is_ok() {
            break;
        }
    }
    let stream = stream?;
    stream.set_read_timeout(Some(TIMEOUT)).ok();
    stream.set_write_timeout(Some(TIMEOUT)).ok();
    Ok(stream)
}

#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// `classic` leaves out the post-quantum key share, which makes the hello
/// big enough for some older servers and middleboxes to drop it.
fn provider(classic: bool) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if classic {
        use rustls::crypto::aws_lc_rs::kx_group;
        provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    }
    provider
}

/// One handshake. `check` uses the usual root certificates; without it any
/// certificate is accepted, only to read it.
fn handshake(host: &str, port: u16, check: bool, classic: bool) -> Result<Tls, String> {
    let provider = Arc::new(provider(classic));
    let builder =
        rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let config = if check {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(AnyCertificate(provider))).with_no_client_auth()
    };
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "not a valid server name".to_string())?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut stream = connect(host, port)?;
    // Driven by hand: when a certificate is refused the server may hang up
    // before the alert is sent, and that error must not hide the real one.
    loop {
        while connection.wants_write() {
            if connection.write_tls(&mut stream).is_err() {
                break;
            }
        }
        if !connection.is_handshaking() {
            break;
        }
        let read = connection.read_tls(&mut stream).map_err(|e| format!("the connection failed during the handshake ({})", e.kind()))?;
        if read == 0 {
            return Err("the server closed the connection during the handshake".into());
        }
        if let Err(error) = connection.process_new_packets() {
            let _ = connection.write_tls(&mut stream);
            return Err(describe(&error));
        }
    }
    let mut tls = Tls {
        version: connection.protocol_version().map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1.")).unwrap_or_default(),
        cipher: connection.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default(),
        ..Tls::default()
    };
    if let Some(chain) = connection.peer_certificates() {
        tls.chain = chain.len();
        tls.certificate = chain.first().and_then(|c| parse(c.as_ref()));
    }
    Ok(tls)
}

fn describe(error: &rustls::Error) -> String {
    use rustls::{AlertDescription, CertificateError, Error};
    match error {
        Error::InvalidCertificate(e) => match e {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => "certificate has expired".into(),
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => "certificate is not valid yet".into(),
            CertificateError::UnknownIssuer => {
                "certificate is not signed by a trusted authority (self-signed, or the chain is incomplete)".into()
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "certificate is not valid for this name".into()
            }
            CertificateError::Revoked => "certificate has been revoked".into(),
            other => format!("certificate is refused: {other:?}"),
        },
        Error::AlertReceived(AlertDescription::HandshakeFailure | AlertDescription::ProtocolVersion) => {
            "the server offers no TLS version or cipher that is still considered safe".into()
        }
        other => format!("the handshake failed: {other}"),
    }
}

fn parse(der: &[u8]) -> Option<Certificate> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let name = |n: &X509Name| {
        n.iter_common_name()
            .next()
            .and_then(|c| c.as_str().ok())
            .map(str::to_string)
            .or_else(|| n.iter_organization().next().and_then(|o| o.as_str().ok()).map(str::to_string))
            .unwrap_or_else(|| n.to_string())
    };
    let issuer_org = cert.issuer().iter_organization().next().and_then(|o| o.as_str().ok()).map(str::to_string);
    let issuer_cn = name(cert.issuer());
    let issuer = match issuer_org {
        Some(org) if org != issuer_cn => format!("{org} ({issuer_cn})"),
        _ => issuer_cn,
    };
    let mut names = Vec::new();
    if let Ok(Some(alt)) = cert.subject_alternative_name() {
        for general in &alt.value.general_names {
            match general {
                GeneralName::DNSName(n) => names.push(n.to_string()),
                GeneralName::IPAddress(bytes) => names.push(address(bytes)),
                _ => {}
            }
        }
    }
    let public = cert.public_key();
    let key = match public.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => format!("EC {}", ec.key_size()),
        _ => oid_name(&public.algorithm.algorithm),
    };
    Some(Certificate {
        subject: name(cert.subject()),
        self_signed: cert.subject() == cert.issuer(),
        issuer,
        names,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        key,
        signature: oid_name(&cert.signature_algorithm.algorithm),
    })
}

fn address(bytes: &[u8]) -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        Ipv4Addr::from(v4).to_string()
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        Ipv6Addr::from(v6).to_string()
    } else {
        "an unreadable address".into()
    }
}

/// How late a renewal is when `left` seconds of a certificate's `life` remain. Programs renew
/// with a third of the life left: 30 days for one of 90 days, 2 for one of 6.
fn renewal(left: i64, life: i64) -> Option<crate::model::Level> {
    const DAY: i64 = 86_400;
    if left < (life * 15 / 100).min(7 * DAY) {
        Some(crate::model::Level::Bad)
    } else if left < (life * 3 / 10).min(14 * DAY) {
        Some(crate::model::Level::Warn)
    } else {
        None
    }
}

fn oid_name(oid: &x509_parser::der_parser::oid::Oid) -> String {
    x509_parser::objects::oid2sn(oid, x509_parser::objects::oid_registry()).map(str::to_string).unwrap_or_else(|_| oid.to_id_string())
}

/// A TLS 1.0 or 1.1 ClientHello with the ciphers such servers use.
fn old_hello(host: &str, minor: u8) -> Vec<u8> {
    let mut ext = Vec::new();
    let name = host.as_bytes();
    // server_name
    ext.extend([0x00, 0x00]);
    ext.extend(((name.len() + 5) as u16).to_be_bytes());
    ext.extend(((name.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend((name.len() as u16).to_be_bytes());
    ext.extend(name);
    // supported_groups: x25519, secp256r1, secp384r1
    ext.extend([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats: uncompressed
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // renegotiation_info
    ext.extend([0xff, 0x01, 0x00, 0x01, 0x00]);
    let ciphers: [u16; 9] = [0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a, 0x0033, 0x0039];
    let mut body = vec![0x03, minor];
    body.extend((0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)));
    body.push(0); // no session id
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend(c.to_be_bytes());
    }
    body.extend([1, 0]); // compression: none
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut handshake = vec![0x01];
    handshake.extend(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend(body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend((handshake.len() as u16).to_be_bytes());
    record.extend(handshake);
    record
}

/// Whether the server answers an old ClientHello with that version.
pub fn accepts_old(answer: &[u8], minor: u8) -> bool {
    // Record: type 22 (handshake), then a ServerHello (2) whose version is ours.
    answer.len() >= 11 && answer[0] == 0x16 && answer[5] == 0x02 && answer[9..11] == [0x03, minor]
}

fn probe_old(host: &str, port: u16, minor: u8) -> Option<bool> {
    let mut stream = connect(host, port).ok()?;
    stream.write_all(&old_hello(host, minor)).ok()?;
    let mut answer = [0u8; 64];
    let mut got = 0;
    while got < 11 {
        match stream.read(&mut answer[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            // A server that hangs up is refusing; silence says nothing.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => break,
            Err(_) => return None,
        }
    }
    Some(accepts_old(&answer[..got], minor))
}

pub fn inspect(host: &str, port: u16) -> Result<Tls, String> {
    // A server that drops the big post-quantum hello gets a classic one.
    let mut classic = false;
    let dropped =
        |r: &Result<Tls, String>| matches!(r, Err(why) if why.starts_with("the connection failed") || why.starts_with("the server closed"));
    let mut first = handshake(host, port, true, false);
    if dropped(&first) {
        // Perhaps only a dropped connection: the same hello once more.
        std::thread::sleep(Duration::from_millis(1500));
        first = handshake(host, port, true, false);
    }
    if dropped(&first) {
        let again = handshake(host, port, true, true);
        if !dropped(&again) {
            classic = true;
            first = again;
        }
    }
    let mut tls = match first {
        Ok(tls) => tls,
        Err(why) if why.starts_with("certificate") => {
            let mut tls = handshake(host, port, false, classic)?;
            tls.invalid = Some(why);
            tls
        }
        Err(why) => return Err(why),
    };
    tls.classic_only = classic;
    // One after the other: some servers drop a client's parallel connections.
    tls.tls10 = probe_old(host, port, 1);
    tls.tls11 = probe_old(host, port, 2);
    Ok(tls)
}

/// What the TLS look found, judged.
pub fn section(result: Result<Tls, String>, now: i64) -> crate::model::Section {
    use crate::model::Section;
    let tls = match result {
        Ok(tls) => tls,
        Err(why) => return Section::failed("TLS", why),
    };
    let mut s = Section::new("TLS");
    s.fact("version", tls.version.clone());
    s.fact("cipher", tls.cipher.clone());
    if let Some(cert) = &tls.certificate {
        s.fact("issued to", cert.subject.clone());
        s.fact("issued by", cert.issuer.clone());
        let mut names = cert.names.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        if cert.names.len() > 6 {
            names.push_str(&format!(" (+{})", cert.names.len() - 6));
        }
        s.fact("names", names);
        s.fact("key", format!("{}, signed with {}", cert.key, cert.signature));
        let days = (cert.not_after - now).div_euclid(86_400);
        let until = jiff::Timestamp::from_second(cert.not_after).map(|t| t.to_string()[..10].to_string()).unwrap_or_default();
        s.fact("valid until", if days < 0 { until } else { format!("{until} ({days} days)") });
        let left = cert.not_after - now;
        let text = match left / 3600 {
            hours if hours < 48 => format!("the certificate expires in {hours} hours"),
            hours => format!("the certificate expires in {} days", hours / 24),
        };
        match renewal(left, cert.not_after - cert.not_before) {
            _ if left <= 0 => s.bad("the certificate has expired"),
            Some(crate::model::Level::Bad) => s.bad(text),
            Some(_) => s.warn(text),
            None => {}
        }
        if cert.signature.to_ascii_lowercase().contains("sha1") {
            s.bad("the certificate is signed with SHA-1, which browsers reject");
        }
        if let Some(bits) = cert.key.strip_prefix("RSA ").and_then(|b| b.parse::<u32>().ok())
            && bits < 2048
        {
            s.bad(format!("the RSA key has only {bits} bits"));
        }
        let wildcard = cert.names.iter().any(|n| n.starts_with("*."));
        if wildcard {
            s.info("a wildcard certificate: one stolen key covers every subdomain");
        }
    }
    match &tls.invalid {
        Some(why) => {
            let why = why.strip_prefix("certificate ").unwrap_or(why);
            if why != "has expired" {
                s.bad(format!("browsers refuse the certificate: it {why}"));
            }
        }
        None => s.good("the certificate is valid and trusted"),
    }
    if tls.version == "TLS 1.3" {
        s.good("TLS 1.3 is offered");
    }
    if tls.classic_only {
        s.warn("the server drops TLS hellos with a post-quantum key share, as current browsers send");
    }
    match (tls.tls10, tls.tls11) {
        (Some(true), _) | (_, Some(true)) => {
            let old: Vec<&str> =
                [(tls.tls10, "1.0"), (tls.tls11, "1.1")].iter().filter(|(on, _)| *on == Some(true)).map(|(_, v)| *v).collect();
            let verb = if old.len() > 1 { "are" } else { "is" };
            s.warn(format!("old TLS {} {verb} still accepted", old.join(" and ")));
        }
        (Some(false), Some(false)) => s.good("old TLS 1.0 and 1.1 are refused"),
        _ => s.unread("whether old TLS 1.0 and 1.1 are accepted: no clear answer"),
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_hellos_are_well_formed() {
        let hello = old_hello("example.com", 1);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let length = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(length, hello.len() - 5);
        assert_eq!(hello[5], 0x01);
        let inner = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
        assert_eq!(inner, hello.len() - 9);
        assert_eq!(&hello[9..11], &[0x03, 0x01]);
        assert!(hello.windows(11).any(|w| w == b"example.com"));
    }

    #[test]
    fn a_short_certificate_is_not_late() {
        use crate::model::Level;
        const DAY: i64 = 86_400;
        for (life, left, want) in [
            (90, 20, None),
            (90, 13, Some(Level::Warn)),
            (90, 6, Some(Level::Bad)),
            (45, 14, None),
            (6, 2, None),
            (6, 1, Some(Level::Warn)),
        ] {
            assert_eq!(renewal(left * DAY, life * DAY), want, "{life} {left}");
        }
        assert_eq!((address(&[1, 2, 3, 4]), address(&[0; 16]).as_str()), ("1.2.3.4".into(), "::"));
    }

    #[test]
    fn answers_to_old_hellos() {
        let hello_back = [0x16, 0x03, 0x01, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c, 0x03, 0x01];
        assert!(accepts_old(&hello_back, 1));
        assert!(!accepts_old(&hello_back, 2));
        let alert = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        assert!(!accepts_old(&alert, 1));
        assert!(!accepts_old(&[], 1));
    }
}
