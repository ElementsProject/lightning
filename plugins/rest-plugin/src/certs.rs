use anyhow::Error;
use rcgen::{CertificateParams, DistinguishedName, Issuer, KeyPair};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

fn write_private_key(path: PathBuf, contents: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let mut file = fs::File::create(&path)?;
    let mut perms = fs::metadata(&path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&path, perms)?;
    file.write_all(contents)?;
    Ok(())
}

/// The IP address in the `clnrest-host` option, if it is one.
/// An IPv6 address may be given with or without brackets. Brackets are only
/// valid around IPv6, so `[127.0.0.1]` is not accepted.
pub fn host_ip(rest_host: &str) -> Option<IpAddr> {
    if let Some(bare) = rest_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
    {
        bare.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        rest_host.parse::<IpAddr>().ok()
    }
}

pub fn generate_certificates(certs_path: &PathBuf, rest_host: &str) -> Result<(), Error> {
    /* Generate the CA certificate */
    let mut ca_params = CertificateParams::new(vec![
        "cln Root REST CA".to_string(),
        "cln".to_string(),
        "localhost".to_string(),
    ])?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyCertSign);
    ca_params.use_authority_key_identifier_extension = true;
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    fs::create_dir_all(certs_path)?;

    fs::write(certs_path.join("ca.pem"), ca_cert.pem())?;
    write_private_key(
        certs_path.join("ca-key.pem"),
        ca_key.serialize_pem().as_bytes(),
    )?;

    /* Generate the server certificate signed by the CA */
    let mut server_params = CertificateParams::new(vec![
        format!("cln rest server"),
        "cln".to_string(),
        "localhost".to_string(),
    ])?;
    server_params.is_ca = rcgen::IsCa::NoCa;
    server_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    server_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyEncipherment);
    server_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyAgreement);
    server_params.use_authority_key_identifier_extension = true;
    server_params.distinguished_name = DistinguishedName::new();
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "cln rest server");
    if let Some(ip) = host_ip(rest_host) {
        server_params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(ip));
    }
    let server_key = KeyPair::generate()?;
    let server_pem = server_params.signed_by(&server_key, &ca_issuer)?.pem();

    fs::write(certs_path.join("server.pem"), server_pem)?;
    write_private_key(
        certs_path.join("server-key.pem"),
        server_key.serialize_pem().as_bytes(),
    )?;

    /* Generate the client certificate signed by the CA */
    let mut client_params = CertificateParams::new(vec![
        format!("cln rest client"),
        "cln".to_string(),
        "localhost".to_string(),
    ])?;
    client_params.is_ca = rcgen::IsCa::NoCa;
    client_params.distinguished_name = DistinguishedName::new();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "cln rest client");
    let client_key = KeyPair::generate()?;
    let client_pem = client_params.signed_by(&client_key, &ca_issuer)?.pem();

    fs::write(certs_path.join("client.pem"), client_pem)?;
    write_private_key(
        certs_path.join("client-key.pem"),
        client_key.serialize_pem().as_bytes(),
    )?;

    Ok(())
}

pub fn do_certificates_exist(cert_dir: &Path) -> bool {
    let required_files = [
        "server.pem",
        "server-key.pem",
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "ca-key.pem",
    ];

    required_files.iter().all(|file| {
        let path = cert_dir.join(file);
        path.exists() && path.metadata().map(|m| m.len() > 0).unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ip_ipv4() {
        assert_eq!(host_ip("127.0.0.1"), Some("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn host_ip_ipv6_bare() {
        assert_eq!(host_ip("::1"), Some("::1".parse().unwrap()));
    }

    #[test]
    fn host_ip_ipv6_bracketed() {
        assert_eq!(host_ip("[::1]"), Some("::1".parse().unwrap()));
    }

    #[test]
    fn host_ip_rejects_bracketed_ipv4() {
        assert_eq!(host_ip("[127.0.0.1]"), None);
    }

    #[test]
    fn host_ip_not_an_ip() {
        assert_eq!(host_ip("localhost"), None);
        assert_eq!(host_ip("[::1"), None);
    }
}
