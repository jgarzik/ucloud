use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use der::{pem::LineEnding, Decode, Encode};
use p384::ecdsa::{DerSignature, VerifyingKey as P384VerifyingKey};
use p384::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SanType, PKCS_ECDSA_P384_SHA384,
};
use serde::{Deserialize, Serialize};
use signature::Verifier;
use ucloud_core::{OrgId, PkiPolicy, PrincipalId, PrincipalKind, Role};
use x509_cert::Certificate as DerCertificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dual::DualRootKeypair;
use crate::PkiError;

/// CA certificate and private key pair in PEM format.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CaMaterial {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Complete set of k3s internal CAs chained under the org's Infrastructure CA.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct K3sCaBundle {
    pub server_ca: CaMaterial,
    pub client_ca: CaMaterial,
    pub request_header_ca: CaMaterial,
    pub etcd_server_ca: CaMaterial,
    pub etcd_peer_ca: CaMaterial,
    pub service_account_key_pem: String,
}

/// Complete org PKI generated during `clu init`.
///
/// The offline `root_keypair` is sealed into the RecoveryKit and NEVER
/// deployed to Cluster 0. Only `identity_ca`, `infra_ca`, and `k3s_cas` run
/// online on Cluster 0.
pub struct OrgPkiBootstrap {
    pub root_keypair: DualRootKeypair,
    pub root_ca_cert_pem: String,
    pub identity_ca: CaMaterial,
    pub infra_ca: CaMaterial,
    pub k3s_cas: K3sCaBundle,
}

/// Issued leaf certificate bundle.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IssuedCertBundle {
    pub cert_pem: String,
    pub key_pem: Option<String>,
    pub chain_pem: String,
    pub serial_hex: String,
    #[zeroize(skip)]
    pub expires_at: DateTime<Utc>,
}

/// Verified attributes extracted from a presented X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCertInfo {
    pub common_name: String,
    pub role: Option<Role>,
    pub kind: Option<PrincipalKind>,
    /// Optional `ElevationLeaseRecord` ID carried in `OU=ucloud:lease:<id>`.
    pub lease_id: Option<String>,
    pub spiffe_uri: Option<String>,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
    pub serial_hex: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Returns `true` when `cert_pem` has reached or passed 50% of its lifetime
/// (or cannot be parsed) and should be proactively rotated.
pub fn cert_needs_renewal(cert_pem: &str, now: DateTime<Utc>) -> bool {
    let Ok(info) = parse_cert_info(cert_pem) else {
        return true;
    };
    let total = (info.not_after - info.not_before).num_seconds().max(1);
    let remaining = (info.not_after - now).num_seconds();
    remaining <= total / 2
}

/// Generates the self-signed offline Org Root X.509 CA certificate from a
/// deterministic `DualRootKeypair` during Wave 1 (`clu init`).
pub fn generate_self_signed_root_ca(
    root_keypair: &DualRootKeypair,
    org_id: &OrgId,
    org_name: &str,
    ttl_days: u32,
) -> Result<String, PkiError> {
    let root_rcgen_key =
        KeyPair::from_pem(root_keypair.p384_private_key_pem())
            .map_err(|e| PkiError::Key(e.to_string()))?;
    let mut root_params =
        ca_params(&format!("{org_name} Org Root CA"), org_id, 2, ttl_days);
    root_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let root_cert = root_params
        .self_signed(&root_rcgen_key)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok(root_cert.pem())
}

/// Functional branch for a server-generated online intermediate CA CSR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubCaBranch {
    Identity,
    Infrastructure,
}

/// Generates a P-384 sub-CA private key and PKCS#10 CSR locally on a
/// controller node (private key NEVER leaves the server).
pub fn generate_sub_ca_csr(
    common_name: &str,
    org_id: &OrgId,
) -> Result<(String, String), PkiError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, format!("ucloud:org:{org_id}"));
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let csr_pem = csr
        .pem()
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

/// Signs a controller-generated Identity or Infrastructure CA CSR using the
/// offline Org Root keypair on the admin's workstation.
pub fn sign_sub_ca_csr(
    root_keypair: &DualRootKeypair,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    org_id: &OrgId,
    common_name: &str,
    branch: SubCaBranch,
    ttl_days: u32,
) -> Result<String, PkiError> {
    verify_csr_is_p384(csr_pem)?;
    let root_kp = KeyPair::from_pem(root_keypair.p384_private_key_pem())
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let issuer = Issuer::from_ca_cert_pem(root_ca_cert_pem, root_kp)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let (path_len, ekus) = match branch {
        SubCaBranch::Identity => {
            (0, vec![ExtendedKeyUsagePurpose::ClientAuth])
        }
        SubCaBranch::Infrastructure => (
            1,
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        ),
    };
    csr.params = ca_params(common_name, org_id, path_len, ttl_days);
    csr.params.extended_key_usages = ekus;
    let cert = csr
        .signed_by(&issuer)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok(cert.pem())
}

/// Generates k3s's 5 internal CAs + SEC1 `service.key` locally on a controller
/// node chained under its server-generated Infrastructure CA.
pub fn generate_k3s_cas_from_infra(
    infra_ca: &CaMaterial,
    org_id: &OrgId,
    org_name: &str,
    ttl_days: u32,
) -> Result<K3sCaBundle, PkiError> {
    let infra_issuer = issuer_from_material(infra_ca)?;
    generate_k3s_cas(&infra_issuer, org_id, org_name, ttl_days)
}

/// Generates the full 2-branch functional PKI hierarchy for a new organization.
pub fn generate_org_pki(
    org_id: &OrgId,
    org_name: &str,
    policy: &PkiPolicy,
) -> Result<OrgPkiBootstrap, PkiError> {
    let root_keypair = DualRootKeypair::generate()?;
    let root_rcgen_key =
        KeyPair::from_pem(root_keypair.p384_private_key_pem())
            .map_err(|e| PkiError::Key(e.to_string()))?;

    let mut root_params = ca_params(
        &format!("{org_name} Org Root CA"),
        org_id,
        2,
        policy.root_ca_ttl_days,
    );
    root_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let root_cert = root_params
        .self_signed(&root_rcgen_key)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let root_issuer = Issuer::new(root_params, root_rcgen_key);

    // Branch 1: User/Identity CA (clientAuth only, pathlen=0).
    let identity_ca = issue_sub_ca(
        &root_issuer,
        &format!("{org_name} User Identity CA"),
        org_id,
        0,
        policy.intermediate_ca_ttl_days,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )?;

    // Branch 2: Infrastructure CA (nodes, services, and k3s sub-CAs).
    let infra_ca = issue_sub_ca(
        &root_issuer,
        &format!("{org_name} Infrastructure CA"),
        org_id,
        1,
        policy.intermediate_ca_ttl_days,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    )?;

    let infra_issuer = issuer_from_material(&infra_ca)?;
    let k3s_cas = generate_k3s_cas(
        &infra_issuer,
        org_id,
        org_name,
        policy.intermediate_ca_ttl_days,
    )?;

    Ok(OrgPkiBootstrap {
        root_keypair,
        root_ca_cert_pem: root_cert.pem(),
        identity_ca,
        infra_ca,
        k3s_cas,
    })
}

/// Generates a local ECDSA P-384 keypair and PKCS#10 CSR so private keys never
/// leave the user's workstation or worker node.
pub fn generate_p384_csr(
    common_name: &str,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
) -> Result<(String, String), PkiError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    for dns in dns_names {
        let ia5 = dns
            .clone()
            .try_into()
            .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
        params.subject_alt_names.push(SanType::DnsName(ia5));
    }
    for ip in ip_addrs {
        params.subject_alt_names.push(SanType::IpAddress(*ip));
    }
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let csr_pem = csr
        .pem()
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

/// Parameters for issuing a user/admin/agent identity certificate.
#[derive(Debug, Clone)]
pub struct UserCertRequest<'a> {
    pub org_id: &'a OrgId,
    pub principal_id: &'a PrincipalId,
    pub username: &'a str,
    pub kind: PrincipalKind,
    pub role: Role,
    pub ttl_days: u32,
}

/// Parameters for issuing a short-lived elevated user identity certificate
/// bound to a server-verified `ElevationLeaseRecord`.
#[derive(Debug, Clone)]
pub struct ElevatedUserCertRequest<'a> {
    pub org_id: &'a OrgId,
    pub principal_id: &'a PrincipalId,
    pub username: &'a str,
    pub kind: PrincipalKind,
    pub elevated_role: Role,
    pub lease_id: &'a str,
    pub ttl_secs: u64,
}

/// Parameters for issuing a node, controller, or service certificate.
#[derive(Debug, Clone)]
pub struct InfraCertRequest<'a> {
    pub org_id: &'a OrgId,
    pub common_name: &'a str,
    pub spiffe_path: &'a str,
    pub dns_names: &'a [String],
    pub ip_addrs: &'a [IpAddr],
    pub ttl_days: u32,
    /// Include `ClientAuth` EKU (true for node/controller/etcd certs; false
    /// for service/ACME TLS server certificates so they cannot authenticate
    /// as Kubernetes or control-plane clients).
    pub client_auth: bool,
}

/// Verifies that a submitted PKCS#10 CSR uses an ECDSA P-384 (`secp384r1`)
/// public key, rejecting weaker curves (e.g. P-256) or RSA keys.
pub fn verify_csr_is_p384(csr_pem: &str) -> Result<(), PkiError> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer;

    let der = pem_to_der(csr_pem)?;
    let (_, csr) = X509CertificationRequest::from_der(&der)
        .map_err(|e| PkiError::Certificate(format!("invalid CSR DER: {e}")))?;
    p384::PublicKey::from_public_key_der(
        csr.certification_request_info.subject_pki.raw,
    )
    .map_err(|_| {
        PkiError::Key(
            "CSR public key must use ECDSA P-384 (secp384r1)".to_string(),
        )
    })?;
    Ok(())
}

/// Signs a client-submitted CSR under the User/Identity CA.
///
/// The CA enforces the authoritative subject (CN, role, kind, SPIFFE URI) and
/// ignores untrusted subject claims from the CSR.
pub fn sign_user_csr(
    identity_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    req: &UserCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    verify_csr_is_p384(csr_pem)?;
    let issuer = issuer_from_material(identity_ca)?;
    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let expires_at = configure_user_params(&mut csr.params, req)?;

    let cert = csr
        .signed_by(&issuer)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    build_bundle(
        &cert,
        None,
        &identity_ca.cert_pem,
        root_ca_cert_pem,
        expires_at,
    )
}

/// Signs a short-lived elevated client CSR bound to `req.lease_id`
/// (`OU=ucloud:lease:<id>`), valid strictly for `req.ttl_secs` seconds.
pub fn sign_elevated_user_csr(
    identity_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    req: &ElevatedUserCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    verify_csr_is_p384(csr_pem)?;
    let issuer = issuer_from_material(identity_ca)?;
    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let now = Utc::now();
    let not_before = now - Duration::seconds(60);
    let secs = i64::try_from(req.ttl_secs.max(1)).unwrap_or(3600);
    let not_after = now + Duration::seconds(secs);

    csr.params.distinguished_name = rcgen::DistinguishedName::new();
    csr.params
        .distinguished_name
        .push(DnType::CommonName, req.username);
    csr.params.distinguished_name.push(
        DnType::OrganizationName,
        format!("ucloud:role:{}", req.elevated_role),
    );
    csr.params.distinguished_name.push(
        DnType::OrganizationalUnitName,
        format!("ucloud:kind:{}", req.kind),
    );
    csr.params.is_ca = IsCa::NoCa;
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    csr.params.not_before = to_offset_dt(not_before);
    csr.params.not_after = to_offset_dt(not_after);
    csr.params.subject_alt_names.clear();
    let spiffe = format!(
        "spiffe://{}/principal/{}/{}/{}",
        req.org_id, req.kind, req.principal_id, req.username
    );
    let uri = spiffe
        .try_into()
        .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
    csr.params.subject_alt_names.push(SanType::URI(uri));
    let lease_uri = format!("urn:ucloud:lease:{}", req.lease_id)
        .try_into()
        .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
    csr.params.subject_alt_names.push(SanType::URI(lease_uri));

    let cert = csr
        .signed_by(&issuer)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    build_bundle(
        &cert,
        None,
        &identity_ca.cert_pem,
        root_ca_cert_pem,
        not_after,
    )
}

/// Issues a user/admin certificate and generates its P-384 keypair locally
/// (used during initial founding-admin bootstrap).
pub fn issue_user_cert(
    identity_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    req: &UserCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    let (csr_pem, key_pem) = generate_p384_csr(req.username, &[], &[])?;
    let mut bundle =
        sign_user_csr(identity_ca, root_ca_cert_pem, &csr_pem, req)?;
    bundle.key_pem = Some(key_pem);
    Ok(bundle)
}

/// Issues a node or controller TLS/mTLS certificate under the Infrastructure CA.
pub fn issue_infra_cert(
    infra_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    req: &InfraCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    let (csr_pem, key_pem) =
        generate_p384_csr(req.common_name, req.dns_names, req.ip_addrs)?;
    let mut bundle =
        sign_infra_csr(infra_ca, root_ca_cert_pem, &csr_pem, req)?;
    bundle.key_pem = Some(key_pem);
    Ok(bundle)
}

/// Verifies that an ACME workload TLS CSR uses a strong public key:
/// ECDSA P-384, ECDSA P-256, Ed25519, or RSA >= 2048 bits.
pub fn verify_csr_is_strong_acme_key(csr_pem: &str) -> Result<(), PkiError> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer;
    use x509_parser::public_key::PublicKey;

    let der = pem_to_der(csr_pem)?;
    let (_, csr) = X509CertificationRequest::from_der(&der)
        .map_err(|e| PkiError::Certificate(format!("invalid CSR DER: {e}")))?;
    let pki = &csr.certification_request_info.subject_pki;
    if p384::PublicKey::from_public_key_der(pki.raw).is_ok() {
        return Ok(());
    }
    match pki.parsed() {
        Ok(PublicKey::RSA(rsa)) if rsa.key_size() >= 2048 => Ok(()),
        Ok(PublicKey::EC(ec)) if ec.key_size() >= 256 => Ok(()),
        Ok(PublicKey::Unknown(_)) => {
            // Ed25519 OID 1.3.101.112
            if pki.algorithm.algorithm.to_id_string() == "1.3.101.112" {
                Ok(())
            } else {
                Err(PkiError::Key(
                    "unsupported ACME CSR public key algorithm".to_string(),
                ))
            }
        }
        _ => Err(PkiError::Key(
            "ACME CSR must use ECDSA P-256/P-384, Ed25519, or RSA >= 2048 bits"
                .to_string(),
        )),
    }
}

/// Signs a node or service CSR under the Infrastructure CA (requires P-384).
pub fn sign_infra_csr(
    infra_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    req: &InfraCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    verify_csr_is_p384(csr_pem)?;
    sign_infra_csr_inner(infra_ca, root_ca_cert_pem, csr_pem, req)
}

/// Signs a `cert-manager` ACME workload TLS CSR under the Infrastructure CA.
///
/// Accepts strong standard Kubernetes ACME keys (ECDSA P-384/P-256, Ed25519,
/// or RSA >= 2048 bits) and ALWAYS omits `ClientAuth` EKU.
pub fn sign_acme_service_csr(
    infra_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    req: &InfraCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    verify_csr_is_strong_acme_key(csr_pem)?;
    let mut server_only = req.clone();
    server_only.client_auth = false;
    sign_infra_csr_inner(infra_ca, root_ca_cert_pem, csr_pem, &server_only)
}

fn sign_infra_csr_inner(
    infra_ca: &CaMaterial,
    root_ca_cert_pem: &str,
    csr_pem: &str,
    req: &InfraCertRequest<'_>,
) -> Result<IssuedCertBundle, PkiError> {
    let issuer = issuer_from_material(infra_ca)?;
    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let (not_before, not_after) = validity_window(req.ttl_days);
    csr.params.distinguished_name = rcgen::DistinguishedName::new();
    csr.params
        .distinguished_name
        .push(DnType::CommonName, req.common_name);
    csr.params.distinguished_name.push(
        DnType::OrganizationName,
        format!("ucloud:org:{}", req.org_id),
    );
    csr.params.is_ca = IsCa::NoCa;
    csr.params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    csr.params.extended_key_usages = if req.client_auth {
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ]
    } else {
        vec![ExtendedKeyUsagePurpose::ServerAuth]
    };
    csr.params.not_before = to_offset_dt(not_before);
    csr.params.not_after = to_offset_dt(not_after);

    csr.params.subject_alt_names.clear();
    let spiffe = format!("spiffe://{}/{}", req.org_id, req.spiffe_path);
    let uri = spiffe
        .try_into()
        .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
    csr.params.subject_alt_names.push(SanType::URI(uri));
    for dns in req.dns_names {
        let ia5 = dns
            .clone()
            .try_into()
            .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
        csr.params.subject_alt_names.push(SanType::DnsName(ia5));
    }
    for ip in req.ip_addrs {
        csr.params.subject_alt_names.push(SanType::IpAddress(*ip));
    }

    let cert = csr
        .signed_by(&issuer)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    build_bundle(&cert, None, &infra_ca.cert_pem, root_ca_cert_pem, not_after)
}

/// Verifies that `child_pem` was cryptographically signed by `issuer_pem`.
pub fn verify_cert_signed_by(
    child_pem: &str,
    issuer_pem: &str,
) -> Result<(), PkiError> {
    let child_der = pem_to_der(child_pem)?;
    let issuer_der = pem_to_der(issuer_pem)?;
    let child = DerCertificate::from_der(&child_der)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let issuer = DerCertificate::from_der(&issuer_der)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let tbs_der = child
        .tbs_certificate()
        .to_der()
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let spki_der = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let vk = p384::PublicKey::from_public_key_der(&spki_der)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let ecdsa_vk = P384VerifyingKey::from(&vk);

    let sig_bytes = child.signature().raw_bytes();
    let sig = DerSignature::from_bytes(sig_bytes)
        .map_err(|e| PkiError::Verification(e.to_string()))?;
    ecdsa_vk
        .verify(&tbs_der, &sig)
        .map_err(|e| PkiError::Verification(e.to_string()))?;
    Ok(())
}

/// Extracts the normalized SPKI PEM from an X.509 certificate PEM.
pub fn cert_spki_pem(cert_pem: &str) -> Result<String, PkiError> {
    use der::EncodePem;

    let der = pem_to_der(cert_pem)?;
    let cert = DerCertificate::from_der(&der)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_pem(LineEnding::LF)
        .map_err(|e| PkiError::Key(e.to_string()))
}

/// Parses an X.509 certificate PEM and extracts Ulti-cloud identity fields.
pub fn parse_cert_info(cert_pem: &str) -> Result<VerifiedCertInfo, PkiError> {
    let der = pem_to_der(cert_pem)?;
    let (_, cert) = X509Certificate::from_der(&der)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;

    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|v| v.as_str().ok())
        .unwrap_or_default()
        .to_string();

    let mut role = None;
    for org in cert.subject().iter_organization() {
        if let Ok(text) = org.as_str() {
            if let Some(raw) = text.strip_prefix("ucloud:role:") {
                role = raw.parse::<Role>().ok();
            }
        }
    }

    let mut kind = None;
    for ou in cert.subject().iter_organizational_unit() {
        if let Ok(text) = ou.as_str() {
            if let Some(raw) = text.strip_prefix("ucloud:kind:") {
                kind = raw.parse::<PrincipalKind>().ok();
            }
        }
    }

    let mut spiffe_uri = None;
    let mut lease_id = None;
    let mut dns_names = Vec::new();
    let mut ip_addrs = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(d) => dns_names.push((*d).to_string()),
                GeneralName::IPAddress(raw) => {
                    if let Ok(v4) = <[u8; 4]>::try_from(*raw) {
                        ip_addrs.push(IpAddr::V4(v4.into()));
                    } else if let Ok(v6) = <[u8; 16]>::try_from(*raw) {
                        ip_addrs.push(IpAddr::V6(v6.into()));
                    }
                }
                GeneralName::URI(u) if u.starts_with("spiffe://") => {
                    spiffe_uri = Some((*u).to_string());
                }
                GeneralName::URI(u) => {
                    if let Some(raw) = u.strip_prefix("urn:ucloud:lease:") {
                        if !raw.is_empty() {
                            lease_id = Some(raw.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let not_before =
        DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0)
            .unwrap_or_else(Utc::now);
    let not_after =
        DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
            .unwrap_or_else(Utc::now);

    Ok(VerifiedCertInfo {
        common_name,
        role,
        kind,
        lease_id,
        spiffe_uri,
        dns_names,
        ip_addrs,
        serial_hex: cert.raw_serial_as_string(),
        not_before,
        not_after,
    })
}

fn generate_k3s_cas(
    infra_issuer: &Issuer<'_, KeyPair>,
    org_id: &OrgId,
    org_name: &str,
    ttl_days: u32,
) -> Result<K3sCaBundle, PkiError> {
    let both_eku = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let server_ca = issue_sub_ca(
        infra_issuer,
        &format!("{org_name} k3s Server CA"),
        org_id,
        0,
        ttl_days,
        both_eku.clone(),
    )?;
    let client_ca = issue_sub_ca(
        infra_issuer,
        &format!("{org_name} k3s Client CA"),
        org_id,
        0,
        ttl_days,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )?;
    let request_header_ca = issue_sub_ca(
        infra_issuer,
        &format!("{org_name} k3s Request Header CA"),
        org_id,
        0,
        ttl_days,
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    )?;
    let etcd_server_ca = issue_sub_ca(
        infra_issuer,
        &format!("{org_name} k3s Etcd Server CA"),
        org_id,
        0,
        ttl_days,
        both_eku.clone(),
    )?;
    let etcd_peer_ca = issue_sub_ca(
        infra_issuer,
        &format!("{org_name} k3s Etcd Peer CA"),
        org_id,
        0,
        ttl_days,
        both_eku,
    )?;
    let sa_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    // Kubernetes `keyutil.ParsePublicKeysPEM` requires SEC1 `EC PRIVATE KEY`
    // rather than PKCS#8 `PRIVATE KEY` when reading `service.key`.
    let sa_secret = p384::SecretKey::from_pkcs8_pem(&sa_key.serialize_pem())
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let service_account_key_pem = sa_secret
        .to_sec1_pem(LineEnding::LF)
        .map_err(|e| PkiError::Key(e.to_string()))?
        .to_string();

    Ok(K3sCaBundle {
        server_ca,
        client_ca,
        request_header_ca,
        etcd_server_ca,
        etcd_peer_ca,
        service_account_key_pem,
    })
}

fn issue_sub_ca(
    parent: &Issuer<'_, KeyPair>,
    cn: &str,
    org_id: &OrgId,
    path_len: u8,
    ttl_days: u32,
    ekus: Vec<ExtendedKeyUsagePurpose>,
) -> Result<CaMaterial, PkiError> {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let mut params = ca_params(cn, org_id, path_len, ttl_days);
    params.extended_key_usages = ekus;
    let cert = params
        .signed_by(&kp, parent)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok(CaMaterial {
        cert_pem: cert.pem(),
        key_pem: kp.serialize_pem(),
    })
}

fn ca_params(
    cn: &str,
    org_id: &OrgId,
    path_len: u8,
    ttl_days: u32,
) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    params
        .distinguished_name
        .push(DnType::OrganizationName, format!("ucloud:org:{org_id}"));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages =
        vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let (not_before, not_after) = validity_window(ttl_days);
    params.not_before = to_offset_dt(not_before);
    params.not_after = to_offset_dt(not_after);
    params
}

fn issuer_from_material(
    ca: &CaMaterial,
) -> Result<Issuer<'static, KeyPair>, PkiError> {
    let kp = KeyPair::from_pem(&ca.key_pem)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    Issuer::from_ca_cert_pem(&ca.cert_pem, kp)
        .map_err(|e| PkiError::Certificate(e.to_string()))
}

fn configure_user_params(
    params: &mut CertificateParams,
    req: &UserCertRequest<'_>,
) -> Result<DateTime<Utc>, PkiError> {
    let (not_before, not_after) = validity_window(req.ttl_days);
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, req.username);
    params.distinguished_name.push(
        DnType::OrganizationName,
        format!("ucloud:role:{}", req.role),
    );
    params.distinguished_name.push(
        DnType::OrganizationalUnitName,
        format!("ucloud:kind:{}", req.kind),
    );
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = to_offset_dt(not_before);
    params.not_after = to_offset_dt(not_after);
    params.subject_alt_names.clear();
    let spiffe = format!(
        "spiffe://{}/principal/{}/{}/{}",
        req.org_id, req.kind, req.principal_id, req.username
    );
    let uri = spiffe
        .try_into()
        .map_err(|e: rcgen::Error| PkiError::Certificate(e.to_string()))?;
    params.subject_alt_names.push(SanType::URI(uri));
    Ok(not_after)
}

fn build_bundle(
    cert: &rcgen::Certificate,
    key_pem: Option<String>,
    inter_pem: &str,
    root_pem: &str,
    expires_at: DateTime<Utc>,
) -> Result<IssuedCertBundle, PkiError> {
    let cert_pem = cert.pem();
    let info = parse_cert_info(&cert_pem)?;
    let chain_pem = format!("{cert_pem}{inter_pem}{root_pem}");
    Ok(IssuedCertBundle {
        cert_pem,
        key_pem,
        chain_pem,
        serial_hex: info.serial_hex,
        expires_at,
    })
}

fn validity_window(ttl_days: u32) -> (DateTime<Utc>, DateTime<Utc>) {
    let now = Utc::now();
    // Backdate by 5 minutes to tolerate small clock skew across nodes.
    let not_before = now - Duration::minutes(5);
    let not_after = now + Duration::days(i64::from(ttl_days));
    (not_before, not_after)
}

fn to_offset_dt(dt: DateTime<Utc>) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(dt.timestamp())
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

fn pem_to_der(pem_str: &str) -> Result<Vec<u8>, PkiError> {
    let parsed = pem::parse(pem_str)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    Ok(parsed.into_contents())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_two_branch_pki_and_verifies_chains() {
        let org_id = OrgId::new();
        let policy = PkiPolicy::default();
        let pki = generate_org_pki(&org_id, "acme", &policy).unwrap();

        verify_cert_signed_by(
            &pki.identity_ca.cert_pem,
            &pki.root_ca_cert_pem,
        )
        .unwrap();
        verify_cert_signed_by(&pki.infra_ca.cert_pem, &pki.root_ca_cert_pem)
            .unwrap();
        verify_cert_signed_by(
            &pki.k3s_cas.server_ca.cert_pem,
            &pki.infra_ca.cert_pem,
        )
        .unwrap();
        assert!(pki
            .k3s_cas
            .service_account_key_pem
            .contains("BEGIN EC PRIVATE KEY"));

        let pid = PrincipalId::new();
        let user_cert = issue_user_cert(
            &pki.identity_ca,
            &pki.root_ca_cert_pem,
            &UserCertRequest {
                org_id: &org_id,
                principal_id: &pid,
                username: "alice",
                kind: PrincipalKind::Human,
                role: Role::OrgAdmin,
                ttl_days: 7,
            },
        )
        .unwrap();
        verify_cert_signed_by(&user_cert.cert_pem, &pki.identity_ca.cert_pem)
            .unwrap();
        assert!(verify_cert_signed_by(
            &user_cert.cert_pem,
            &pki.infra_ca.cert_pem
        )
        .is_err());

        let info = parse_cert_info(&user_cert.cert_pem).unwrap();
        assert_eq!(info.common_name, "alice");
        assert_eq!(info.role, Some(Role::OrgAdmin));
        assert_eq!(info.kind, Some(PrincipalKind::Human));
        assert_eq!(
            info.spiffe_uri.as_deref(),
            Some(
                format!("spiffe://{org_id}/principal/human/{pid}/alice")
                    .as_str()
            )
        );
    }

    #[test]
    fn rejects_p256_csr_and_omits_client_auth_on_service_certs() {
        let org_id = OrgId::new();
        let pki =
            generate_org_pki(&org_id, "acme", &PkiPolicy::default()).unwrap();

        // Generate a P-256 CSR and assert both user and infra signers reject it.
        let p256_kp =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p256_params = CertificateParams::default();
        p256_params
            .distinguished_name
            .push(DnType::CommonName, "weak");
        let weak_csr = p256_params
            .serialize_request(&p256_kp)
            .unwrap()
            .pem()
            .unwrap();
        let weak_pid = PrincipalId::new();
        assert!(sign_user_csr(
            &pki.identity_ca,
            &pki.root_ca_cert_pem,
            &weak_csr,
            &UserCertRequest {
                org_id: &org_id,
                principal_id: &weak_pid,
                username: "weak",
                kind: PrincipalKind::Human,
                role: Role::Developer,
                ttl_days: 7,
            },
        )
        .is_err());

        // Service cert with `client_auth: false` must NOT carry ClientAuth EKU.
        let (p384_csr, _) = generate_p384_csr(
            "web.bob.svc.acme.ucloud",
            &["web.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let svc = sign_infra_csr(
            &pki.infra_ca,
            &pki.root_ca_cert_pem,
            &p384_csr,
            &InfraCertRequest {
                org_id: &org_id,
                common_name: "web.bob.svc.acme.ucloud",
                spiffe_path: "service/bob/web",
                dns_names: &["web.bob.svc.acme.ucloud".to_string()],
                ip_addrs: &[],
                ttl_days: 14,
                client_auth: false,
            },
        )
        .unwrap();
        let der = pem_to_der(&svc.cert_pem).unwrap();
        let (_, x509) = X509Certificate::from_der(&der).unwrap();
        let eku = x509.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth);
        assert!(!eku.client_auth);
    }

    #[test]
    fn elevated_user_cert_embeds_lease_id_and_short_ttl() {
        let org_id = OrgId::new();
        let pid = PrincipalId::new();
        let pki =
            generate_org_pki(&org_id, "acme", &PkiPolicy::default()).unwrap();
        let (csr, _) = generate_p384_csr("alice", &[], &[]).unwrap();
        let elevated = sign_elevated_user_csr(
            &pki.identity_ca,
            &pki.root_ca_cert_pem,
            &csr,
            &ElevatedUserCertRequest {
                org_id: &org_id,
                principal_id: &pid,
                username: "alice",
                kind: PrincipalKind::Human,
                elevated_role: Role::OrgAdmin,
                lease_id: "el_test123",
                ttl_secs: 900,
            },
        )
        .unwrap();
        let info = parse_cert_info(&elevated.cert_pem).unwrap();
        assert_eq!(info.common_name, "alice");
        assert_eq!(info.role, Some(Role::OrgAdmin));
        assert_eq!(info.kind, Some(PrincipalKind::Human));
        assert_eq!(info.lease_id.as_deref(), Some("el_test123"));
        let lifetime_secs = (info.not_after - info.not_before).num_seconds();
        assert!((900..=1000).contains(&lifetime_secs));
    }
}
