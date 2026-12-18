pub mod ca;
pub mod dual;
pub mod error;
pub mod pq_wg;
pub mod recovery;
pub mod shamir;

pub use ca::{
    cert_spki_pem, generate_org_pki, generate_p384_csr, issue_infra_cert,
    issue_user_cert, parse_cert_info, sign_infra_csr, sign_user_csr,
    verify_cert_signed_by, CaMaterial, InfraCertRequest, IssuedCertBundle,
    K3sCaBundle, OrgPkiBootstrap, UserCertRequest, VerifiedCertInfo,
};
pub use dual::{
    sign_dual_cms, sign_p384_cms, verify_dual_cms,
    verify_dual_public_key_fingerprint, verify_p384_cms, CmsP384Signature,
    DualCmsSignature, DualRootKeypair, DualRootPublicKey, PqSignatureEntry,
};
pub use error::PkiError;
pub use pq_wg::{encapsulate_wg_psk, PqPskKeypair, WireGuardKeypair};
pub use recovery::RecoveryKit;
pub use shamir::{combine_shares, split_secret};
