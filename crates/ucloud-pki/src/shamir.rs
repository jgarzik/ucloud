use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngExt;
use zeroize::Zeroizing;

use crate::PkiError;

const SHARE_PREFIX: &str = "ucloud-share-v1";
const GF_POLY: u16 = 0x11b;

/// Splits `secret` into `shares` pieces where any `threshold` reconstruct it.
///
/// Uses Shamir's Secret Sharing over GF(2^8) with the AES polynomial.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    shares: u8,
) -> Result<Vec<String>, PkiError> {
    if secret.is_empty() {
        return Err(PkiError::Shamir("secret cannot be empty".to_string()));
    }
    if threshold < 2 || threshold > shares {
        return Err(PkiError::Shamir(
            "requires 2 <= threshold <= shares".to_string(),
        ));
    }

    let mut rng = rand::rng();
    let mut raw_shares: Vec<Vec<u8>> = (0..shares)
        .map(|_| Vec::with_capacity(secret.len()))
        .collect();
    let mut coeffs = Zeroizing::new(vec![0u8; usize::from(threshold)]);

    for &byte in secret {
        coeffs[0] = byte;
        rng.fill(&mut coeffs[1..]);
        for (idx, buf) in raw_shares.iter_mut().enumerate() {
            let x = u8::try_from(idx + 1).map_err(|_| {
                PkiError::Shamir("share index overflow".to_string())
            })?;
            buf.push(eval_poly(&coeffs, x));
        }
    }

    let encoded = raw_shares
        .into_iter()
        .enumerate()
        .map(|(idx, bytes)| {
            let x = idx + 1;
            let payload = URL_SAFE_NO_PAD.encode(bytes);
            format!("{SHARE_PREFIX}:{threshold}:{shares}:{x}:{payload}")
        })
        .collect();
    Ok(encoded)
}

/// Reconstructs the secret from at least `threshold` encoded shares.
pub fn combine_shares(
    encoded_shares: &[String],
) -> Result<Zeroizing<Vec<u8>>, PkiError> {
    if encoded_shares.len() < 2 {
        return Err(PkiError::Shamir(
            "at least 2 shares are required".to_string(),
        ));
    }

    let mut parsed = Vec::with_capacity(encoded_shares.len());
    let mut expected_threshold: Option<u8> = None;
    let mut expected_len: Option<usize> = None;

    for raw in encoded_shares {
        let (t, _n, x, bytes) = parse_share(raw)?;
        if let Some(prev_t) = expected_threshold {
            if prev_t != t {
                return Err(PkiError::Shamir(
                    "mismatched share thresholds".to_string(),
                ));
            }
        } else {
            expected_threshold = Some(t);
        }
        if let Some(prev_len) = expected_len {
            if prev_len != bytes.len() {
                return Err(PkiError::Shamir(
                    "mismatched share lengths".to_string(),
                ));
            }
        } else {
            expected_len = Some(bytes.len());
        }
        if parsed.iter().any(|(px, _)| *px == x) {
            return Err(PkiError::Shamir(format!(
                "duplicate share index {x}"
            )));
        }
        parsed.push((x, bytes));
    }

    let threshold = expected_threshold.unwrap_or(2);
    if parsed.len() < usize::from(threshold) {
        return Err(PkiError::Shamir(format!(
            "need at least {threshold} shares, got {}",
            parsed.len()
        )));
    }

    let used = &parsed[..usize::from(threshold)];
    let secret_len = expected_len.unwrap_or(0);
    let mut secret = Zeroizing::new(vec![0u8; secret_len]);

    for (pos, out) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, (xi, yi)) in used.iter().enumerate() {
            let mut basis = 1u8;
            for (j, (xj, _)) in used.iter().enumerate() {
                if i == j {
                    continue;
                }
                let denom = *xi ^ *xj;
                basis = gf_mul(basis, gf_div(*xj, denom)?);
            }
            acc ^= gf_mul(yi[pos], basis);
        }
        *out = acc;
    }
    Ok(secret)
}

fn parse_share(raw: &str) -> Result<(u8, u8, u8, Vec<u8>), PkiError> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 5 || parts[0] != SHARE_PREFIX {
        return Err(PkiError::Shamir("invalid share format".to_string()));
    }
    let threshold = parts[1]
        .parse::<u8>()
        .map_err(|_| PkiError::Shamir("invalid threshold".to_string()))?;
    let total = parts[2]
        .parse::<u8>()
        .map_err(|_| PkiError::Shamir("invalid total shares".to_string()))?;
    let x = parts[3]
        .parse::<u8>()
        .map_err(|_| PkiError::Shamir("invalid share index".to_string()))?;
    if x == 0 || x > total {
        return Err(PkiError::Shamir("share index out of range".to_string()));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[4])
        .map_err(|e| PkiError::Shamir(e.to_string()))?;
    Ok((threshold, total, x, bytes))
}

fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let carry = (a & 0x80) != 0;
        a <<= 1;
        if carry {
            a ^= (GF_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    prod
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut result = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn gf_div(a: u8, b: u8) -> Result<u8, PkiError> {
    if b == 0 {
        return Err(PkiError::Shamir("division by zero in GF(256)".into()));
    }
    Ok(gf_mul(a, gf_pow(b, 254)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_splits_and_reconstructs_any_quorum() {
        let secret = b"ulti-cloud-32-byte-master-key!!!";
        let shares = split_secret(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        let subset =
            vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let recovered = combine_shares(&subset).unwrap();
        assert_eq!(recovered.as_slice(), secret);

        let too_few = vec![shares[0].clone(), shares[1].clone()];
        assert!(combine_shares(&too_few).is_err());

        let dup =
            vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert!(combine_shares(&dup).is_err());
    }
}
