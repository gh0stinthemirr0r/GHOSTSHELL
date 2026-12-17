//! GHOSTSHELL fork: ML-DSA public key algorithms for SSH.
//!
//! - `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs-00), and the identical construction
//!   under the name OpenSSH 10.4 and 10.5 use for it, `ssh-mldsa44-ed25519@openssh.com`.
//!   ML-DSA-44 and Ed25519 both sign one message representative and both must verify, so the
//!   key stays secure if either algorithm is broken.
//! - `ssh-mldsa-44`, `ssh-mldsa-65` and `ssh-mldsa-87` (draft-sfluhrer-ssh-mldsa-08, also the
//!   host key of the CNSA 2.0 SSH profile): pure ML-DSA with an empty context string.
//!
//! The rest of the crate keeps these keys opaque (`KeyData::Other`, `KeypairData::Other`). This
//! module gives their bytes a meaning: it checks every length, parses every component, and
//! refuses keys or signatures it cannot fully interpret.
//!
//! Private keys use the seed form, as OpenSSH stores them: the composite key is the 32-byte
//! ML-DSA seed followed by the 32-byte Ed25519 seed; a pure ML-DSA key is its 32-byte seed.

use crate::{
    Algorithm, AlgorithmName, Error, Result, Signature, private::OpaqueKeypair,
    public::OpaquePublicKey,
};
use alloc::vec::Vec;
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey,
    VerifyingKey,
};
use rand_core::CryptoRng;
use sha2::{Digest, Sha512};

/// The IETF name (draft-ietf-sshm-composite-sigs-00); OpenSSH uses it from 10.6.
pub const MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";
/// The name OpenSSH 10.4 and 10.5 use for the same construction.
pub const MLDSA44_ED25519_OPENSSH: &str = "ssh-mldsa44-ed25519@openssh.com";
/// Pure ML-DSA-44 (draft-sfluhrer-ssh-mldsa-08).
pub const MLDSA44: &str = "ssh-mldsa-44";
/// Pure ML-DSA-65 (draft-sfluhrer-ssh-mldsa-08).
pub const MLDSA65: &str = "ssh-mldsa-65";
/// Pure ML-DSA-87 (draft-sfluhrer-ssh-mldsa-08, draft-becker-cnsa2-ssh-profile-07).
pub const MLDSA87: &str = "ssh-mldsa-87";

/// Every algorithm this module handles, composite ones first.
pub const ALL: &[&str] = &[
    MLDSA44_ED25519,
    MLDSA44_ED25519_OPENSSH,
    MLDSA44,
    MLDSA65,
    MLDSA87,
];

/// The composite signature's domain separator (draft-ietf-sshm-composite-sigs-00, 4.2.2).
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The label for ML-DSA-44 with Ed25519. It is also the ML-DSA context string.
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

const SEED_LEN: usize = 32;
const ED25519_PUBLIC_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA44_PUBLIC_LEN: usize = 1312;
const MLDSA44_SIGNATURE_LEN: usize = 2420;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Composite44Ed25519,
    Pure44,
    Pure65,
    Pure87,
}

fn kind(algorithm: &Algorithm) -> Option<Kind> {
    let Algorithm::Other(name) = algorithm else {
        return None;
    };
    match name.as_str() {
        MLDSA44_ED25519 | MLDSA44_ED25519_OPENSSH => Some(Kind::Composite44Ed25519),
        MLDSA44 => Some(Kind::Pure44),
        MLDSA65 => Some(Kind::Pure65),
        MLDSA87 => Some(Kind::Pure87),
        _ => None,
    }
}

/// Whether `algorithm` is one of the ML-DSA algorithms above.
#[must_use]
pub fn is_mldsa(algorithm: &Algorithm) -> bool {
    kind(algorithm).is_some()
}

/// The [`Algorithm`] value for one of the names in [`ALL`].
///
/// # Errors
/// Returns [`Error::AlgorithmUnknown`] for any other name.
pub fn algorithm(name: &str) -> Result<Algorithm> {
    if !ALL.contains(&name) {
        return Err(Error::AlgorithmUnknown);
    }
    let name = AlgorithmName::new(name).map_err(|_| Error::AlgorithmUnknown)?;
    Ok(Algorithm::Other(name))
}

/// M' = Prefix || Label || len(ctx) || ctx || SHA512(M), with the empty context SSH requires.
fn composite_representative(message: &[u8]) -> Vec<u8> {
    let digest = Sha512::digest(message);
    let mut m =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + digest.len());
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(0);
    m.extend_from_slice(&digest);
    m
}

fn mldsa_verify<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<P>::try_from(public) else {
        return false;
    };
    // Rejects wrong lengths and non-canonical encodings (out-of-range z, malformed hints).
    let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    VerifyingKey::<P>::decode(&encoded).verify_with_context(message, context, &signature)
}

fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public), Ok(signature)) = (
        <[u8; ED25519_PUBLIC_LEN]>::try_from(public),
        <[u8; ED25519_SIGNATURE_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&public) else {
        return false;
    };
    // Strict verification also refuses small-order keys and non-canonical signatures, which
    // an honestly generated key never produces.
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}

fn verify_kind(kind: Kind, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match kind {
        Kind::Composite44Ed25519 => {
            if public.len() != MLDSA44_PUBLIC_LEN + ED25519_PUBLIC_LEN
                || signature.len() != MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN
            {
                return false;
            }
            let (mldsa_public, ed25519_public) = public.split_at(MLDSA44_PUBLIC_LEN);
            let (mldsa_signature, ed25519_signature) = signature.split_at(MLDSA44_SIGNATURE_LEN);
            let representative = composite_representative(message);
            // Both halves are always checked, so the time taken does not show which one failed.
            let mldsa_ok = mldsa_verify::<MlDsa44>(
                mldsa_public,
                &representative,
                COMPOSITE_LABEL,
                mldsa_signature,
            );
            let ed25519_ok = ed25519_verify(ed25519_public, &representative, ed25519_signature);
            mldsa_ok & ed25519_ok
        }
        Kind::Pure44 => mldsa_verify::<MlDsa44>(public, message, &[], signature),
        Kind::Pure65 => mldsa_verify::<MlDsa65>(public, message, &[], signature),
        Kind::Pure87 => mldsa_verify::<MlDsa87>(public, message, &[], signature),
    }
}

/// Verify `signature` over `message` with an ML-DSA `key`.
///
/// Returns `None` when the key is not an ML-DSA algorithm, so the caller can try others.
pub(crate) fn verify(
    key: &OpaquePublicKey,
    message: &[u8],
    signature: &Signature,
) -> Option<signature::Result<()>> {
    let kind = kind(&key.algorithm)?;
    // The signature must be of the key's own algorithm: a composite key never accepts a bare
    // ML-DSA signature, which would drop the classical half.
    if signature.algorithm() != key.algorithm
        || !verify_kind(kind, key.as_ref(), message, signature.as_bytes())
    {
        return Some(Err(signature::Error::new()));
    }
    Some(Ok(()))
}

fn mldsa_signing_key<P: MlDsaParams>(seed: &[u8]) -> Option<SigningKey<P>> {
    let seed = Seed::try_from(seed).ok()?;
    Some(SigningKey::<P>::from_seed(&seed))
}

fn mldsa_sign<P: MlDsaParams>(
    key: &SigningKey<P>,
    message: &[u8],
    context: &[u8],
) -> signature::Result<Vec<u8>> {
    // Hedged signing (fresh randomness per signature), as FIPS 204 and the drafts recommend.
    let signature = key
        .expanded_key()
        .sign_randomized(message, context, &mut getrandom::SysRng)?;
    Ok(signature.encode().to_vec())
}

fn pure_sign<P: MlDsaParams>(
    keypair: &OpaqueKeypair,
    message: &[u8],
) -> signature::Result<Vec<u8>> {
    let key = mldsa_signing_key::<P>(keypair.private.as_ref()).ok_or_else(signature::Error::new)?;
    // Refuse a file whose public half does not belong to its private half.
    if key.verifying_key().encode().as_slice() != keypair.public.as_ref() {
        return Err(signature::Error::new());
    }
    mldsa_sign(&key, message, &[])
}

fn composite_sign(keypair: &OpaqueKeypair, message: &[u8]) -> signature::Result<Vec<u8>> {
    let private = keypair.private.as_ref();
    let public = keypair.public.as_ref();
    if private.len() != 2 * SEED_LEN || public.len() != MLDSA44_PUBLIC_LEN + ED25519_PUBLIC_LEN {
        return Err(signature::Error::new());
    }
    let (mldsa_seed, ed25519_seed) = private.split_at(SEED_LEN);
    let mldsa = mldsa_signing_key::<MlDsa44>(mldsa_seed).ok_or_else(signature::Error::new)?;
    let ed25519_seed =
        <[u8; SEED_LEN]>::try_from(ed25519_seed).map_err(|_| signature::Error::new())?;
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);

    let (mldsa_public, ed25519_public) = public.split_at(MLDSA44_PUBLIC_LEN);
    if mldsa.verifying_key().encode().as_slice() != mldsa_public
        || ed25519.verifying_key().as_bytes().as_slice() != ed25519_public
    {
        return Err(signature::Error::new());
    }

    let representative = composite_representative(message);
    let mut out = mldsa_sign(&mldsa, &representative, COMPOSITE_LABEL)?;
    out.extend_from_slice(&ed25519_dalek::Signer::sign(&ed25519, &representative).to_bytes());
    Ok(out)
}

/// Sign `message` with an ML-DSA `keypair`.
///
/// Returns `None` when the key is not an ML-DSA algorithm.
pub(crate) fn sign(
    keypair: &OpaqueKeypair,
    message: &[u8],
) -> Option<signature::Result<Signature>> {
    let algorithm = keypair.algorithm();
    let bytes = match kind(&algorithm)? {
        Kind::Composite44Ed25519 => composite_sign(keypair, message),
        Kind::Pure44 => pure_sign::<MlDsa44>(keypair, message),
        Kind::Pure65 => pure_sign::<MlDsa65>(keypair, message),
        Kind::Pure87 => pure_sign::<MlDsa87>(keypair, message),
    };
    Some(
        bytes.and_then(|bytes| {
            Signature::new(algorithm, bytes).map_err(|_| signature::Error::new())
        }),
    )
}

fn random_seed<R: CryptoRng + ?Sized>(rng: &mut R) -> [u8; SEED_LEN] {
    let mut seed = [0u8; SEED_LEN];
    rng.fill_bytes(&mut seed);
    seed
}

fn pure_generate<P: MlDsaParams, R: CryptoRng + ?Sized>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
    let seed = random_seed(rng);
    let key = SigningKey::<P>::from_seed(&Seed::from(seed));
    (seed.to_vec(), key.verifying_key().encode().to_vec())
}

/// Generate a new ML-DSA keypair for `algorithm`.
///
/// Returns `None` when the algorithm is not an ML-DSA algorithm.
pub(crate) fn generate<R: CryptoRng + ?Sized>(
    rng: &mut R,
    algorithm: &Algorithm,
) -> Option<OpaqueKeypair> {
    let (private, public) = match kind(algorithm)? {
        Kind::Composite44Ed25519 => {
            let (mut private, mut public) = pure_generate::<MlDsa44, R>(rng);
            let ed25519_seed = random_seed(rng);
            let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
            private.extend_from_slice(&ed25519_seed);
            public.extend_from_slice(ed25519.verifying_key().as_bytes());
            (private, public)
        }
        Kind::Pure44 => pure_generate::<MlDsa44, R>(rng),
        Kind::Pure65 => pure_generate::<MlDsa65, R>(rng),
        Kind::Pure87 => pure_generate::<MlDsa87, R>(rng),
    };
    Some(OpaqueKeypair::new(
        private,
        OpaquePublicKey::new(public, algorithm.clone()),
    ))
}
