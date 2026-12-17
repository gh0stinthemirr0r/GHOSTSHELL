//! GHOSTSHELL fork: ML-DSA key and signature tests.
//!
//! The fixtures in `examples/openssh-10.5` were made by OpenSSH 10.5p1 (Git for Windows):
//! `ssh-keygen -t mldsa44-ed25519` and `ssh-keygen -Y sign -n file message.txt`. They pin the
//! composite construction to what OpenSSH actually produces.

#![cfg(feature = "mldsa")]

use signature::{Signer, Verifier};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig, mldsa};

// Keep the OpenSSH public key and signature as interoperability vectors.
// Signing tests generate disposable private keys in memory.
fn disposable_openssh_key() -> PrivateKey {
    let alg = mldsa::algorithm(mldsa::MLDSA44_ED25519_OPENSSH).unwrap();
    PrivateKey::random(&mut rng(), alg).unwrap()
}

const OPENSSH_PUBLIC_KEY: &str = include_str!("examples/openssh-10.5/id_mldsa44_ed25519.pub");
const OPENSSH_MESSAGE: &[u8] = include_bytes!("examples/openssh-10.5/message.txt");
const OPENSSH_SIGNATURE: &str = include_str!("examples/openssh-10.5/message.txt.sig");

fn rng() -> impl rand_core::CryptoRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}

#[test]
fn openssh_composite_public_key_parses() {
    let key = PublicKey::from_openssh(OPENSSH_PUBLIC_KEY).unwrap();
    assert_eq!(key.algorithm().as_str(), mldsa::MLDSA44_ED25519_OPENSSH);
    assert_eq!(key.key_data().other().unwrap().as_ref().len(), 1312 + 32);
    assert_eq!(key.comment().as_bytes(), b"test");
    // the same fingerprint `ssh-keygen -l` printed for this key
    assert_eq!(
        key.fingerprint(HashAlg::Sha256).to_string(),
        "SHA256:BY7LQcrI2c9NR3OWRcDe19K3WwI8xH5A/UKuuTsJRW0"
    );
}

#[test]
fn openssh_composite_signature_verifies() {
    let key = PublicKey::from_openssh(OPENSSH_PUBLIC_KEY).unwrap();
    let sig = SshSig::from_pem(OPENSSH_SIGNATURE).unwrap();
    assert_eq!(sig.signature().as_bytes().len(), 2420 + 64);
    key.verify("file", OPENSSH_MESSAGE, &sig).unwrap();
    assert!(key.verify("file", b"another message", &sig).is_err());
    assert!(key.verify("git", OPENSSH_MESSAGE, &sig).is_err());
}

#[test]
fn either_half_of_a_composite_signature_is_required() {
    let private = disposable_openssh_key();
    let key = private.public_key().clone();
    let good = private.try_sign(b"exchange hash").unwrap();
    Verifier::verify(&key, b"exchange hash", &good).unwrap();

    // one flipped bit in the ML-DSA half, then in the Ed25519 half
    for index in [100, 2420 + 10] {
        let mut bytes = good.as_bytes().to_vec();
        bytes[index] ^= 1;
        let bad = Signature::new(good.algorithm(), bytes).unwrap();
        assert!(
            Verifier::verify(&key, b"exchange hash", &bad).is_err(),
            "byte {index}"
        );
    }

    // truncated, extended, and relabelled signatures
    let short = Signature::new(good.algorithm(), good.as_bytes()[..2483].to_vec()).unwrap();
    assert!(Verifier::verify(&key, b"exchange hash", &short).is_err());
    let mut long = good.as_bytes().to_vec();
    long.push(0);
    let long = Signature::new(good.algorithm(), long).unwrap();
    assert!(Verifier::verify(&key, b"exchange hash", &long).is_err());
    let relabelled = Signature::new(
        mldsa::algorithm(mldsa::MLDSA44).unwrap(),
        good.as_bytes().to_vec(),
    )
    .unwrap();
    assert!(Verifier::verify(&key, b"exchange hash", &relabelled).is_err());
}

#[test]
fn openssh_private_key_signs_what_openssh_verifies() {
    let original = disposable_openssh_key().to_openssh(LineEnding::LF).unwrap();
    let private = PrivateKey::from_openssh(original.as_str()).unwrap();
    assert_eq!(private.algorithm().as_str(), mldsa::MLDSA44_ED25519_OPENSSH);
    let sig = private
        .sign("file", HashAlg::Sha512, OPENSSH_MESSAGE)
        .unwrap();
    private
        .public_key()
        .verify("file", OPENSSH_MESSAGE, &sig)
        .unwrap();
    // round trip through the armored format the interop harness gives to `ssh-keygen -Y verify`
    let pem = sig.to_pem(LineEnding::LF).unwrap();
    let parsed = SshSig::from_pem(pem).unwrap();
    assert_eq!(parsed.signature(), sig.signature());
    // the private key file round-trips byte for byte
    assert_eq!(
        private.to_openssh(LineEnding::LF).unwrap().as_str(),
        original.as_str()
    );
}

#[test]
fn the_ietf_name_uses_the_same_keys() {
    // OpenSSH 10.6 renamed the algorithm; the seeds and the construction are unchanged, so the
    // same key under the new name must sign and verify.
    let openssh = disposable_openssh_key();
    let ietf = mldsa::algorithm(mldsa::MLDSA44_ED25519).unwrap();
    let ssh_key::private::KeypairData::Other(pair) = openssh.key_data() else {
        panic!("opaque key expected");
    };
    let renamed = ssh_key::private::OpaqueKeypair::new(
        pair.private.as_ref().to_vec(),
        ssh_key::public::OpaquePublicKey::new(pair.public.as_ref().to_vec(), ietf.clone()),
    );
    let renamed =
        PrivateKey::new(ssh_key::private::KeypairData::Other(renamed), "renamed").unwrap();
    let sig = renamed.try_sign(b"exchange hash").unwrap();
    assert_eq!(sig.algorithm(), ietf);
    Verifier::verify(renamed.public_key(), b"exchange hash", &sig).unwrap();
    // a signature labelled with the other name is refused
    let crossed = Signature::new(
        mldsa::algorithm(mldsa::MLDSA44_ED25519_OPENSSH).unwrap(),
        sig.as_bytes().to_vec(),
    )
    .unwrap();
    assert!(Verifier::verify(renamed.public_key(), b"exchange hash", &crossed).is_err());
}

#[test]
fn generated_keys_round_trip_every_algorithm() {
    let mut rng = rng();
    for name in mldsa::ALL {
        let algorithm: Algorithm = mldsa::algorithm(name).unwrap();
        let key = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
        let sig = key.try_sign(b"exchange hash").unwrap();
        Verifier::verify(key.public_key(), b"exchange hash", &sig).unwrap();
        assert!(Verifier::verify(key.public_key(), b"exchange hash!", &sig).is_err());

        let expected = match *name {
            mldsa::MLDSA44 => (1312, 2420),
            mldsa::MLDSA65 => (1952, 3309),
            mldsa::MLDSA87 => (2592, 4627),
            _ => (1344, 2484),
        };
        assert_eq!(
            key.public_key().key_data().other().unwrap().as_ref().len(),
            expected.0,
            "{name}"
        );
        assert_eq!(sig.as_bytes().len(), expected.1, "{name}");

        // the OpenSSH file format round-trips and parses back to the same algorithm
        let text = key.to_openssh(LineEnding::LF).unwrap();
        let back = PrivateKey::from_openssh(text.as_str()).unwrap();
        assert_eq!(back.algorithm(), algorithm);
        let openssh_public = key.public_key().to_openssh().unwrap();
        assert!(openssh_public.starts_with(&format!("{name} ")));
        assert_eq!(
            PublicKey::from_openssh(&openssh_public).unwrap(),
            *key.public_key()
        );
    }
}

#[test]
fn a_key_whose_halves_do_not_match_is_refused() {
    let mut rng = rng();
    let algorithm = mldsa::algorithm(mldsa::MLDSA44_ED25519).unwrap();
    let a = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
    let b = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
    let (ssh_key::private::KeypairData::Other(a), ssh_key::private::KeypairData::Other(b)) =
        (a.key_data(), b.key_data())
    else {
        panic!("opaque keys expected");
    };
    let mixed = ssh_key::private::OpaqueKeypair::new(a.private.as_ref().to_vec(), b.public.clone());
    let mixed = PrivateKey::new(ssh_key::private::KeypairData::Other(mixed), "").unwrap();
    assert!(mixed.try_sign(b"exchange hash").is_err());
}

#[test]
fn unqualified_names_are_only_the_listed_ones() {
    for name in [
        "ssh-mldsa44-ed25519",
        "ssh-mldsa-44",
        "ssh-mldsa-65",
        "ssh-mldsa-87",
    ] {
        let algorithm = Algorithm::new(name).unwrap();
        assert_eq!(algorithm.as_str(), name);
        assert!(mldsa::is_mldsa(&algorithm));
        assert_eq!(
            algorithm.to_certificate_type(),
            format!("{name}-cert-v01@openssh.com")
        );
    }
    // any other name without a domain is still rejected
    assert!(Algorithm::new("ssh-mldsa87-p384").is_err());
    assert!(Algorithm::new("made-up").is_err());
}
