//! GHOSTSHELL fork: post-quantum / classical hybrid key exchanges.
//!
//! - `sntrup761x25519-sha512` and its alias `sntrup761x25519-sha512@openssh.com` (RFC 9941,
//!   OpenSSH's construction)
//! - `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (RFC 10042)
//!
//! `mlkem768x25519-sha256` keeps russh's own implementation in `hybrid_mlkem.rs`.
//!
//! They all have one shape (RFC 10042 section 2, RFC 9941 section 3). The client sends
//! C_INIT = C_PK2 || C_PK1, the KEM public key followed by its classical ephemeral public key.
//! The server answers S_REPLY = S_CT2 || S_PK1, the KEM ciphertext followed by its own
//! classical public key. Both sides then use K = HASH(K_PQ || K_CL), encoded as an SSH string
//! both in the exchange hash and in key derivation, so neither secret alone gives the keys.
//!
//! Every received value is checked before use: the exact message layout, the exact lengths,
//! FIPS 203's encapsulation key check for ML-KEM, an on-curve and not-the-identity check for
//! the NIST curves, and the all-zero X25519 result that russh refuses for curve25519-sha256.

use std::marker::PhantomData;

use byteorder::{BigEndian, ByteOrder};
use curve25519_dalek::montgomery::MontgomeryPoint;
use digest::Digest;
use elliptic_curve::ecdh::EphemeralSecret;
use elliptic_curve::point::PointCompression;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, Generate};
use log::debug;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Kem, KeyExport, MlKem768, MlKem1024, TryKeyInit};
use p256::NistP256;
use p384::NistP384;
use ssh_encoding::{Encode, Writer};
use zeroize::Zeroizing;

use super::{KexAlgorithm, KexAlgorithmImplementor, KexType, SharedSecret, compute_keys};
use crate::mac;
use crate::session::Exchange;
use crate::{CryptoVec, Error, cipher, msg};

/// The post-quantum half: a key encapsulation mechanism.
pub(crate) trait PqKem: 'static {
    const PUBLIC_KEY_LEN: usize;
    const CIPHERTEXT_LEN: usize;
    type DecapsulationKey: Send;

    /// A fresh key pair, and the encapsulation key as sent on the wire.
    fn generate() -> (Self::DecapsulationKey, Vec<u8>);
    /// Encapsulate to a received public key, which is checked first: (ciphertext, K_PQ).
    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error>;
    /// Decapsulate a received ciphertext of the right length: K_PQ.
    fn decapsulate(
        key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// The classical half: an ephemeral Diffie-Hellman exchange.
pub(crate) trait Classical: 'static {
    type Secret: Send;

    /// Whether a received public value of this length can be valid.
    fn accepts_public_len(len: usize) -> bool;
    /// A fresh secret and its public value as sent on the wire.
    fn generate() -> (Self::Secret, Vec<u8>);
    /// K_CL as a fixed-length big-endian byte string, after checking the peer's value.
    fn agree(secret: Self::Secret, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

pub(crate) struct Sntrup761;

impl PqKem for Sntrup761 {
    const PUBLIC_KEY_LEN: usize = sntrup_kem::sntrup761::PUBLIC_KEY_SIZE;
    const CIPHERTEXT_LEN: usize = sntrup_kem::sntrup761::CIPHERTEXT_SIZE;
    type DecapsulationKey = sntrup_kem::sntrup761::DecapsulationKey;

    fn generate() -> (Self::DecapsulationKey, Vec<u8>) {
        let (public, secret) = sntrup_kem::sntrup761::generate_key(&mut rand::rng());
        (secret, public.as_ref().to_vec())
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let public =
            sntrup_kem::sntrup761::EncapsulationKey::try_from(public).map_err(|_| Error::Kex)?;
        let (ciphertext, shared) = public.encapsulate(&mut rand::rng());
        Ok((
            ciphertext.as_ref().to_vec(),
            Zeroizing::new(shared.as_ref().to_vec()),
        ))
    }

    fn decapsulate(
        key: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let ciphertext =
            sntrup_kem::sntrup761::Ciphertext::try_from(ciphertext).map_err(|_| Error::Kex)?;
        Ok(Zeroizing::new(
            key.decapsulate(&ciphertext).as_ref().to_vec(),
        ))
    }
}

/// ML-KEM-768 and ML-KEM-1024 (FIPS 203).
pub(crate) struct MlKem<P>(PhantomData<P>);

macro_rules! ml_kem_impl {
    ($params:ty, $public_len:expr, $ciphertext_len:expr) => {
        impl PqKem for MlKem<$params> {
            const PUBLIC_KEY_LEN: usize = $public_len;
            const CIPHERTEXT_LEN: usize = $ciphertext_len;
            type DecapsulationKey = Box<ml_kem::kem::DecapsulationKey<$params>>;

            fn generate() -> (Self::DecapsulationKey, Vec<u8>) {
                let (secret, public) = <$params>::generate_keypair_from_rng(&mut rand::rng());
                (Box::new(secret), public.to_bytes().to_vec())
            }

            fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
                if public.len() != Self::PUBLIC_KEY_LEN {
                    return Err(Error::Kex);
                }
                // new_from_slice runs FIPS 203 section 7.2: the length and modulus checks.
                let public = ml_kem::kem::EncapsulationKey::<$params>::new_from_slice(public)
                    .map_err(|_| Error::Kex)?;
                let (ciphertext, shared) = public.encapsulate_with_rng(&mut rand::rng());
                Ok((
                    ciphertext.as_slice().to_vec(),
                    Zeroizing::new(shared.as_slice().to_vec()),
                ))
            }

            fn decapsulate(
                key: &Self::DecapsulationKey,
                ciphertext: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, Error> {
                // FIPS 203 section 7.3: the ciphertext length check. The other two checks are on
                // the decapsulation key, which this side generated itself.
                let ciphertext =
                    ml_kem::Ciphertext::<$params>::try_from(ciphertext).map_err(|_| Error::Kex)?;
                Ok(Zeroizing::new(
                    key.decapsulate(&ciphertext).as_slice().to_vec(),
                ))
            }
        }
    };
}

ml_kem_impl!(MlKem768, 1184, 1088);
ml_kem_impl!(MlKem1024, 1568, 1568);

pub(crate) struct X25519;

impl Classical for X25519 {
    type Secret = Zeroizing<[u8; 32]>;

    fn accepts_public_len(len: usize) -> bool {
        len == 32
    }

    fn generate() -> (Self::Secret, Vec<u8>) {
        let secret = Zeroizing::new(rand::random::<[u8; 32]>());
        let public = MontgomeryPoint::mul_base_clamped(*secret);
        (secret, public.0.to_vec())
    }

    fn agree(secret: Self::Secret, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if peer.len() != 32 {
            return Err(Error::Kex);
        }
        let mut point = MontgomeryPoint([0; 32]);
        point.0.copy_from_slice(peer);
        let shared = point.mul_clamped(*secret);
        if shared.0 == [0u8; 32] {
            // Non-contributory: the peer sent a low-order point.
            debug!("peer sent a low-order curve25519 pubkey");
            return Err(Error::Kex);
        }
        Ok(Zeroizing::new(shared.0.to_vec()))
    }
}

/// ECDH on a NIST curve, as in ecdh-sha2-nistp256 and ecdh-sha2-nistp384 (RFC 5656).
pub(crate) struct NistEcdh<C>(PhantomData<C>);

impl<C> Classical for NistEcdh<C>
where
    C: CurveArithmetic + PointCompression + 'static,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    EphemeralSecret<C>: Send,
{
    type Secret = EphemeralSecret<C>;

    fn accepts_public_len(len: usize) -> bool {
        // SEC1 uncompressed (sent by this side and by OpenSSH) or compressed, which RFC 10042
        // allows.
        let field = <FieldBytesSize<C> as typenum::Unsigned>::USIZE;
        len == 1 + 2 * field || len == 1 + field
    }

    fn generate() -> (Self::Secret, Vec<u8>) {
        let secret = EphemeralSecret::<C>::generate_from_rng(&mut rand::rng());
        let public = secret.public_key().to_sec1_bytes().to_vec();
        (secret, public)
    }

    fn agree(secret: Self::Secret, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !Self::accepts_public_len(peer.len()) {
            return Err(Error::Kex);
        }
        // Rejects points that are off the curve, not canonically encoded, or the identity.
        let peer = elliptic_curve::PublicKey::<C>::from_sec1_bytes(peer).map_err(|_| Error::Kex)?;
        let shared = secret.diffie_hellman(&peer);
        // The x-coordinate as a fixed-size big-endian string (RFC 10042 section 2.4).
        Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
    }
}

pub(crate) type Sntrup761X25519Sha512 = HybridKex<Sntrup761, X25519, sha2::Sha512>;
pub(crate) type MlKem768NistP256Sha256 =
    HybridKex<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>;
pub(crate) type MlKem1024NistP384Sha384 =
    HybridKex<MlKem<MlKem1024>, NistEcdh<NistP384>, sha2::Sha384>;

pub(crate) struct HybridKexType<K, C, D>(PhantomData<fn() -> (K, C, D)>);

impl<K, C, D> HybridKexType<K, C, D> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<K, C, D> KexType for HybridKexType<K, C, D>
where
    K: PqKem,
    C: Classical,
    D: Digest,
    HybridKex<K, C, D>: Into<KexAlgorithm>,
{
    fn make(&self) -> KexAlgorithm {
        HybridKex::<K, C, D> {
            kem_secret: None,
            classical_secret: None,
            shared: None,
            _digest: PhantomData,
        }
        .into()
    }
}

#[doc(hidden)]
pub struct HybridKex<K: PqKem, C: Classical, D> {
    kem_secret: Option<K::DecapsulationKey>,
    classical_secret: Option<C::Secret>,
    /// K = HASH(K_PQ || K_CL)
    shared: Option<Zeroizing<Vec<u8>>>,
    _digest: PhantomData<fn() -> D>,
}

impl<K: PqKem, C: Classical, D> std::fmt::Debug for HybridKex<K, C, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "HybridKex {{ kem_secret: [hidden], classical_secret: [hidden], shared: [hidden] }}"
        )
    }
}

impl<K: PqKem, C: Classical, D: Digest> HybridKex<K, C, D> {
    fn combine(k_pq: &[u8], k_cl: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut hasher = D::new();
        hasher.update(k_pq);
        hasher.update(k_cl);
        Zeroizing::new(hasher.finalize().to_vec())
    }

    /// Split a received C_INIT or S_REPLY into its post-quantum and classical parts.
    fn split(value: &[u8], pq_len: usize) -> Result<(&[u8], &[u8]), Error> {
        if value.len() < pq_len || !C::accepts_public_len(value.len() - pq_len) {
            return Err(Error::Kex);
        }
        Ok(value.split_at(pq_len))
    }
}

impl<K: PqKem, C: Classical, D: Digest> KexAlgorithmImplementor for HybridKex<K, C, D> {
    fn skip_exchange(&self) -> bool {
        false
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        debug!("server_dh (post-quantum hybrid)");

        if payload.first() != Some(&msg::KEX_HYBRID_INIT) || payload.len() < 5 {
            return Err(Error::Inconsistent);
        }
        #[allow(clippy::indexing_slicing)] // length checked
        let c_init_len = BigEndian::read_u32(&payload[1..5]) as usize;
        // Exactly one string and nothing after it.
        if payload.len() != 5 + c_init_len {
            return Err(Error::Inconsistent);
        }
        #[allow(clippy::indexing_slicing)] // length checked
        let c_init = &payload[5..];
        let (c_pk2, c_pk1) = Self::split(c_init, K::PUBLIC_KEY_LEN)?;

        let (s_ct2, k_pq) = K::encapsulate(c_pk2)?;
        let (secret, s_pk1) = C::generate();
        let k_cl = C::agree(secret, c_pk1)?;

        exchange.server_ephemeral.clear();
        exchange.server_ephemeral.extend_from_slice(&s_ct2);
        exchange.server_ephemeral.extend_from_slice(&s_pk1);

        self.shared = Some(Self::combine(&k_pq, &k_cl));
        Ok(())
    }

    fn client_dh(
        &mut self,
        client_ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), Error> {
        let (kem_secret, c_pk2) = K::generate();
        let (classical_secret, c_pk1) = C::generate();

        client_ephemeral.clear();
        client_ephemeral.extend_from_slice(&c_pk2);
        client_ephemeral.extend_from_slice(&c_pk1);

        msg::KEX_HYBRID_INIT.encode(writer)?;
        client_ephemeral.as_slice().encode(writer)?;

        self.kem_secret = Some(kem_secret);
        self.classical_secret = Some(classical_secret);
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey_: &[u8]) -> Result<(), Error> {
        let (s_ct2, s_pk1) = Self::split(remote_pubkey_, K::CIPHERTEXT_LEN)?;
        let kem_secret = self.kem_secret.take().ok_or(Error::KexInit)?;
        let classical_secret = self.classical_secret.take().ok_or(Error::KexInit)?;

        let k_pq = K::decapsulate(&kem_secret, s_ct2)?;
        let k_cl = C::agree(classical_secret, s_pk1)?;

        self.shared = Some(Self::combine(&k_pq, &k_cl));
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        // The combined K: neither half alone is the session's secret.
        self.shared.as_ref().map(|k| k.as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, Error> {
        let shared = self.shared.as_ref().ok_or(Error::KexInit)?;

        buffer.clear();
        exchange.client_id.encode(buffer)?;
        exchange.server_id.encode(buffer)?;
        exchange.client_kex_init.encode(buffer)?;
        exchange.server_kex_init.encode(buffer)?;
        buffer.extend(key);
        exchange.client_ephemeral.encode(buffer)?;
        exchange.server_ephemeral.encode(buffer)?;
        shared.as_slice().encode(buffer)?;

        let mut hasher = D::new();
        hasher.update(&buffer);
        Ok(hasher.finalize().to_vec())
    }

    fn compute_keys(
        &self,
        session_id: &[u8],
        exchange_hash: &[u8],
        cipher: cipher::Name,
        remote_to_local_mac: mac::Name,
        local_to_remote_mac: mac::Name,
        is_server: bool,
    ) -> Result<super::cipher::CipherPair, Error> {
        let shared = self.shared.as_ref().ok_or(Error::KexInit)?;
        let shared_secret = SharedSecret::from_string(shared)?;
        compute_keys::<D>(
            Some(&shared_secret),
            session_id,
            exchange_hash,
            cipher,
            remote_to_local_mac,
            local_to_remote_mac,
            is_server,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_message(c_init: &[u8]) -> Vec<u8> {
        let mut payload = vec![msg::KEX_HYBRID_INIT];
        payload.extend_from_slice(&(c_init.len() as u32).to_be_bytes());
        payload.extend_from_slice(c_init);
        payload
    }

    fn new<K: PqKem, C: Classical, D: Digest>() -> HybridKex<K, C, D> {
        HybridKex {
            kem_secret: None,
            classical_secret: None,
            shared: None,
            _digest: PhantomData,
        }
    }

    /// Runs one exchange between two instances and returns (client K, server K, C_INIT, S_REPLY).
    fn exchange<K: PqKem, C: Classical, D: Digest>() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut client = new::<K, C, D>();
        let mut server = new::<K, C, D>();
        let mut c_init = Vec::new();
        let mut message = Vec::new();
        client.client_dh(&mut c_init, &mut message).unwrap();
        assert_eq!(message, init_message(&c_init));

        let mut exchange = Exchange::new(b"client", b"server");
        exchange.client_ephemeral = c_init.clone();
        server.server_dh(&mut exchange, &message).unwrap();
        client
            .compute_shared_secret(&exchange.server_ephemeral)
            .unwrap();
        (
            client.shared.unwrap().to_vec(),
            server.shared.unwrap().to_vec(),
            c_init,
            exchange.server_ephemeral,
        )
    }

    #[test]
    fn sntrup761x25519_agrees_with_the_expected_sizes() {
        let (client, server, c_init, s_reply) = exchange::<Sntrup761, X25519, sha2::Sha512>();
        assert_eq!(client, server);
        assert_eq!(client.len(), 64);
        // RFC 9941 section 3
        assert_eq!(c_init.len(), 1190);
        assert_eq!(s_reply.len(), 1071);
    }

    #[test]
    fn mlkem768nistp256_agrees_with_the_expected_sizes() {
        let (client, server, c_init, s_reply) =
            exchange::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
        assert_eq!(client, server);
        assert_eq!(client.len(), 32);
        assert_eq!(c_init.len(), 1184 + 65);
        assert_eq!(s_reply.len(), 1088 + 65);
    }

    #[test]
    fn mlkem1024nistp384_agrees_with_the_expected_sizes() {
        let (client, server, c_init, s_reply) =
            exchange::<MlKem<MlKem1024>, NistEcdh<NistP384>, sha2::Sha384>();
        assert_eq!(client, server);
        assert_eq!(client.len(), 48);
        assert_eq!(c_init.len(), 1568 + 97);
        assert_eq!(s_reply.len(), 1568 + 97);
    }

    /// RFC 9941 appendix A: K = SHA-512(KEM key || X25519 key), encoded as a string.
    #[test]
    fn rfc9941_shared_secret_vector() {
        let kem_key =
            hex_literal::hex!("2c0c5a36e67770b4d8ab389a92963acd10823836 40be2d660802b817cfebb9be");
        let x25519_key =
            hex_literal::hex!("9b737d41d6cfbb1256c58cad0a6ae2c9bf84a90a 7291eb52e4c181c8d2447b56");
        let encoded = hex_literal::hex!(
            "0000004042545844 6f22756304ded75a 1f23fef9b18b36eb e0e6e260c3001263"
            "b0183f424907e6d8 22b3b76c6c3837b5 b41fb0d07635c757 e65efbefcb5bc38a"
            "1a15a96d"
        );
        let k = Sntrup761X25519Sha512::combine(&kem_key, &x25519_key);
        let mut out = Vec::new();
        k.as_slice().encode(&mut out).unwrap();
        assert_eq!(out, encoded);
    }

    #[test]
    fn wrong_lengths_are_refused() {
        // C_INIT one byte short and one byte long, for each method
        fn check<K: PqKem, C: Classical, D: Digest>() {
            let mut client = new::<K, C, D>();
            let mut c_init = Vec::new();
            client.client_dh(&mut c_init, &mut Vec::new()).unwrap();
            for bad in [
                &c_init[..c_init.len() - 1],
                &[c_init.as_slice(), &[0]].concat()[..],
            ] {
                let mut server = new::<K, C, D>();
                let mut exchange = Exchange::new(b"client", b"server");
                assert!(server.server_dh(&mut exchange, &init_message(bad)).is_err());
            }
            // trailing data after the C_INIT string
            let mut server = new::<K, C, D>();
            let mut exchange = Exchange::new(b"client", b"server");
            let mut message = init_message(&c_init);
            message.push(0);
            assert!(server.server_dh(&mut exchange, &message).is_err());
            // wrong message number
            let mut message = init_message(&c_init);
            message[0] = msg::KEX_HYBRID_REPLY;
            assert!(server.server_dh(&mut exchange, &message).is_err());
            // an S_REPLY of the wrong length
            let short = vec![0u8; K::CIPHERTEXT_LEN];
            assert!(client.compute_shared_secret(&short).is_err());
        }
        check::<Sntrup761, X25519, sha2::Sha512>();
        check::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
        check::<MlKem<MlKem1024>, NistEcdh<NistP384>, sha2::Sha384>();
    }

    #[test]
    fn invalid_classical_points_are_refused() {
        // The X25519 low-order points russh refuses for curve25519-sha256.
        let low_order: [[u8; 32]; 4] = [
            [0; 32],
            hex_literal::hex!("0100000000000000000000000000000000000000000000000000000000000000"),
            hex_literal::hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex_literal::hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ];
        let mut c_init = Vec::new();
        new::<Sntrup761, X25519, sha2::Sha512>()
            .client_dh(&mut c_init, &mut Vec::new())
            .unwrap();
        for point in low_order {
            let mut bad = c_init[..Sntrup761::PUBLIC_KEY_LEN].to_vec();
            bad.extend_from_slice(&point);
            let mut server = new::<Sntrup761, X25519, sha2::Sha512>();
            let mut exchange = Exchange::new(b"client", b"server");
            assert!(
                server
                    .server_dh(&mut exchange, &init_message(&bad))
                    .is_err()
            );
        }

        // P-256: the identity, a point off the curve, and an unknown SEC1 tag
        let mut c_init = Vec::new();
        new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>()
            .client_dh(&mut c_init, &mut Vec::new())
            .unwrap();
        let (pq, ecdh) = c_init.split_at(1184);
        let mut off_curve = ecdh.to_vec();
        off_curve[64] ^= 1;
        let mut bad_tag = ecdh.to_vec();
        bad_tag[0] = 0x05;
        for point in [vec![0u8; 65], off_curve, bad_tag] {
            let mut server = new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
            let mut exchange = Exchange::new(b"client", b"server");
            let bad = [pq, point.as_slice()].concat();
            assert!(
                server
                    .server_dh(&mut exchange, &init_message(&bad))
                    .is_err()
            );
        }
    }

    #[test]
    fn compressed_nist_points_are_accepted() {
        // RFC 10042 allows point compression; the result must be the same shared secret.
        let mut client = new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
        let mut c_init = Vec::new();
        client.client_dh(&mut c_init, &mut Vec::new()).unwrap();
        let (pq, ecdh) = c_init.split_at(1184);
        let point = elliptic_curve::PublicKey::<NistP256>::from_sec1_bytes(ecdh).unwrap();
        let compressed = point.to_sec1_point(true);
        let compressed_init = [pq, compressed.as_bytes()].concat();
        assert_eq!(compressed_init.len(), 1184 + 33);

        let mut server = new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
        let mut exchange = Exchange::new(b"client", b"server");
        server
            .server_dh(&mut exchange, &init_message(&compressed_init))
            .unwrap();
        client
            .compute_shared_secret(&exchange.server_ephemeral)
            .unwrap();
        assert_eq!(
            client.shared.unwrap().to_vec(),
            server.shared.unwrap().to_vec()
        );
    }

    /// draft-josefsson-ntruprime-streamlined-00 section 7: decapsulating the published
    /// ciphertexts with the published secret keys gives the published shared secrets.
    #[test]
    fn sntrup761_draft_test_vectors() {
        let text = include_str!("testdata/sntrup761-kat.txt");
        let mut vectors = Vec::new();
        let mut current = std::collections::HashMap::new();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            if line.is_empty() {
                if !current.is_empty() {
                    vectors.push(std::mem::take(&mut current));
                }
                continue;
            }
            let (name, value) = line.split_once(" = ").unwrap();
            current.insert(name.to_string(), value.to_string());
        }
        if !current.is_empty() {
            vectors.push(current);
        }
        assert_eq!(vectors.len(), 2);
        for v in vectors {
            let sk = hex::decode(&v["sk"]).unwrap();
            let ct = hex::decode(&v["ct"]).unwrap();
            let ss = hex::decode(&v["ss"]).unwrap();
            let pk = hex::decode(&v["pk"]).unwrap();
            assert_eq!(pk.len(), Sntrup761::PUBLIC_KEY_LEN);
            assert_eq!(ct.len(), Sntrup761::CIPHERTEXT_LEN);
            let key = sntrup_kem::sntrup761::DecapsulationKey::try_from(sk.as_slice()).unwrap();
            let shared = Sntrup761::decapsulate(&key, &ct).unwrap();
            assert_eq!(shared.as_slice(), ss.as_slice(), "count {}", v["count"]);
        }
    }

    /// ML-KEM-768 and ML-KEM-1024 against OpenSSL 3.5, both ways, through this module's own
    /// encapsulate and decapsulate. OpenSSL shares no code with the ml-kem crate, so this pins
    /// the parameter sets that OpenSSH 10.5 cannot test (mlkem1024nistp384-sha384).
    /// Runs only when GHOSTSHELL_OPENSSL names an openssl executable (vendor/interop does).
    #[test]
    fn mlkem_against_openssl() {
        let Ok(openssl) = std::env::var("GHOSTSHELL_OPENSSL") else {
            eprintln!("GHOSTSHELL_OPENSSL not set; skipped");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let openssl = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new(&openssl)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let os = |s: &'static str| std::ffi::OsStr::new(s);

        fn check<K: PqKem>(
            algorithm: &'static str,
            openssl: &dyn Fn(&[&std::ffi::OsStr]),
            path: &dyn Fn(&str) -> std::path::PathBuf,
            os: &dyn Fn(&'static str) -> &'static std::ffi::OsStr,
        ) {
            // OpenSSL's key; this module encapsulates, OpenSSL decapsulates.
            let key = path("key.der");
            let public = path("public.der");
            openssl(&[
                os("genpkey"),
                os("-algorithm"),
                os(algorithm),
                os("-outform"),
                os("DER"),
                os("-out"),
                key.as_os_str(),
            ]);
            openssl(&[
                os("pkey"),
                os("-inform"),
                os("DER"),
                os("-in"),
                key.as_os_str(),
                os("-pubout"),
                os("-outform"),
                os("DER"),
                os("-out"),
                public.as_os_str(),
            ]);
            let spki = std::fs::read(&public).unwrap();
            let raw = &spki[spki.len() - K::PUBLIC_KEY_LEN..];
            let (ciphertext, ours) = K::encapsulate(raw).unwrap();
            assert_eq!(ciphertext.len(), K::CIPHERTEXT_LEN);
            std::fs::write(path("ct.bin"), &ciphertext).unwrap();
            openssl(&[
                os("pkeyutl"),
                os("-decap"),
                os("-keyform"),
                os("DER"),
                os("-inkey"),
                key.as_os_str(),
                os("-in"),
                path("ct.bin").as_os_str(),
                os("-secret"),
                path("ss.bin").as_os_str(),
            ]);
            assert_eq!(
                std::fs::read(path("ss.bin")).unwrap(),
                ours.as_slice(),
                "{algorithm}: OpenSSL decapsulation"
            );

            // This module's key; OpenSSL encapsulates, this module decapsulates.
            let (secret, raw) = K::generate();
            let mut spki = spki[..spki.len() - K::PUBLIC_KEY_LEN].to_vec();
            spki.extend_from_slice(&raw);
            std::fs::write(&public, &spki).unwrap();
            openssl(&[
                os("pkeyutl"),
                os("-encap"),
                os("-pubin"),
                os("-keyform"),
                os("DER"),
                os("-inkey"),
                public.as_os_str(),
                os("-out"),
                path("ct2.bin").as_os_str(),
                os("-secret"),
                path("ss2.bin").as_os_str(),
            ]);
            let theirs = K::decapsulate(&secret, &std::fs::read(path("ct2.bin")).unwrap()).unwrap();
            assert_eq!(
                std::fs::read(path("ss2.bin")).unwrap(),
                theirs.as_slice(),
                "{algorithm}: OpenSSL encapsulation"
            );
        }
        check::<MlKem<MlKem768>>("ML-KEM-768", &openssl, &path, &os);
        check::<MlKem<MlKem1024>>("ML-KEM-1024", &openssl, &path, &os);
    }

    #[test]
    fn mlkem_encapsulation_key_check_is_applied() {
        // FIPS 203 section 7.2: a coefficient of 3329 or more fails the modulus check.
        let mut c_init = Vec::new();
        new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>()
            .client_dh(&mut c_init, &mut Vec::new())
            .unwrap();
        c_init[0] = 0xff;
        c_init[1] |= 0x0f;
        let mut server = new::<MlKem<MlKem768>, NistEcdh<NistP256>, sha2::Sha256>();
        let mut exchange = Exchange::new(b"client", b"server");
        assert!(
            server
                .server_dh(&mut exchange, &init_message(&c_init))
                .is_err()
        );
    }
}
