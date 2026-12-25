use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use rsa::BoxedUint;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const PLAIN: &str = "plain";
pub const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

const PRIME: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381",
    "FFFFFFFFFFFFFFFF",
);
const BYTES: usize = 128;
const BITS: u32 = 1024;

type Encryptor = cbc::Encryptor<aes::Aes128>;
type Decryptor = cbc::Decryptor<aes::Aes128>;

#[derive(Clone)]
pub struct SessionKey(Zeroizing<[u8; 16]>);

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

fn prime() -> BoxedUint {
    BoxedUint::from_be_hex(PRIME, BITS).expect("the RFC 2409 group 2 prime parses")
}

fn number(bytes: &[u8]) -> Option<BoxedUint> {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    BoxedUint::from_be_slice(&bytes[start..], BITS).ok()
}

/// `base ^ exponent` in the group, always `BYTES` long.
fn power(base: &BoxedUint, exponent: &BoxedUint) -> Zeroizing<Vec<u8>> {
    let prime = prime().to_odd().expect("the prime is odd");
    Zeroizing::new(base.pow_mod(exponent, &prime).to_be_bytes().into_vec())
}

fn generator() -> BoxedUint {
    BoxedUint::from_be_slice(&[2], BITS).expect("2 fits")
}

fn private() -> Option<BoxedUint> {
    let mut bytes = Zeroizing::new([0u8; BYTES]);
    getrandom::fill(bytes.as_mut()).ok()?;
    number(bytes.as_ref())
}

#[must_use]
pub fn agree(peer: &[u8]) -> Option<(Vec<u8>, SessionKey)> {
    let peer = number(peer)?;
    let one = number(&[1])?;
    if peer <= one || peer >= prime().wrapping_sub(&one) {
        return None;
    }
    let exponent = private()?;
    Some((power(&generator(), &exponent).to_vec(), derive(&power(&peer, &exponent))))
}

pub struct Client {
    exponent: BoxedUint,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client(..)")
    }
}

impl Client {
    #[must_use]
    pub fn start() -> Option<(Self, Vec<u8>)> {
        let exponent = private()?;
        let public = power(&generator(), &exponent).to_vec();
        Some((Self { exponent }, public))
    }

    #[must_use]
    pub fn finish(&self, server: &[u8]) -> Option<SessionKey> {
        Some(derive(&power(&number(server)?, &self.exponent)))
    }
}

fn derive(shared: &[u8]) -> SessionKey {
    let mut key = Zeroizing::new([0u8; 16]);
    hkdf::Hkdf::<Sha256>::new(None, shared).expand(&[], key.as_mut()).expect("16 bytes is a valid HKDF length");
    SessionKey(key)
}

impl SessionKey {
    #[must_use]
    pub fn seal(&self, plain: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).ok()?;
        let sealed = Encryptor::new((&*self.0).into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plain);
        Some((iv.to_vec(), sealed))
    }

    #[must_use]
    pub fn open(&self, iv: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let iv: [u8; 16] = iv.try_into().ok()?;
        Decryptor::new((&*self.0).into(), &iv.into()).decrypt_padded_vec::<Pkcs7>(sealed).ok().map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_reach_the_same_key_and_secrets_round_trip() {
        let (client, public) = Client::start().expect("client");
        let (server_public, server_key) = agree(&public).expect("a valid peer");
        let client_key = client.finish(&server_public).expect("a valid answer");
        let (iv, sealed) = client_key.seal(b"chrome-key").expect("seal");
        assert_ne!(sealed, b"chrome-key");
        assert_eq!(server_key.open(&iv, &sealed).expect("open").as_slice(), b"chrome-key");
        let (iv, sealed) = server_key.seal(b"reply").expect("seal");
        assert_eq!(client_key.open(&iv, &sealed).expect("open").as_slice(), b"reply");
    }

    #[test]
    fn values_outside_the_group_are_refused() {
        assert!(agree(&[]).is_none());
        assert!(agree(&[1]).is_none());
        assert!(agree(&prime().wrapping_sub(number(&[1]).expect("1 fits")).to_be_bytes()).is_none());
        assert!(agree(&prime().to_be_bytes()).is_none());
        assert!(SessionKey(Zeroizing::new([0u8; 16])).open(&[0u8; 3], &[0u8; 16]).is_none());
    }
}
