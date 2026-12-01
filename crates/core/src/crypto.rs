use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("bad signature")]
    BadSignature,
    #[error("decryption failed")]
    Decrypt,
    #[error("malformed data: {0}")]
    Malformed(String),
    #[error("not authorised: {0}")]
    Unauthorised(String),
}
pub type Result<T> = std::result::Result<T, CryptoError>;

macro_rules! hex_newtype {
    ($n:ident, $len:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub struct $n(pub [u8; $len]);
        impl Serialize for $n {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.serialize_str(&HEXLOWER.encode(&self.0))
            }
        }
        impl<'de> Deserialize<'de> for $n {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                let v = HEXLOWER.decode(s.as_bytes()).map_err(serde::de::Error::custom)?;
                let a: [u8; $len] = v.try_into().map_err(|_| serde::de::Error::custom("bad length"))?;
                Ok($n(a))
            }
        }
        impl $n {
            pub fn to_hex(&self) -> String {
                HEXLOWER.encode(&self.0)
            }
            pub fn random() -> Self {
                let mut a = [0u8; $len];
                OsRng.fill_bytes(&mut a);
                $n(a)
            }
        }
    };
}
hex_newtype!(PubKey, 32);
hex_newtype!(Sig, 64);
hex_newtype!(Nonce16, 16);
hex_newtype!(Nonce12, 12);

/// Variable-length bytes serialised as hex.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HexBytes(pub Vec<u8>);
impl Serialize for HexBytes {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&HEXLOWER.encode(&self.0))
    }
}
impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(HexBytes(HEXLOWER.decode(s.as_bytes()).map_err(serde::de::Error::custom)?))
    }
}

// ------------------------------------------------------------------ identity

#[derive(Clone)]
pub struct Identity {
    sk: SigningKey,
}
impl Identity {
    pub fn generate() -> Self {
        Identity { sk: SigningKey::generate(&mut OsRng) }
    }
    pub fn from_hex(s: &str) -> Result<Self> {
        let v = HEXLOWER.decode(s.trim().as_bytes()).map_err(|e| CryptoError::Malformed(e.to_string()))?;
        let a: [u8; 32] = v.try_into().map_err(|_| CryptoError::Malformed("seed length".into()))?;
        Ok(Identity { sk: SigningKey::from_bytes(&a) })
    }
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.sk.to_bytes())
    }
    pub fn pubkey(&self) -> PubKey {
        PubKey(self.sk.verifying_key().to_bytes())
    }
    pub fn sign(&self, ctx: &str, msg: &[u8]) -> Sig {
        Sig(self.sk.sign(&ctx_bytes(ctx, msg)).to_bytes())
    }
}

fn ctx_bytes(ctx: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ctx.len() + 1 + msg.len());
    v.extend_from_slice(ctx.as_bytes());
    v.push(0);
    v.extend_from_slice(msg);
    v
}

pub fn verify(pk: &PubKey, ctx: &str, msg: &[u8], sig: &Sig) -> Result<()> {
    let vk = VerifyingKey::from_bytes(&pk.0).map_err(|_| CryptoError::BadSignature)?;
    let s = Signature::from_bytes(&sig.0);
    vk.verify(&ctx_bytes(ctx, msg), &s).map_err(|_| CryptoError::BadSignature)
}

// ------------------------------------------------------------------- signed

/// A JSON payload (kept as its exact string) with a signature over it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signed {
    pub payload: String,
    pub signer: PubKey,
    pub sig: Sig,
}
impl Signed {
    pub fn new<T: Serialize>(id: &Identity, ctx: &str, v: &T) -> Self {
        let payload = serde_json::to_string(v).expect("serialisable");
        let sig = id.sign(ctx, payload.as_bytes());
        Signed { payload, signer: id.pubkey(), sig }
    }
    pub fn verify(&self, ctx: &str) -> Result<()> {
        verify(&self.signer, ctx, self.payload.as_bytes(), &self.sig)
    }
    pub fn open<T: DeserializeOwned>(&self, ctx: &str) -> Result<T> {
        self.verify(ctx)?;
        serde_json::from_str(&self.payload).map_err(|e| CryptoError::Malformed(e.to_string()))
    }
}

// --------------------------------------------------------------- room codes

/// The room code announced by the TAs is a fingerprint of the exam root key.
/// Students only accept TAs whose certificate chain ends at a key matching it.
pub fn room_code(root: &PubKey) -> String {
    let mut h = Sha256::new();
    h.update(b"plcguard/room/v1");
    h.update(root.0);
    let d = h.finalize();
    let s = BASE32_NOPAD.encode(&d[..5]); // exactly 8 chars (40 bits)

    format!("{}-{}", &s[0..4], &s[4..8])
}

pub fn normalise_room_code(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            '0' => 'O',
            '1' => 'L',
            '8' => 'B',
            c => c,
        })
        .collect()
}

pub fn room_matches(code: &str, root: &PubKey) -> bool {
    normalise_room_code(code) == normalise_room_code(&room_code(root))
}

// --------------------------------------------------------------------- aead

/// Per-student symmetric key: HKDF(app secret fragments, salt = room code, info = student id).
pub fn student_key(room_code: &str, student_id: &str) -> [u8; 32] {
    let salt = normalise_room_code(room_code);
    let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &crate::secret::app_secret());
    let mut out = [0u8; 32];
    hk.expand(format!("plcguard/v1/student/{student_id}").as_bytes(), &mut out)
        .expect("32 bytes is a valid length");
    out
}

pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> (Nonce12, Vec<u8>) {
    let n = Nonce12::random();
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    let ct = c
        .encrypt(Nonce::from_slice(&n.0), Payload { msg: plain, aad })
        .expect("encryption cannot fail");
    (n, ct)
}

pub fn open(key: &[u8; 32], aad: &[u8], nonce: &Nonce12, ct: &[u8]) -> Result<Vec<u8>> {
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    c.decrypt(Nonce::from_slice(&nonce.0), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::Decrypt)
}

/// Derives a 32-byte subkey using HKDF-SHA256.
pub fn derive_key(base: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), base);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32 bytes is valid");
    out
}

/// Keyed 16-byte authentication tag (HKDF-SHA256) used to authenticate lightweight file requests.
pub fn mac_tag(key: &[u8; 32], ctx: &str, msg: &[u8]) -> HexBytes {
    let mut h = Sha256::new();
    h.update(key);
    h.update(b"\0");
    h.update(ctx.as_bytes());
    h.update(b"\0");
    h.update(msg);
    HexBytes(h.finalize()[..16].to_vec())
}

pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(data))
}

impl Identity {
    /// Generate a root key whose room code starts with `prefix` (at most 4 letters A-Z / digits 2-7).
    /// The remaining characters stay a fingerprint of the key, so the code still proves the TA's identity.
    pub fn generate_with_room_prefix(prefix: &str) -> Result<Identity> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let want = normalise_room_code(prefix);
        if want.len() > 4 || !want.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')) {
            return Err(CryptoError::Malformed("پیشوند باید حداکثر ۴ حرف انگلیسی یا رقم ۲ تا ۷ باشد".into()));
        }
        if want.is_empty() {
            return Ok(Identity::generate());
        }
        let found = std::sync::Mutex::new(None::<Identity>);
        let done = AtomicBool::new(false);
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        std::thread::scope(|s| {
            for _ in 0..n {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let id = Identity::generate();
                        if normalise_room_code(&room_code(&id.pubkey())).starts_with(&want) {
                            *found.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
                            done.store(true, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        found.into_inner().unwrap_or_else(|e| e.into_inner()).ok_or(CryptoError::Malformed("no key".into()))
    }
}
