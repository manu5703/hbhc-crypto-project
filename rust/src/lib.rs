//! HBHC: Heartbeat-Bound Hierarchical Credentials (Deochake, arXiv 2605.20704).
//!
//! Rust implementation, byte-compatible with the Python reference in ../python
//! (checked by `hbhc-vectors` against docs/test_vectors.json). Crypto: k256.
//!
//! Wire formats (paper gives only the sizes; see docs/DECISIONS.md):
//!   pk          64 B  x || y            sig  64 B  r || s (low-s, RFC 6979)
//!   epoch        8 B  u64 big-endian    sentinel = 2^64 - 1
//!   commitment  32 B  SHA256(hpk_p || epoch)
//!   heartbeat  168 B  commitment || sigma_h || epoch || hpk_p
//!   hb_binding  32 B  SHA256(hpk_p || id_c)
//!   proof_data        challenge(32) || epoch(8) || sigma_h(64)
//!
//! Improvements (all off by default = the paper's protocol), mirroring python/:
//!   Fix 1 signed credentials   Fix 2 per-child heartbeats   Fix 3 hash chains
//!   Fix 4 sentinel memory + clock rollback   Fix 5 threshold root (FROST-style)
//!   Fix 6 signed scopes + action binding

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::signature::{Signer, Verifier as SigVerifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::bigint::U512;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

pub const EPOCH_SENTINEL: u64 = u64::MAX;
pub const HEARTBEAT_LEN: usize = 168;
pub type Pk = [u8; 64];
pub type Sig = [u8; 64];

// ---------------------------------------------------------------- parameters
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HbScheme {
    Ecdsa,
    HashChain,
}

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub dh: f64,
    pub w_max: f64,
    pub grace_epochs: u64,
    pub reject_future: bool,
    pub future_tolerance_epochs: u64,
    // improvements (all off = the paper's protocol)
    pub signed_creds: bool,  // Fix 1
    pub per_child_hb: bool,  // Fix 2
    pub replay_memory: bool, // Fix 4
    pub bind_action: bool,   // Fix 6
    pub hb_scheme: HbScheme, // Fix 3
    pub chain_len: u64,      // Fix 3
    // HBHC-v2 (docs/HBHC_V2.md)
    pub anchored_trust: bool, // Fix 8: child hpk in the signed credential; only pinned roots are trusted
    pub bind_audience: bool,  // Fix 9: proof names the verifier (+ channel binding)
    pub self_keys: bool,      // Fix 10: children generate their own keys (agent-level; see Python)
}

impl Default for Params {
    fn default() -> Self {
        Params { dh: 10.0, w_max: 30.0, grace_epochs: 0, reject_future: true, future_tolerance_epochs: 0,
                 signed_creds: false, per_child_hb: false, replay_memory: false, bind_action: false,
                 hb_scheme: HbScheme::Ecdsa, chain_len: 360,
                 anchored_trust: false, bind_audience: false, self_keys: false }
    }
}

impl Params {
    pub fn new(dh: f64, w_max: f64) -> Self {
        Params { dh, w_max, ..Default::default() }
    }
    /// HBHC-v2: Fixes 1, 2, 4, 6, 8, 9, 10 (same as Python's Params.v2()).
    pub fn v2(dh: f64, w_max: f64) -> Self {
        Params { dh, w_max, signed_creds: true, per_child_hb: true, replay_memory: true, bind_action: true,
                 anchored_trust: true, bind_audience: true, self_keys: true, ..Default::default() }
    }
    /// Heartbeats are addressed to one child (Fix 2, and always with hash chains).
    pub fn per_child(&self) -> bool {
        self.per_child_hb || self.hb_scheme == HbScheme::HashChain
    }
    /// W_max / Delta_h in epochs (Algorithm 3 line 1), plus grace.
    pub fn max_age(&self) -> i128 {
        (self.w_max / self.dh).round() as i128 + self.grace_epochs as i128
    }
    /// Theorem 1 bound.
    pub fn zombie_bound(&self, eps: f64) -> f64 {
        self.w_max + self.dh + eps + self.grace_epochs as f64 * self.dh
    }
}

pub fn epoch_of(t: f64, dh: f64) -> u64 {
    (t / dh).floor() as u64
}

pub fn now_secs() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

// ---------------------------------------------------------------- primitives
pub fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

pub fn kdf(key: &[u8], label: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(label);
    m.finalize().into_bytes().into()
}

fn scalar(b: &[u8; 32]) -> Option<Scalar> {
    Option::from(Scalar::from_repr(*FieldBytes::from_slice(b)))
}

/// BIP-32-style hardened derivation keyed by a label (SHA-256(label) replaces ser32(index)).
pub fn hd_derive(chain_code: &[u8], k_par: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let kp = scalar(k_par).expect("valid parent scalar");
    let mut counter: u32 = 0;
    loop {
        let lab = if counter == 0 { h(&[label]) } else { h(&[label, &counter.to_be_bytes()]) };
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(chain_code).expect("hmac key");
        m.update(&[0u8]);
        m.update(k_par);
        m.update(&lab);
        let i = m.finalize().into_bytes();
        let il: [u8; 32] = i[..32].try_into().unwrap();
        if let Some(s) = scalar(&il) {
            let k = s + kp;
            if k != Scalar::ZERO {
                return k.to_bytes().into();
            }
        }
        counter += 1;
    }
}

pub fn pk_bytes(sk: &SigningKey) -> Pk {
    let ep = sk.verifying_key().to_encoded_point(false);
    ep.as_bytes()[1..65].try_into().unwrap()
}

pub fn load_vk(pk: &Pk) -> Option<VerifyingKey> {
    let mut b = [0u8; 65];
    b[0] = 4;
    b[1..].copy_from_slice(pk);
    VerifyingKey::from_sec1_bytes(&b).ok()
}

fn low_s(sig: Signature) -> Signature {
    sig.normalize_s().unwrap_or(sig)
}

pub fn sign_digest(sk: &SigningKey, d: &[u8; 32]) -> Sig {
    let s: Signature = sk.sign_prehash(d).expect("sign");
    low_s(s).to_bytes().into()
}

pub fn sign_msg(sk: &SigningKey, msg: &[u8]) -> Sig {
    let s: Signature = sk.sign(msg);
    low_s(s).to_bytes().into()
}

fn parse_sig(sig: &Sig) -> Option<Signature> {
    let s = Signature::from_slice(sig).ok()?;
    if s.normalize_s().is_some() {
        return None; // high-s rejected
    }
    Some(s)
}

pub fn verify_digest(vk: &VerifyingKey, sig: &Sig, d: &[u8; 32]) -> bool {
    parse_sig(sig).map_or(false, |s| vk.verify_prehash(d, &s).is_ok())
}

pub fn verify_msg(vk: &VerifyingKey, sig: &Sig, msg: &[u8]) -> bool {
    parse_sig(sig).map_or(false, |s| vk.verify(msg, &s).is_ok())
}

// ---------------------------------------------------------------- keys
#[derive(Clone)]
pub struct AgentKeys {
    pub sk_bytes: [u8; 32],
    pub hsk_bytes: [u8; 32],
    pub cdk: [u8; 32],
    pub sk: SigningKey,
    pub hsk: SigningKey,
    pub pk: Pk,
    pub hpk: Pk,
}

impl AgentKeys {
    pub fn from_secret(sk_bytes: [u8; 32]) -> Self {
        let hsk_bytes = hd_derive(&kdf(&sk_bytes, b"heartbeat"), &sk_bytes, b"heartbeat");
        let cdk = kdf(&sk_bytes, b"children");
        let sk = SigningKey::from_slice(&sk_bytes).expect("sk");
        let hsk = SigningKey::from_slice(&hsk_bytes).expect("hsk");
        let pk = pk_bytes(&sk);
        let hpk = pk_bytes(&hsk);
        AgentKeys { sk_bytes, hsk_bytes, cdk, sk, hsk, pk, hpk }
    }

    /// Key generation (Table 4).
    pub fn generate() -> Self {
        loop {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b).expect("rng");
            if scalar(&b).map_or(false, |s| s != Scalar::ZERO) {
                return Self::from_secret(b);
            }
        }
    }

    /// Child derivation: sk_c = HDDerive(cdk_p, id_c) (Table 4).
    pub fn derive_child(&self, id: &str) -> Self {
        Self::from_secret(hd_derive(&self.cdk, &self.sk_bytes, id.as_bytes()))
    }
}

// ---------------------------------------------------------------- heartbeat
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub epoch: u64,
    pub commitment: [u8; 32],
    pub sig: Sig,
    pub hpk: Pk,
}

/// Paper: H(hpk || epoch).
pub fn commitment_of(hpk: &Pk, epoch: u64) -> [u8; 32] {
    h(&[hpk, &epoch.to_be_bytes()])
}

/// Fix 2: H(hpk || H(child_id) || epoch) when a child id is given.
pub fn commitment_to(hpk: &Pk, epoch: u64, child: Option<&str>) -> [u8; 32] {
    match child {
        None => commitment_of(hpk, epoch),
        Some(c) => h(&[hpk, &h(&[c.as_bytes()]), &epoch.to_be_bytes()]),
    }
}

impl Heartbeat {
    pub fn encode(&self) -> [u8; HEARTBEAT_LEN] {
        let mut b = [0u8; HEARTBEAT_LEN];
        b[0..32].copy_from_slice(&self.commitment);
        b[32..96].copy_from_slice(&self.sig);
        b[96..104].copy_from_slice(&self.epoch.to_be_bytes());
        b[104..168].copy_from_slice(&self.hpk);
        b
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != HEARTBEAT_LEN {
            return None;
        }
        Some(Heartbeat {
            commitment: b[0..32].try_into().ok()?,
            sig: b[32..96].try_into().ok()?,
            epoch: u64::from_be_bytes(b[96..104].try_into().ok()?),
            hpk: b[104..168].try_into().ok()?,
        })
    }
}

pub fn heartbeat_for_epoch(keys: &AgentKeys, epoch: u64) -> Heartbeat {
    let c = commitment_of(&keys.hpk, epoch);
    Heartbeat { epoch, commitment: c, sig: sign_digest(&keys.hsk, &c), hpk: keys.hpk }
}

/// Fix 2: heartbeat addressed to one child.
pub fn heartbeat_to(keys: &AgentKeys, epoch: u64, child: Option<&str>) -> Heartbeat {
    let c = commitment_to(&keys.hpk, epoch, child);
    Heartbeat { epoch, commitment: c, sig: sign_digest(&keys.hsk, &c), hpk: keys.hpk }
}

/// Algorithm 1.
pub fn heartbeat_gen(keys: &AgentKeys, t: f64, dh: f64) -> Heartbeat {
    heartbeat_for_epoch(keys, epoch_of(t, dh))
}

pub fn verify_heartbeat_sig(vk: &VerifyingKey, hpk: &Pk, epoch: u64, sig: &Sig) -> bool {
    verify_digest(vk, sig, &commitment_of(hpk, epoch))
}

// ---------------------------------------------------------------- heartbeat keys (ECDSA or threshold)
/// A parent's heartbeat-verification key: ECDSA, or a Schnorr group key for a threshold root (Fix 5).
#[derive(Clone)]
pub enum HbKey {
    Ecdsa(VerifyingKey),
    Schnorr(ProjectivePoint),
}

impl HbKey {
    pub fn from_hpk(hpk: &Pk) -> Option<Self> {
        load_vk(hpk).map(HbKey::Ecdsa)
    }
    pub fn verify_digest(&self, sig: &[u8], d: &[u8; 32]) -> bool {
        match self {
            HbKey::Ecdsa(vk) => <&Sig>::try_from(sig).map_or(false, |s| verify_digest(vk, s, d)),
            HbKey::Schnorr(y) => threshold::schnorr_verify(y, d, sig),
        }
    }
}

/// Anything that can sign as a parent: an agent's ECDSA heartbeat key or a threshold root.
pub trait HbSigner {
    fn hpk(&self) -> Pk;
    fn sign_hb_digest(&self, d: &[u8; 32]) -> Vec<u8>;
}

impl HbSigner for AgentKeys {
    fn hpk(&self) -> Pk {
        self.hpk
    }
    fn sign_hb_digest(&self, d: &[u8; 32]) -> Vec<u8> {
        sign_digest(&self.hsk, d).to_vec()
    }
}

pub fn verify_heartbeat_to(key: &HbKey, hpk: &Pk, epoch: u64, sig: &[u8], child: Option<&str>) -> bool {
    key.verify_digest(sig, &commitment_to(hpk, epoch, child))
}

// ---------------------------------------------------------------- credential & proof
#[derive(Clone, Debug, PartialEq)]
pub struct Credential {
    pub id: String,
    pub pk: Pk,
    pub hb_binding: [u8; 32],
    pub parent_id: Option<String>,
    pub depth: u32,
    // improvements (empty/zero in paper mode)
    pub scope: Vec<String>,           // Fix 6
    pub expires_at: f64,              // Fix 1 (0 = none)
    pub chain_anchor: Option<[u8; 32]>, // Fix 3
    pub chain_start: i64,             // Fix 3
    pub chain_len: u64,               // Fix 3
    pub parent_sig: Vec<u8>,          // Fix 1 (64 B ECDSA or 96 B threshold Schnorr)
    pub hpk: Option<Pk>,              // Fix 8: this agent's own heartbeat key
}

pub fn hb_binding(parent_hpk: &Pk, id: &str) -> [u8; 32] {
    h(&[parent_hpk, id.as_bytes()])
}

/// Credential creation (Table 4). Unsigned, as in the paper.
pub fn create_credential(id: &str, child_pk: &Pk, parent_hpk: &Pk, parent_id: Option<&str>, depth: u32) -> Credential {
    Credential {
        id: id.to_string(),
        pk: *child_pk,
        hb_binding: hb_binding(parent_hpk, id),
        parent_id: parent_id.map(str::to_string),
        depth,
        scope: vec![],
        expires_at: 0.0,
        chain_anchor: None,
        chain_start: 0,
        chain_len: 0,
        parent_sig: vec![],
        hpk: None,
    }
}

fn lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

impl Credential {
    /// Fix 1: the bytes the parent signs (same layout as Python's signed_part()).
    pub fn signed_part(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(256);
        lp(&mut o, self.id.as_bytes());
        o.extend_from_slice(&self.pk);
        o.extend_from_slice(&self.hb_binding);
        match &self.parent_id {
            None => o.push(0),
            Some(p) => {
                o.push(1);
                lp(&mut o, p.as_bytes());
            }
        }
        o.extend_from_slice(&self.depth.to_be_bytes());
        o.extend_from_slice(&(self.scope.len() as u32).to_be_bytes());
        for s in &self.scope {
            lp(&mut o, s.as_bytes());
        }
        o.extend_from_slice(&((self.expires_at * 1e6).round() as i64).to_be_bytes());
        lp(&mut o, self.chain_anchor.as_ref().map_or(&[][..], |a| &a[..]));
        o.extend_from_slice(&self.chain_start.to_be_bytes());
        o.extend_from_slice(&self.chain_len.to_be_bytes());
        if let Some(k) = &self.hpk {
            lp(&mut o, k); // Fix 8
        }
        o
    }
}

/// Fix 8 credentials (with hpk) are signed under their own tag.
fn cred_tag(c: &Credential) -> &'static [u8] {
    if c.hpk.is_some() { b"hbhc-cred-v2" } else { b"hbhc-cred-v1" }
}

/// Domain-separated digest the parent signs (Fix 1; Fix 8 uses the v2 tag).
pub fn cred_digest(c: &Credential) -> [u8; 32] {
    h(&[cred_tag(c), &c.signed_part()])
}

/// Fix 1 (+3, +6): credential signed by the parent's heartbeat key.
pub fn create_credential_signed(id: &str, child_pk: &Pk, parent: &dyn HbSigner, parent_id: Option<&str>,
                                depth: u32, scope: &[&str], expires_at: f64,
                                chain: Option<([u8; 32], i64, u64)>) -> Credential {
    create_credential_v2(id, child_pk, None, parent, parent_id, depth, scope, expires_at, chain)
}

/// Fix 8: as create_credential_signed, also certifying the child's heartbeat key.
#[allow(clippy::too_many_arguments)]
pub fn create_credential_v2(id: &str, child_pk: &Pk, child_hpk: Option<&Pk>, parent: &dyn HbSigner,
                            parent_id: Option<&str>, depth: u32, scope: &[&str], expires_at: f64,
                            chain: Option<([u8; 32], i64, u64)>) -> Credential {
    let mut c = create_credential(id, child_pk, &parent.hpk(), parent_id, depth);
    c.hpk = child_hpk.copied();
    c.scope = scope.iter().map(|s| s.to_string()).collect();
    c.expires_at = expires_at;
    if let Some((a, s, l)) = chain {
        c.chain_anchor = Some(a);
        c.chain_start = s;
        c.chain_len = l;
    }
    c.parent_sig = parent.sign_hb_digest(&cred_digest(&c));
    c
}

#[derive(Clone, Debug)]
pub struct ChainLink {
    pub cred: Credential,
    pub epoch: u64,
    pub sig: Vec<u8>, // parent's heartbeat signature, or a 32-byte chain value (Fix 3)
}

#[derive(Clone, Debug)]
pub struct AuthProof {
    pub cred: Credential,
    pub epoch: u64,
    pub hb_sig: Vec<u8>,
    pub child_sig: Sig,
    pub ancestors: Vec<ChainLink>,
    pub action: Option<String>, // Fix 6
    pub audience: Option<String>, // Fix 9
}

/// Paper: challenge || epoch || sigma_h.
pub fn proof_data(challenge: &[u8; 32], epoch: u64, hb_sig: &Sig) -> [u8; 104] {
    let mut b = [0u8; 104];
    b[..32].copy_from_slice(challenge);
    b[32..40].copy_from_slice(&epoch.to_be_bytes());
    b[40..].copy_from_slice(hb_sig);
    b
}

/// General form: any heartbeat value, plus H(action) when an action is named (Fix 6).
pub fn proof_data_v(challenge: &[u8; 32], epoch: u64, hb_sig: &[u8], action: Option<&str>) -> Vec<u8> {
    proof_data_full(challenge, epoch, hb_sig, action, None, &[])
}

/// Fix 9: names the verifier and, optionally, the channel (e.g. a TLS exporter, RFC 9266).
pub fn audience_digest(audience: &str, channel_binding: &[u8]) -> [u8; 32] {
    let a = audience.as_bytes();
    h(&[b"hbhc-aud-v1", &(a.len() as u32).to_be_bytes(), a, channel_binding])
}

/// Full form: Fix 6 action, then Fix 9 audience digest when an audience is named.
pub fn proof_data_full(challenge: &[u8; 32], epoch: u64, hb_sig: &[u8], action: Option<&str>,
                       audience: Option<&str>, channel_binding: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(40 + hb_sig.len() + 64);
    b.extend_from_slice(challenge);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(hb_sig);
    if let Some(a) = action {
        b.extend_from_slice(&h(&[b"hbhc-action-v1", a.as_bytes()]));
    }
    if let Some(a) = audience {
        b.extend_from_slice(&audience_digest(a, channel_binding));
    }
    b
}

/// Algorithm 2.
pub fn auth_proof(keys: &AgentKeys, cred: &Credential, hb: &Heartbeat, ancestors: Vec<ChainLink>, challenge: &[u8; 32]) -> AuthProof {
    let sig_c = sign_msg(&keys.sk, &proof_data(challenge, hb.epoch, &hb.sig));
    AuthProof { cred: cred.clone(), epoch: hb.epoch, hb_sig: hb.sig.to_vec(), child_sig: sig_c, ancestors, action: None,
                audience: None }
}

/// Algorithm 2 for any heartbeat value (ECDSA sig or chain value), optionally binding an action.
pub fn auth_proof_v(keys: &AgentKeys, cred: &Credential, epoch: u64, hb_value: &[u8], ancestors: Vec<ChainLink>,
                    challenge: &[u8; 32], action: Option<&str>) -> AuthProof {
    let sig_c = sign_msg(&keys.sk, &proof_data_v(challenge, epoch, hb_value, action));
    AuthProof { cred: cred.clone(), epoch, hb_sig: hb_value.to_vec(), child_sig: sig_c, ancestors,
                action: action.map(str::to_string), audience: None }
}

/// Algorithm 2 with Fix 6 action and Fix 9 audience / channel binding.
#[allow(clippy::too_many_arguments)]
pub fn auth_proof_full(keys: &AgentKeys, cred: &Credential, epoch: u64, hb_value: &[u8], ancestors: Vec<ChainLink>,
                       challenge: &[u8; 32], action: Option<&str>, audience: Option<&str>,
                       channel_binding: &[u8]) -> AuthProof {
    let sig_c = sign_msg(&keys.sk, &proof_data_full(challenge, epoch, hb_value, action, audience, channel_binding));
    AuthProof { cred: cred.clone(), epoch, hb_sig: hb_value.to_vec(), child_sig: sig_c, ancestors,
                action: action.map(str::to_string), audience: audience.map(str::to_string) }
}

// ---------------------------------------------------------------- hash chains (Fix 3)
pub const CHAIN_TAG: &[u8] = b"hbhc-chain-v1";
pub const CHAIN_HB_LEN: usize = 40;

fn chain_step(child: &str, i: u64, x: &[u8; 32]) -> [u8; 32] {
    h(&[CHAIN_TAG, child.as_bytes(), &i.to_be_bytes(), x])
}

/// x_T = seed, x_{i-1} = H(tag || child || i || x_i), anchor = x_0.
pub struct HashChain {
    pub child: String,
    pub length: u64,
    pub seed: [u8; 32],
    pub anchor: [u8; 32],
    ckpt: HashMap<u64, [u8; 32]>,
}

impl HashChain {
    pub fn new(child: &str, length: u64, seed: [u8; 32]) -> Self {
        let every = ((length as f64).sqrt() as u64).max(1);
        let mut ckpt = HashMap::new();
        let mut x = seed;
        let mut i = length;
        while i > 0 {
            if i % every == 0 {
                ckpt.insert(i, x);
            }
            x = chain_step(child, i, &x);
            i -= 1;
        }
        HashChain { child: child.to_string(), length, seed, anchor: x, ckpt }
    }
    pub fn random(child: &str, length: u64) -> Self {
        let mut s = [0u8; 32];
        getrandom::getrandom(&mut s).expect("rng");
        Self::new(child, length, s)
    }
    pub fn value_at(&self, i: u64) -> Option<[u8; 32]> {
        if i < 1 || i > self.length {
            return None;
        }
        let j = self.ckpt.keys().filter(|&&k| k >= i).min().copied().unwrap_or(self.length);
        let mut x = *self.ckpt.get(&j).unwrap_or(&self.seed);
        let mut k = j;
        while k > i {
            x = chain_step(&self.child, k, &x);
            k -= 1;
        }
        Some(x)
    }
}

pub fn verify_chain_value(anchor: &[u8; 32], child: &str, i: u64, value: &[u8], length: u64) -> bool {
    let Ok(v) = <[u8; 32]>::try_from(value) else { return false };
    if i < 1 || i > length {
        return false;
    }
    let mut x = v;
    for k in (1..=i).rev() {
        x = chain_step(child, k, &x);
    }
    &x == anchor
}

pub fn verify_from_cache(prev: &[u8; 32], prev_i: u64, child: &str, i: u64, value: &[u8]) -> bool {
    let Ok(v) = <[u8; 32]>::try_from(value) else { return false };
    if i <= prev_i {
        return false;
    }
    let mut x = v;
    for k in ((prev_i + 1)..=i).rev() {
        x = chain_step(child, k, &x);
    }
    &x == prev
}

// ---------------------------------------------------------------- threshold root (Fix 5)
pub mod threshold {
    //! t-of-n Schnorr signing (FROST-style, after RFC 9591), byte-compatible with
    //! python/hbhc/threshold.py. Trusted-dealer setup; signatures are R(64) || z(32).
    use super::*;

    pub const SIG_LEN: usize = 96;

    pub fn point_bytes(p: &ProjectivePoint) -> [u8; 64] {
        let ep = p.to_affine().to_encoded_point(false);
        ep.as_bytes()[1..65].try_into().unwrap()
    }

    pub fn point_from_bytes(b: &[u8]) -> Option<ProjectivePoint> {
        if b.len() != 64 {
            return None;
        }
        let mut u = [0u8; 65];
        u[0] = 4;
        u[1..].copy_from_slice(b);
        let ep = EncodedPoint::from_bytes(u).ok()?;
        Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep)).map(ProjectivePoint::from)
    }

    pub fn h_scalar(tag: &[u8], parts: &[&[u8]]) -> Scalar {
        let mut d = Sha512::new();
        d.update(b"hbhc-frost-v1/");
        d.update(tag);
        for p in parts {
            d.update((p.len() as u32).to_be_bytes());
            d.update(p);
        }
        <Scalar as Reduce<U512>>::reduce(U512::from_be_slice(&d.finalize()))
    }

    pub fn challenge(r: &ProjectivePoint, y: &ProjectivePoint, msg: &[u8]) -> Scalar {
        h_scalar(b"chal", &[&point_bytes(r), &point_bytes(y), msg])
    }

    pub fn lagrange(i: u32, ids: &[u32]) -> Scalar {
        let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
        let si = Scalar::from(i as u64);
        for &j in ids {
            if j != i {
                let sj = Scalar::from(j as u64);
                num *= sj;
                den *= sj - si;
            }
        }
        num * den.invert().unwrap()
    }

    pub fn schnorr_verify(y: &ProjectivePoint, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIG_LEN {
            return false;
        }
        let Some(r) = point_from_bytes(&sig[..64]) else { return false };
        let zb: [u8; 32] = sig[64..].try_into().unwrap();
        let Some(z) = Option::<Scalar>::from(Scalar::from_repr(zb.into())) else { return false };
        if bool::from(z.is_zero()) {
            return false;
        }
        ProjectivePoint::GENERATOR * z == r + *y * challenge(&r, y, msg)
    }

    fn random_scalar() -> Scalar {
        loop {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b).expect("rng");
            if let Some(s) = Option::<Scalar>::from(Scalar::from_repr(b.into())) {
                if !bool::from(s.is_zero()) {
                    return s;
                }
            }
        }
    }

    pub struct Operator {
        pub index: u32,
        pub share: Scalar,
        pub online: bool,
    }

    pub struct ThresholdSigner {
        pub t: usize,
        pub operators: Vec<Operator>,
        pub group_pk: ProjectivePoint,
        pub verification_shares: HashMap<u32, ProjectivePoint>,
    }

    type Commit = (u32, ProjectivePoint, ProjectivePoint);

    fn binding_factors(msg: &[u8], commits: &[Commit]) -> HashMap<u32, Scalar> {
        let mut sorted: Vec<&Commit> = commits.iter().collect();
        sorted.sort_by_key(|c| c.0);
        let mut b = Vec::new();
        for (i, d, e) in sorted {
            b.extend_from_slice(&i.to_be_bytes());
            b.extend_from_slice(&point_bytes(d));
            b.extend_from_slice(&point_bytes(e));
        }
        commits.iter().map(|(i, _, _)| (*i, h_scalar(b"rho", &[&i.to_be_bytes(), msg, &b]))).collect()
    }

    /// Trusted-dealer setup: split a fresh secret into n shares; the secret is dropped.
    pub fn deal(t: usize, n: usize) -> ThresholdSigner {
        assert!(1 <= t && t <= n);
        let coeffs: Vec<Scalar> = (0..t).map(|_| random_scalar()).collect();
        let f = |x: u32| {
            let sx = Scalar::from(x as u64);
            let mut acc = Scalar::ZERO;
            for a in coeffs.iter().rev() {
                acc = acc * sx + a;
            }
            acc
        };
        let operators: Vec<Operator> = (1..=n as u32).map(|i| Operator { index: i, share: f(i), online: true }).collect();
        let group_pk = ProjectivePoint::GENERATOR * coeffs[0];
        let verification_shares = operators.iter().map(|o| (o.index, ProjectivePoint::GENERATOR * o.share)).collect();
        ThresholdSigner { t, operators, group_pk, verification_shares }
    }

    impl ThresholdSigner {
        /// Two-round signing among the first t online operators. None if fewer than t are online.
        pub fn sign(&self, msg: &[u8]) -> Option<Vec<u8>> {
            let group: Vec<&Operator> = self.operators.iter().filter(|o| o.online).take(self.t).collect();
            if group.len() < self.t {
                return None;
            }
            // round 1: nonces and commitments
            let nonces: Vec<(Scalar, Scalar)> = group.iter().map(|_| (random_scalar(), random_scalar())).collect();
            let commits: Vec<Commit> = group.iter().zip(&nonces)
                .map(|(o, (d, e))| (o.index, ProjectivePoint::GENERATOR * d, ProjectivePoint::GENERATOR * e)).collect();
            let ids: Vec<u32> = commits.iter().map(|c| c.0).collect();
            let rho = binding_factors(msg, &commits);
            let mut r = ProjectivePoint::IDENTITY;
            for (i, d, e) in &commits {
                r += *d + *e * rho[i];
            }
            let c = challenge(&r, &self.group_pk, msg);
            // round 2: partial signatures, each checked against the operator's verification share
            let mut z = Scalar::ZERO;
            for ((o, (d, e)), (i, dp, ep)) in group.iter().zip(&nonces).zip(&commits) {
                let lam = lagrange(o.index, &ids);
                let zi = *d + *e * rho[i] + lam * o.share * c;
                let rhs = *dp + *ep * rho[i] + self.verification_shares[i] * (lam * c);
                if ProjectivePoint::GENERATOR * zi != rhs {
                    return None;
                }
                z += zi;
            }
            let mut sig = point_bytes(&r).to_vec();
            sig.extend_from_slice(&z.to_bytes());
            Some(sig)
        }
        pub fn hpk(&self) -> Pk {
            point_bytes(&self.group_pk)
        }
    }

    impl HbSigner for ThresholdSigner {
        fn hpk(&self) -> Pk {
            point_bytes(&self.group_pk)
        }
        fn sign_hb_digest(&self, d: &[u8; 32]) -> Vec<u8> {
            self.sign(d).expect("threshold quorum unavailable")
        }
    }
}

// ---------------------------------------------------------------- verification
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Ok,
    StaleHeartbeat,
    FutureHeartbeat,
    RevocationSentinel,
    NoCachedParentKey,
    BadHeartbeatSignature,
    BadBinding,
    BadChildSignature,
    UnknownOrUsedChallenge,
    BrokenAncestorChain,
    MalformedProof,
    // improvements
    BadCredentialSignature, // Fix 1
    CredentialExpired,      // Fix 1
    ClockRollback,          // Fix 4
    ActionOutOfScope,       // Fix 6
    ScopeEscalation,        // Fix 6
    BadChainValue,          // Fix 3
    ChainExhausted,         // Fix 3
    UntrustedRoot,          // Fix 8
    WrongAudience,          // Fix 9
}

/// Fix 8: an attempt to re-pin a root ID to a different key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustConflict(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub reason: Reason,
    pub level: usize,
}

impl VerifyResult {
    pub const OK: VerifyResult = VerifyResult { ok: true, reason: Reason::Ok, level: 0 };
    fn fail(reason: Reason, level: usize) -> Self {
        VerifyResult { ok: false, reason, level }
    }
}

pub fn freshness(epoch: u64, now_epoch: u64, p: &Params) -> Option<Reason> {
    if epoch == EPOCH_SENTINEL {
        return Some(Reason::RevocationSentinel);
    }
    let age = now_epoch as i128 - epoch as i128;
    if age > p.max_age() {
        return Some(Reason::StaleHeartbeat);
    }
    if p.reject_future && -age > p.future_tolerance_epochs as i128 {
        return Some(Reason::FutureHeartbeat);
    }
    None
}

/// Algorithm 3 exactly as printed (single parent). Timed as 'Full verification'.
pub fn verify_auth(proof: &AuthProof, hpk: &Pk, hpk_vk: &VerifyingKey, challenge: &[u8; 32], t: f64, p: &Params) -> VerifyResult {
    if let Some(r) = freshness(proof.epoch, epoch_of(t, p.dh), p) {
        return VerifyResult::fail(r, 0);
    }
    let Ok(hb_sig) = <&Sig>::try_from(proof.hb_sig.as_slice()) else { return VerifyResult::fail(Reason::MalformedProof, 0) };
    if !verify_heartbeat_sig(hpk_vk, hpk, proof.epoch, hb_sig) {
        return VerifyResult::fail(Reason::BadHeartbeatSignature, 0);
    }
    if proof.cred.hb_binding != hb_binding(hpk, &proof.cred.id) {
        return VerifyResult::fail(Reason::BadBinding, 0);
    }
    let Some(cvk) = load_vk(&proof.cred.pk) else { return VerifyResult::fail(Reason::MalformedProof, 0) };
    if !verify_msg(&cvk, &proof.child_sig, &proof_data(challenge, proof.epoch, hb_sig)) {
        return VerifyResult::fail(Reason::BadChildSignature, 0);
    }
    VerifyResult::OK
}

/// Stateful verifier: trust cache of heartbeat keys, challenge store, ancestor chain,
/// and (with the improvement switches) credential signatures, scopes, hash chains,
/// sentinel memory and clock-rollback detection.
pub struct Verifier {
    pub params: Params,
    pub verify_chain: bool,
    pub track_challenges: bool,
    pub challenge_ttl: f64,
    pub verifier_id: String,                          // Fix 9
    keys: HashMap<String, (Pk, HbKey)>,
    roots: HashSet<String>,
    challenges: Mutex<HashMap<[u8; 32], f64>>,
    revoked_parents: Mutex<HashSet<String>>,          // Fix 4
    revoked_keys: Mutex<HashSet<Pk>>,                 // Fix 4 + 8: sentinels, by heartbeat key
    max_epoch_seen: Mutex<i128>,                      // Fix 4
    chain_cache: Mutex<HashMap<[u8; 32], (u64, [u8; 32])>>, // Fix 3
    cred_ok: Mutex<HashSet<[u8; 32]>>,                // Fix 1
}

impl Verifier {
    pub fn new(params: Params) -> Self {
        let mut r = [0u8; 4];
        getrandom::getrandom(&mut r).expect("rng");
        Verifier { params, verify_chain: true, track_challenges: true, challenge_ttl: 60.0,
                   verifier_id: format!("verifier-{}", hex::encode(r)),
                   keys: HashMap::new(), roots: HashSet::new(), challenges: Mutex::new(HashMap::new()),
                   revoked_parents: Mutex::new(HashSet::new()), revoked_keys: Mutex::new(HashSet::new()),
                   max_epoch_seen: Mutex::new(-1),
                   chain_cache: Mutex::new(HashMap::new()), cred_ok: Mutex::new(HashSet::new()) }
    }

    pub fn register_key(&mut self, id: &str, hpk: &Pk, root: bool) {
        self.register_key_with(id, hpk, root, HbKey::from_hpk(hpk).expect("valid hpk"));
    }

    /// Register with an explicit key type, e.g. HbKey::Schnorr for a threshold root (Fix 5).
    /// With Fix 8 a conflicting re-pin of a root is refused (the pinned key stays);
    /// use try_register_key_with to see the refusal.
    pub fn register_key_with(&mut self, id: &str, hpk: &Pk, root: bool, key: HbKey) {
        let _ = self.try_register_key_with(id, hpk, root, key);
    }

    /// Fix 8: only roots are registered; non-roots are ignored (their keys come from
    /// signed credentials) and a pinned root can never be bound to another key.
    pub fn try_register_key_with(&mut self, id: &str, hpk: &Pk, root: bool, key: HbKey) -> Result<(), TrustConflict> {
        if self.params.anchored_trust {
            if !root {
                return Ok(());
            }
            if let Some((old, _)) = self.keys.get(id) {
                if old != hpk {
                    return Err(TrustConflict(format!("root {id:?} is already pinned to another key")));
                }
            }
        }
        self.keys.insert(id.to_string(), (*hpk, key));
        if root {
            self.roots.insert(id.to_string());
        }
        self.cred_ok.lock().unwrap().clear();
        Ok(())
    }

    /// How many keys this verifier holds (one per agent in paper mode, one per root with Fix 8).
    pub fn trusted_key_count(&self) -> usize {
        self.keys.len()
    }

    pub fn issue_challenge(&self, now: f64) -> [u8; 32] {
        let mut c = [0u8; 32];
        getrandom::getrandom(&mut c).expect("rng");
        if self.track_challenges {
            let mut m = self.challenges.lock().unwrap();
            if m.len() > 100_000 {
                m.retain(|_, exp| *exp > now);
            }
            m.insert(c, now + self.challenge_ttl);
        }
        c
    }

    fn take_challenge(&self, c: &[u8; 32], now: f64) -> bool {
        if !self.track_challenges {
            return true;
        }
        matches!(self.challenges.lock().unwrap().remove(c), Some(exp) if exp >= now)
    }

    /// Fix 4: a parent's signed revocation sentinel, remembered for good.
    pub fn on_sentinel(&self, parent_id: &str, sig: &[u8]) -> bool {
        let Some((hpk, key)) = self.keys.get(parent_id) else { return false };
        if !verify_heartbeat_to(key, hpk, EPOCH_SENTINEL, sig, None) {
            return false;
        }
        self.revoked_parents.lock().unwrap().insert(parent_id.to_string());
        self.revoked_keys.lock().unwrap().insert(*hpk);
        true
    }

    /// Fix 4 + 8: a sentinel checked against the key it carries, remembered by key.
    /// Only the key's holder can sign "I am revoked", so nothing is keyed by the claimed ID.
    pub fn on_sentinel_key(&self, parent_id: &str, hpk: &Pk, sig: &[u8]) -> bool {
        if !self.params.anchored_trust {
            return self.on_sentinel(parent_id, sig);
        }
        let key = match self.keys.get(parent_id) {
            Some((k, key)) if k == hpk => key.clone(),
            _ => match HbKey::from_hpk(hpk) { Some(k) => k, None => return false },
        };
        if !verify_heartbeat_to(&key, hpk, EPOCH_SENTINEL, sig, None) {
            return false;
        }
        self.revoked_keys.lock().unwrap().insert(*hpk);
        true
    }

    fn check_chain_value(&self, cred: &Credential, epoch: u64, value: &[u8]) -> Option<Reason> {
        let Some(anchor) = cred.chain_anchor else { return Some(Reason::BadChainValue) };
        if value.len() != 32 {
            return Some(Reason::BadChainValue);
        }
        let i = epoch as i64 - cred.chain_start;
        if i > cred.chain_len as i64 {
            return Some(Reason::ChainExhausted);
        }
        if i < 1 {
            return Some(Reason::BadChainValue);
        }
        let i = i as u64;
        let cached = self.chain_cache.lock().unwrap().get(&anchor).copied();
        let ok = match cached {
            Some((ci, cv)) if ci == i => cv[..] == *value,
            Some((ci, cv)) if ci < i => verify_from_cache(&cv, ci, &cred.id, i, value),
            _ => verify_chain_value(&anchor, &cred.id, i, value, cred.chain_len),
        };
        if ok { None } else { Some(Reason::BadChainValue) }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_link(&self, parent: Option<&String>, cred: &Credential, epoch: u64, sig: &[u8], now_epoch: u64,
                  level: usize, now: f64, entry: Option<&(Pk, HbKey)>) -> Option<VerifyResult> {
        let p = &self.params;
        if p.replay_memory && !p.anchored_trust {
            if let Some(pid) = parent {
                if self.revoked_parents.lock().unwrap().contains(pid) {
                    return Some(VerifyResult::fail(Reason::RevocationSentinel, level));
                }
            }
        }
        if let Some(r) = freshness(epoch, now_epoch, p) {
            return Some(VerifyResult::fail(r, level));
        }
        let entry = match entry {
            Some(e) => Some(e),
            None if !p.anchored_trust => parent.and_then(|p| self.keys.get(p)),
            None => None,
        };
        let Some((hpk, key)) = entry else {
            return Some(VerifyResult::fail(Reason::NoCachedParentKey, level));
        };
        if p.replay_memory && self.revoked_keys.lock().unwrap().contains(hpk) {
            return Some(VerifyResult::fail(Reason::RevocationSentinel, level));
        }
        if p.hb_scheme == HbScheme::HashChain {
            if let Some(r) = self.check_chain_value(cred, epoch, sig) {
                return Some(VerifyResult::fail(r, level));
            }
        } else {
            let child = if p.per_child() { Some(cred.id.as_str()) } else { None };
            if !verify_heartbeat_to(key, hpk, epoch, sig, child) {
                return Some(VerifyResult::fail(Reason::BadHeartbeatSignature, level));
            }
        }
        if cred.hb_binding != hb_binding(hpk, &cred.id) {
            return Some(VerifyResult::fail(Reason::BadBinding, level));
        }
        if p.signed_creds {
            if cred.expires_at != 0.0 && now > cred.expires_at {
                return Some(VerifyResult::fail(Reason::CredentialExpired, level));
            }
            let sp = cred.signed_part();
            let ck = h(&[hpk, &sp, &cred.parent_sig]);
            if !self.cred_ok.lock().unwrap().contains(&ck) {
                if !key.verify_digest(&cred.parent_sig, &h(&[cred_tag(cred), &sp])) {
                    return Some(VerifyResult::fail(Reason::BadCredentialSignature, level));
                }
                let mut s = self.cred_ok.lock().unwrap();
                if s.len() > 100_000 {
                    s.clear();
                }
                s.insert(ck);
            }
        }
        if p.hb_scheme == HbScheme::HashChain {
            let i = (epoch as i64 - cred.chain_start) as u64;
            let a = cred.chain_anchor.unwrap();
            let mut cc = self.chain_cache.lock().unwrap();
            if cc.get(&a).map_or(true, |(ci, _)| *ci < i) {
                cc.insert(a, (i, sig.try_into().unwrap()));
            }
        }
        None
    }

    pub fn verify(&self, proof: &AuthProof, challenge: &[u8; 32], now: f64) -> VerifyResult {
        self.verify_action(proof, challenge, now, None)
    }

    pub fn verify_action(&self, proof: &AuthProof, challenge: &[u8; 32], now: f64, action: Option<&str>) -> VerifyResult {
        self.verify_full(proof, challenge, now, action, &[])
    }

    /// Fix 8: the key of every level's parent, taken from the parent's signed credential
    /// one level up; the top level must name a pinned root.
    fn anchored_entries(&self, proof: &AuthProof) -> Result<Vec<(Pk, HbKey)>, VerifyResult> {
        let creds: Vec<&Credential> = std::iter::once(&proof.cred).chain(proof.ancestors.iter().map(|l| &l.cred)).collect();
        let mut out = Vec::with_capacity(creds.len());
        for (k, cred) in creds.iter().enumerate() {
            if k + 1 < creds.len() {
                let parent = creds[k + 1];
                if Some(&parent.id) != cred.parent_id.as_ref() {
                    return Err(VerifyResult::fail(Reason::BrokenAncestorChain, k + 1));
                }
                let Some(hpk) = parent.hpk else { return Err(VerifyResult::fail(Reason::MalformedProof, k + 1)) };
                let Some(key) = HbKey::from_hpk(&hpk) else { return Err(VerifyResult::fail(Reason::MalformedProof, k + 1)) };
                out.push((hpk, key));
            } else {
                let root = cred.parent_id.as_ref().filter(|r| self.roots.contains(*r)).and_then(|r| self.keys.get(r));
                let Some(e) = root else { return Err(VerifyResult::fail(Reason::UntrustedRoot, k + 1)) };
                out.push(e.clone());
            }
        }
        Ok(out)
    }

    /// Everything: Fix 6 action, Fix 9 audience and channel binding (e.g. a TLS exporter).
    pub fn verify_full(&self, proof: &AuthProof, challenge: &[u8; 32], now: f64, action: Option<&str>,
                       channel_binding: &[u8]) -> VerifyResult {
        if !self.take_challenge(challenge, now) {
            return VerifyResult::fail(Reason::UnknownOrUsedChallenge, 0);
        }
        if self.params.bind_audience && proof.audience.as_deref() != Some(self.verifier_id.as_str()) {
            return VerifyResult::fail(Reason::WrongAudience, 0);
        }
        let ne = epoch_of(now, self.params.dh);
        if self.params.replay_memory {
            let mut m = self.max_epoch_seen.lock().unwrap();
            if (ne as i128) < *m {
                return VerifyResult::fail(Reason::ClockRollback, 0);
            }
            *m = ne as i128;
        }
        if self.params.bind_action {
            let Some(a) = action else { return VerifyResult::fail(Reason::ActionOutOfScope, 0) };
            if proof.action.as_deref() != Some(a) || !proof.cred.scope.iter().any(|s| s == a) {
                return VerifyResult::fail(Reason::ActionOutOfScope, 0);
            }
            let mut child = &proof.cred;
            for (i, link) in proof.ancestors.iter().enumerate() {
                if !child.scope.iter().all(|s| link.cred.scope.contains(s)) {
                    return VerifyResult::fail(Reason::ScopeEscalation, i + 1);
                }
                child = &link.cred;
            }
        }
        if self.params.anchored_trust {
            let entries = match self.anchored_entries(proof) {
                Ok(e) => e,
                Err(r) => return r,
            };
            let levels = std::iter::once((&proof.cred, proof.epoch, &proof.hb_sig))
                .chain(proof.ancestors.iter().map(|l| (&l.cred, l.epoch, &l.sig)));
            for (k, ((cred, ep, sig), entry)) in levels.zip(entries.iter()).enumerate() {
                if let Some(r) = self.check_link(cred.parent_id.as_ref(), cred, ep, sig, ne, k, now, Some(entry)) {
                    return r;
                }
            }
            return self.check_child_sig(proof, challenge, channel_binding);
        }
        if let Some(r) = self.check_link(proof.cred.parent_id.as_ref(), &proof.cred, proof.epoch, &proof.hb_sig, ne, 0, now, None) {
            return r;
        }
        if self.verify_chain {
            let mut expected = proof.cred.parent_id.clone();
            for (i, link) in proof.ancestors.iter().enumerate() {
                if Some(&link.cred.id) != expected.as_ref() {
                    return VerifyResult::fail(Reason::BrokenAncestorChain, i + 1);
                }
                if let Some(r) = self.check_link(link.cred.parent_id.as_ref(), &link.cred, link.epoch, &link.sig, ne, i + 1, now, None) {
                    return r;
                }
                expected = link.cred.parent_id.clone();
            }
            if !expected.map_or(false, |e| self.roots.contains(&e)) {
                return VerifyResult::fail(Reason::BrokenAncestorChain, proof.ancestors.len() + 1);
            }
        }
        self.check_child_sig(proof, challenge, channel_binding)
    }

    fn check_child_sig(&self, proof: &AuthProof, challenge: &[u8; 32], channel_binding: &[u8]) -> VerifyResult {
        let Some(cvk) = load_vk(&proof.cred.pk) else { return VerifyResult::fail(Reason::MalformedProof, 0) };
        let act = if self.params.bind_action { proof.action.as_deref() } else { None };
        let aud = if self.params.bind_audience { Some(self.verifier_id.as_str()) } else { None };
        if !verify_msg(&cvk, &proof.child_sig, &proof_data_full(challenge, proof.epoch, &proof.hb_sig, act, aud, channel_binding)) {
            return VerifyResult::fail(Reason::BadChildSignature, 0);
        }
        VerifyResult::OK
    }
}

// ---------------------------------------------------------------- JSON (same shape as Python to_json)
fn is_zero_f(x: &f64) -> bool {
    *x == 0.0
}

#[derive(Serialize, Deserialize)]
pub struct CredentialJson {
    pub id: String,
    pub pk: String,
    pub hb_binding: String,
    pub parent_id: Option<String>,
    pub depth: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_f")]
    pub expires_at: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_anchor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_start: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_len: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hpk: Option<String>, // Fix 8
}

#[derive(Serialize, Deserialize)]
pub struct ChainLinkJson {
    pub cred: CredentialJson,
    pub epoch: u64,
    pub sig: String,
}

#[derive(Serialize, Deserialize)]
pub struct AuthProofJson {
    pub cred: CredentialJson,
    pub epoch: u64,
    pub hb_sig: String,
    pub child_sig: String,
    #[serde(default)]
    pub ancestors: Vec<ChainLinkJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>, // Fix 9
}

fn arr<const N: usize>(s: &str) -> Option<[u8; N]> {
    hex::decode(s).ok()?.try_into().ok()
}

impl CredentialJson {
    pub fn to_cred(&self) -> Option<Credential> {
        Some(Credential {
            id: self.id.clone(), pk: arr(&self.pk)?, hb_binding: arr(&self.hb_binding)?,
            parent_id: self.parent_id.clone(), depth: self.depth, scope: self.scope.clone(),
            expires_at: self.expires_at,
            chain_anchor: match &self.chain_anchor { Some(a) => Some(arr(a)?), None => None },
            chain_start: self.chain_start.unwrap_or(0), chain_len: self.chain_len.unwrap_or(0),
            parent_sig: match &self.parent_sig { Some(s) => hex::decode(s).ok()?, None => vec![] },
            hpk: match &self.hpk { Some(k) => Some(arr(k)?), None => None },
        })
    }
    pub fn from_cred(c: &Credential) -> Self {
        CredentialJson {
            id: c.id.clone(), pk: hex::encode(c.pk), hb_binding: hex::encode(c.hb_binding),
            parent_id: c.parent_id.clone(), depth: c.depth, scope: c.scope.clone(), expires_at: c.expires_at,
            chain_anchor: c.chain_anchor.map(hex::encode),
            chain_start: c.chain_anchor.map(|_| c.chain_start),
            chain_len: c.chain_anchor.map(|_| c.chain_len),
            parent_sig: if c.parent_sig.is_empty() { None } else { Some(hex::encode(&c.parent_sig)) },
            hpk: c.hpk.map(hex::encode),
        }
    }
}

impl AuthProofJson {
    pub fn to_proof(&self) -> Option<AuthProof> {
        let mut anc = Vec::new();
        for l in &self.ancestors {
            anc.push(ChainLink { cred: l.cred.to_cred()?, epoch: l.epoch, sig: hex::decode(&l.sig).ok()? });
        }
        Some(AuthProof { cred: self.cred.to_cred()?, epoch: self.epoch, hb_sig: hex::decode(&self.hb_sig).ok()?,
                         child_sig: arr(&self.child_sig)?, ancestors: anc, action: self.action.clone(),
                         audience: self.audience.clone() })
    }
    pub fn from_proof(p: &AuthProof) -> Self {
        AuthProofJson {
            cred: CredentialJson::from_cred(&p.cred), epoch: p.epoch, hb_sig: hex::encode(&p.hb_sig),
            child_sig: hex::encode(p.child_sig),
            ancestors: p.ancestors.iter().map(|l| ChainLinkJson { cred: CredentialJson::from_cred(&l.cred), epoch: l.epoch, sig: hex::encode(&l.sig) }).collect(),
            action: p.action.clone(),
            audience: p.audience.clone(),
        }
    }
}

// ---------------------------------------------------------------- tests
#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (AgentKeys, AgentKeys, Credential) {
        let mut s = [0u8; 32];
        s[31] = 7;
        let root = AgentKeys::from_secret(s);
        let ck = root.derive_child("w");
        let cred = create_credential("w", &ck.pk, &root.hpk, Some("root"), 1);
        (root, ck, cred)
    }

    #[test]
    fn heartbeat_roundtrip_168() {
        let (root, _, _) = setup();
        let hb = heartbeat_gen(&root, 1234.5, 10.0);
        assert_eq!(hb.epoch, 123);
        assert_eq!(Heartbeat::decode(&hb.encode()).unwrap(), hb);
    }

    #[test]
    fn algorithm3_checks() {
        let (root, ck, cred) = setup();
        let p = Params::default();
        let vk = load_vk(&root.hpk).unwrap();
        let c = [9u8; 32];
        let pr = auth_proof(&ck, &cred, &heartbeat_for_epoch(&root, 100), vec![], &c);
        assert!(verify_auth(&pr, &root.hpk, &vk, &c, 1039.9, &p).ok);
        assert_eq!(verify_auth(&pr, &root.hpk, &vk, &c, 1040.0, &p).reason, Reason::StaleHeartbeat);
        assert_eq!(verify_auth(&pr, &root.hpk, &vk, &c, 995.0, &p).reason, Reason::FutureHeartbeat);
        assert_eq!(verify_auth(&pr, &root.hpk, &vk, &[1u8; 32], 1000.0, &p).reason, Reason::BadChildSignature);
        let mut bad = pr.clone();
        bad.cred.id = "x".into();
        assert_eq!(verify_auth(&bad, &root.hpk, &vk, &c, 1000.0, &p).reason, Reason::BadBinding);
        let mut bad = pr.clone();
        bad.epoch = 101;
        assert_eq!(verify_auth(&bad, &root.hpk, &vk, &c, 1010.0, &p).reason, Reason::BadHeartbeatSignature);
    }

    #[test]
    fn verifier_replay_and_chain() {
        let (root, ck, cred) = setup();
        let mut v = Verifier::new(Params::default());
        v.register_key("root", &root.hpk, true);
        let c = v.issue_challenge(1000.0);
        let pr = auth_proof(&ck, &cred, &heartbeat_for_epoch(&root, 100), vec![], &c);
        assert!(v.verify(&pr, &c, 1000.0).ok);
        assert_eq!(v.verify(&pr, &c, 1000.0).reason, Reason::UnknownOrUsedChallenge);
        // grandchild with one chain link
        v.register_key("w", &ck.hpk, false);
        let gk = ck.derive_child("g");
        let gcred = create_credential("g", &gk.pk, &ck.hpk, Some("w"), 2);
        let root_hb = heartbeat_for_epoch(&root, 100);
        let link = ChainLink { cred: cred.clone(), epoch: root_hb.epoch, sig: root_hb.sig.to_vec() };
        let c = v.issue_challenge(1000.0);
        let gp = auth_proof(&gk, &gcred, &heartbeat_for_epoch(&ck, 100), vec![link.clone()], &c);
        assert!(v.verify(&gp, &c, 1000.0).ok);
        let c = v.issue_challenge(1045.0);
        let gp = auth_proof(&gk, &gcred, &heartbeat_for_epoch(&ck, 104), vec![link], &c);
        let r = v.verify(&gp, &c, 1045.0);
        assert_eq!((r.reason, r.level), (Reason::StaleHeartbeat, 1));
    }

    // ------------------------------------------------------------ improvements
    fn fixed(f: impl Fn(&mut Params)) -> Params {
        let mut p = Params::default();
        f(&mut p);
        p
    }

    #[test]
    fn fix1_forged_credential_rejected() {
        let (root, ck, _) = setup();
        let p = fixed(|p| p.signed_creds = true);
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        let hb = heartbeat_for_epoch(&root, 100);
        let good = create_credential_signed("w", &ck.pk, &root, Some("root"), 1, &[], 0.0, None);
        let c = v.issue_challenge(1000.0);
        assert!(v.verify(&auth_proof(&ck, &good, &hb, vec![], &c), &c, 1000.0).ok);
        let m = AgentKeys::generate();
        let forged = create_credential("mallory", &m.pk, &root.hpk, Some("root"), 1);
        let c = v.issue_challenge(1000.0);
        assert_eq!(v.verify(&auth_proof(&m, &forged, &hb, vec![], &c), &c, 1000.0).reason, Reason::BadCredentialSignature);
        let mut copied = forged.clone();
        copied.parent_sig = good.parent_sig.clone();
        let c = v.issue_challenge(1000.0);
        assert_eq!(v.verify(&auth_proof(&m, &copied, &hb, vec![], &c), &c, 1000.0).reason, Reason::BadCredentialSignature);
    }

    #[test]
    fn fix2_sibling_heartbeat_rejected() {
        let (root, _, _) = setup();
        let p = fixed(|p| p.per_child_hb = true);
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        let (a, b) = (root.derive_child("a"), root.derive_child("b"));
        let (ca, cb) = (create_credential("a", &a.pk, &root.hpk, Some("root"), 1), create_credential("b", &b.pk, &root.hpk, Some("root"), 1));
        let hb_b = heartbeat_to(&root, 100, Some("b"));
        let c = v.issue_challenge(1000.0);
        assert!(v.verify(&auth_proof(&b, &cb, &hb_b, vec![], &c), &c, 1000.0).ok);
        let c = v.issue_challenge(1000.0);
        assert_eq!(v.verify(&auth_proof(&a, &ca, &hb_b, vec![], &c), &c, 1000.0).reason, Reason::BadHeartbeatSignature);
    }

    #[test]
    fn fix3_hash_chain_heartbeats() {
        let (root, ck, _) = setup();
        let p = fixed(|p| { p.signed_creds = true; p.hb_scheme = HbScheme::HashChain; p.chain_len = 20; });
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        let chain = HashChain::random("w", 20);
        let start = 99i64; // epoch 100 -> x_1
        let cred = create_credential_signed("w", &ck.pk, &root, Some("root"), 1, &[], 0.0, Some((chain.anchor, start, 20)));
        for e in [100u64, 101, 105] {
            let x = chain.value_at((e as i64 - start) as u64).unwrap();
            let c = v.issue_challenge(e as f64 * 10.0);
            assert!(v.verify(&auth_proof_v(&ck, &cred, e, &x, vec![], &c, None), &c, e as f64 * 10.0).ok, "epoch {e}");
        }
        // forged next value and an old value replayed as the next one
        let c = v.issue_challenge(1060.0);
        assert_eq!(v.verify(&auth_proof_v(&ck, &cred, 106, &[7u8; 32], vec![], &c, None), &c, 1060.0).reason, Reason::BadChainValue);
        let old = chain.value_at(6).unwrap();
        let c = v.issue_challenge(1060.0);
        assert_eq!(v.verify(&auth_proof_v(&ck, &cred, 106, &old, vec![], &c, None), &c, 1060.0).reason, Reason::BadChainValue);
        // past the end of the chain
        let c = v.issue_challenge(1200.0);
        assert_eq!(v.verify(&auth_proof_v(&ck, &cred, 120, &old, vec![], &c, None), &c, 1200.0).reason, Reason::ChainExhausted);
    }

    #[test]
    fn fix4_sentinel_memory_and_clock_rollback() {
        let (root, ck, cred) = setup();
        let p = fixed(|p| p.replay_memory = true);
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        let hb = heartbeat_for_epoch(&root, 100);
        let c = v.issue_challenge(1000.0);
        assert!(v.verify(&auth_proof(&ck, &cred, &hb, vec![], &c), &c, 1000.0).ok);
        let c = v.issue_challenge(1001.0);
        let late = 1040.0;
        assert_eq!(v.verify(&auth_proof(&ck, &cred, &hb, vec![], &c), &c, late).reason, Reason::StaleHeartbeat);
        let c = v.issue_challenge(1001.0);
        assert_eq!(v.verify(&auth_proof(&ck, &cred, &hb, vec![], &c), &c, 1001.0).reason, Reason::ClockRollback);
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        assert!(v.on_sentinel("root", &heartbeat_for_epoch(&root, EPOCH_SENTINEL).sig));
        let c = v.issue_challenge(1000.0);
        assert_eq!(v.verify(&auth_proof(&ck, &cred, &hb, vec![], &c), &c, 1000.0).reason, Reason::RevocationSentinel);
    }

    #[test]
    fn fix5_threshold_root() {
        let p = fixed(|p| p.signed_creds = true);
        let ts = threshold::deal(2, 3);
        let mut v = Verifier::new(p);
        v.register_key_with("root", &ts.hpk(), true, HbKey::Schnorr(ts.group_pk));
        let ck = AgentKeys::generate();
        let cred = create_credential_signed("coord", &ck.pk, &ts, Some("root"), 1, &[], 0.0, None);
        let c0 = commitment_to(&ts.hpk(), 100, None);
        let hb_sig = ts.sign(&c0).unwrap();
        let c = v.issue_challenge(1000.0);
        assert!(v.verify(&auth_proof_v(&ck, &cred, 100, &hb_sig, vec![], &c, None), &c, 1000.0).ok);
        // one stolen share cannot sign as the root
        let stolen = threshold::ThresholdSigner {
            t: 1,
            operators: vec![threshold::Operator { index: 1, share: ts.operators[0].share, online: true }],
            group_pk: ts.group_pk,
            verification_shares: ts.verification_shares.clone(),
        };
        let m = AgentKeys::generate();
        let mut bad = create_credential("backdoor", &m.pk, &ts.hpk(), Some("root"), 1);
        bad.parent_sig = stolen.sign(&cred_digest(&bad)).unwrap();
        let c = v.issue_challenge(1000.0);
        assert_eq!(v.verify(&auth_proof_v(&m, &bad, 100, &hb_sig, vec![], &c, None), &c, 1000.0).reason, Reason::BadCredentialSignature);
        // below quorum the root cannot sign at all
        let mut ts2 = threshold::deal(2, 3);
        ts2.operators[1].online = false;
        ts2.operators[2].online = false;
        assert!(ts2.sign(&[0u8; 32]).is_none());
    }

    #[test]
    fn fix6_scope_and_escalation() {
        let (root, _, _) = setup();
        let p = fixed(|p| { p.signed_creds = true; p.bind_action = true; });
        let mut v = Verifier::new(p);
        v.register_key("root", &root.hpk, true);
        let ck = root.derive_child("coord");
        v.register_key("coord", &ck.hpk, false);
        let ccred = create_credential_signed("coord", &ck.pk, &root, Some("root"), 1, &["read", "email"], 0.0, None);
        let wk = ck.derive_child("w");
        let wcred = create_credential_signed("w", &wk.pk, &ck, Some("coord"), 2, &["read"], 0.0, None);
        let rk = ck.derive_child("rogue");
        let rcred = create_credential_signed("rogue", &rk.pk, &ck, Some("coord"), 2, &["read", "delete"], 0.0, None);
        let root_hb = heartbeat_for_epoch(&root, 100);
        let link = ChainLink { cred: ccred, epoch: 100, sig: root_hb.sig.to_vec() };
        let hb = heartbeat_for_epoch(&ck, 100);
        let go = |k: &AgentKeys, cr: &Credential, a: &str| {
            let c = v.issue_challenge(1000.0);
            v.verify_action(&auth_proof_v(k, cr, 100, &hb.sig, vec![link.clone()], &c, Some(a)), &c, 1000.0, Some(a)).reason
        };
        assert_eq!(go(&wk, &wcred, "read"), Reason::Ok);
        assert_eq!(go(&wk, &wcred, "email"), Reason::ActionOutOfScope);
        assert_eq!(go(&rk, &rcred, "delete"), Reason::ScopeEscalation);
    }

    // ------------------------------------------------------------ HBHC-v2 (Fixes 8-10)
    fn fixes_1_to_7() -> Params {
        fixed(|p| { p.signed_creds = true; p.per_child_hb = true; p.replay_memory = true; p.bind_action = true; })
    }

    /// root -> coord -> w, every credential signed and (with Fix 8) carrying the child's hpk.
    struct Tree { root: AgentKeys, coord: AgentKeys, w: AgentKeys, ccred: Credential, wcred: Credential }

    fn tree(p: &Params) -> Tree {
        let root = AgentKeys::generate();
        let (coord, w) = if p.self_keys {
            (AgentKeys::generate(), AgentKeys::generate())
        } else {
            let c = root.derive_child("coord");
            let w = c.derive_child("w");
            (c, w)
        };
        let hk = |k: &AgentKeys| if p.anchored_trust { Some(k.hpk) } else { None };
        let ccred = create_credential_v2("coord", &coord.pk, hk(&coord).as_ref(), &root, Some("root"), 1,
                                         &["read", "pay"], 0.0, None);
        let wcred = create_credential_v2("w", &w.pk, hk(&w).as_ref(), &coord, Some("coord"), 2,
                                         &["read", "pay"], 0.0, None);
        Tree { root, coord, w, ccred, wcred }
    }

    fn verifier(p: Params, id: &str, t: &Tree) -> Verifier {
        let mut v = Verifier::new(p);
        v.verifier_id = id.to_string();
        v.register_key("root", &t.root.hpk, true);
        v.register_key("coord", &t.coord.hpk, false); // what spawn() does; ignored with Fix 8
        v
    }

    fn prove(t: &Tree, keys: &AgentKeys, v: &Verifier, a: &str, aud: &str, cb: &[u8]) -> (AuthProof, [u8; 32]) {
        let rhb = heartbeat_to(&t.root, 100, Some("coord"));
        let link = ChainLink { cred: t.ccred.clone(), epoch: 100, sig: rhb.sig.to_vec() };
        let hb = heartbeat_to(&t.coord, 100, Some("w"));
        let c = v.issue_challenge(1000.0);
        let aud = if v.params.bind_audience { Some(aud) } else { None };
        (auth_proof_full(keys, &t.wcred, 100, &hb.sig, vec![link], &c, Some(a), aud, cb), c)
    }

    #[test]
    fn v2_honest_chain_needs_only_the_root_key() {
        let p = Params::v2(10.0, 30.0);
        let t = tree(&p);
        let v = verifier(p, "v", &t);
        assert_eq!(v.trusted_key_count(), 1);
        let (pr, c) = prove(&t, &t.w, &v, "pay", "v", &[]);
        assert!(v.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).ok);
        // JSON round trip keeps hpk and audience
        let back = AuthProofJson::from_proof(&pr).to_proof().unwrap();
        let (_, c) = prove(&t, &t.w, &v, "pay", "v", &[]);
        let mut back2 = back.clone();
        back2.child_sig = auth_proof_full(&t.w, &t.wcred, 100, &back.hb_sig, back.ancestors.clone(), &c, Some("pay"),
                                          Some("v"), &[]).child_sig;
        assert!(v.verify_full(&back2, &c, 1000.0, Some("pay"), &[]).ok);
    }

    #[test]
    fn fix8_id_collision_root_takeover() {
        for (p, expect) in [(fixes_1_to_7(), Reason::Ok), (Params::v2(10.0, 30.0), Reason::BadHeartbeatSignature)] {
            let t = tree(&p);
            let mut v = verifier(p, "v", &t);
            // A compromised agent registers a child under the root's name.
            let fake = AgentKeys::generate();
            v.register_key("root", &fake.hpk, false);
            if p.anchored_trust {
                assert!(v.try_register_key_with("root", &fake.hpk, true, HbKey::from_hpk(&fake.hpk).unwrap()).is_err());
            }
            let bd = AgentKeys::generate();
            let hk = if p.anchored_trust { Some(bd.hpk) } else { None };
            let bcred = create_credential_v2("backdoor", &bd.pk, hk.as_ref(), &fake, Some("root"), 1,
                                             &["pay", "delete"], 0.0, None);
            let hb = heartbeat_to(&fake, 100, Some("backdoor"));
            let c = v.issue_challenge(1000.0);
            let aud = if p.bind_audience { Some("v") } else { None };
            let pr = auth_proof_full(&bd, &bcred, 100, &hb.sig, vec![], &c, Some("delete"), aud, &[]);
            assert_eq!(v.verify_full(&pr, &c, 1000.0, Some("delete"), &[]).reason, expect);
        }
    }

    #[test]
    fn fix8_forged_intermediate_key_rejected() {
        let p = Params::v2(10.0, 30.0);
        let mut t = tree(&p);
        let v = verifier(p, "v", &t);
        let m = AgentKeys::generate();
        t.ccred.hpk = Some(m.hpk); // swap coord's certified heartbeat key
        let (pr, c) = prove(&t, &t.w, &v, "pay", "v", &[]);
        let r = v.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).reason;
        assert!(matches!(r, Reason::BadHeartbeatSignature | Reason::BadCredentialSignature), "{r:?}");
    }

    #[test]
    fn fix8_sentinel_remembered_by_key() {
        let p = Params::v2(10.0, 30.0);
        let t = tree(&p);
        let v = verifier(p, "v", &t);
        let m = AgentKeys::generate();
        let forged = heartbeat_for_epoch(&m, EPOCH_SENTINEL).sig;
        assert!(!v.on_sentinel_key("coord", &t.coord.hpk, &forged));
        assert!(v.on_sentinel_key("coord", &t.coord.hpk, &heartbeat_for_epoch(&t.coord, EPOCH_SENTINEL).sig));
        let (pr, c) = prove(&t, &t.w, &v, "pay", "v", &[]);
        assert_eq!(v.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).reason, Reason::RevocationSentinel);
    }

    #[test]
    fn fix9_relay_and_channel_binding() {
        for (p, expect) in [(fixes_1_to_7(), Reason::Ok), (Params::v2(10.0, 30.0), Reason::WrongAudience)] {
            let t = tree(&p);
            let bank = verifier(p, "bank", &t);
            let (pr, c) = prove(&t, &t.w, &bank, "pay", "evil-shop", &[]); // made for evil-shop
            assert_eq!(bank.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).reason, expect);
        }
        let p = Params::v2(10.0, 30.0);
        let t = tree(&p);
        let bank = verifier(p, "bank", &t);
        let (mut pr, c) = prove(&t, &t.w, &bank, "pay", "evil-shop", &[]);
        pr.audience = Some("bank".into());
        assert_eq!(bank.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).reason, Reason::BadChildSignature);
        let (pr, c) = prove(&t, &t.w, &bank, "pay", "bank", b"tls-to-mitm");
        assert_eq!(bank.verify_full(&pr, &c, 1000.0, Some("pay"), b"tls-to-bank").reason, Reason::BadChildSignature);
        let (pr, c) = prove(&t, &t.w, &bank, "pay", "bank", b"tls-to-bank");
        assert!(bank.verify_full(&pr, &c, 1000.0, Some("pay"), b"tls-to-bank").ok);
    }

    #[test]
    fn fix10_parent_cannot_sign_as_child() {
        for (p, expect) in [(fixes_1_to_7(), Reason::Ok), (Params::v2(10.0, 30.0), Reason::BadChildSignature)] {
            let t = tree(&p);
            let v = verifier(p, "v", &t);
            let stolen = t.coord.derive_child("w"); // what a compromised coord can compute
            let (pr, c) = prove(&t, &stolen, &v, "pay", "v", &[]);
            assert_eq!(v.verify_full(&pr, &c, 1000.0, Some("pay"), &[]).reason, expect);
        }
    }

    #[test]
    fn v2_threshold_root() {
        let p = Params::v2(10.0, 30.0);
        let ts = threshold::deal(2, 3);
        let mut v = Verifier::new(p);
        v.verifier_id = "v".into();
        v.register_key_with("root", &ts.hpk(), true, HbKey::Schnorr(ts.group_pk));
        let ck = AgentKeys::generate();
        let cred = create_credential_v2("coord", &ck.pk, Some(&ck.hpk), &ts, Some("root"), 1, &["read"], 0.0, None);
        let hb_sig = ts.sign(&commitment_to(&ts.hpk(), 100, Some("coord"))).unwrap();
        let c = v.issue_challenge(1000.0);
        let pr = auth_proof_full(&ck, &cred, 100, &hb_sig, vec![], &c, Some("read"), Some("v"), &[]);
        assert!(v.verify_full(&pr, &c, 1000.0, Some("read"), &[]).ok);
    }
}
