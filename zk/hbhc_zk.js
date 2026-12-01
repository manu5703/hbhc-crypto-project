// Fix 7: zero-knowledge HBHC (prototype).
//
// Agents, credentials and heartbeats in ZK mode (EdDSA-Poseidon on BabyJubJub),
// Groth16 proving with snarkjs, and a verifier that checks only public data:
// the trusted root key, its own epoch, the requested action and a single-use
// challenge. See circuits/hbhc_chain.circom for the statement proved.
"use strict";
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const snarkjs = require("snarkjs");
const { buildEddsa } = require("circomlibjs");

const BUILD = path.join(__dirname, "build");
let E, BJ, P, F;

async function init() {
    if (!E) {
        E = await buildEddsa();
        BJ = E.babyJub;
        P = E.poseidon;
        F = BJ.F;
    }
}

const big = (x) => F.toObject(x);                       // field element -> BigInt
const randField = () => BigInt("0x" + crypto.randomBytes(31).toString("hex"));
function idToField(id) {                                 // 248-bit hash of the name
    return BigInt("0x" + crypto.createHash("sha256").update(id, "utf8").digest("hex").slice(0, 62));
}
function randScalar() {                                  // identity secret < subgroup order
    for (;;) {
        const s = BigInt("0x" + crypto.randomBytes(32).toString("hex")) % BJ.subOrder;
        if (s !== 0n) return s;
    }
}

// ---- agents --------------------------------------------------------------------------
function newAgent(id) {
    const signPrv = crypto.randomBytes(32);
    const S = E.prv2pub(signPrv);
    const idSecret = randScalar();
    const A = BJ.mulPointEscalar(BJ.Base8, idSecret);
    return { id, idf: idToField(id), signPrv, Sx: big(S[0]), Sy: big(S[1]),
             idSecret, Ax: big(A[0]), Ay: big(A[1]) };
}

function sign(prv, msg) {
    const s = E.signPoseidon(prv, F.e(msg));
    return { R8x: big(s.R8[0]), R8y: big(s.R8[1]), S: s.S };
}

function credHash(child, scope, expires, parent) {
    return big(P([1n, child.idf, child.Ax, child.Ay, child.Sx, child.Sy,
                  BigInt(scope), BigInt(expires), parent.Sx, parent.Sy]));
}

// The parent issues and signs a credential (Fixes 1 and 6 in ZK form).
function issue(parent, child, scope, expires) {
    const h = credHash(child, scope, expires, parent);
    return { child, scope: BigInt(scope), expires: BigInt(expires), parentSx: parent.Sx,
             parentSy: parent.Sy, hash: h, sig: sign(parent.signPrv, h) };
}

// The parent signs a heartbeat for one credential (per child, Fix 2).
function heartbeat(parent, cred, epoch) {
    return { epoch: BigInt(epoch), sig: sign(parent.signPrv, big(P([2n, cred.hash, BigInt(epoch)]))) };
}

// ---- proving --------------------------------------------------------------------------
// links: [{cred, hb}] from the root's child (index 0) down to the prover.
function witness(root, links, leaf, nowEpoch, actionMask, challenge) {
    const col = (f) => links.map(f).map(String);
    return {
        rootSx: String(root.Sx), rootSy: String(root.Sy), nowEpoch: String(nowEpoch),
        actionMask: String(actionMask), challenge: String(challenge),
        id: col((l) => l.cred.child.idf), Ax: col((l) => l.cred.child.Ax), Ay: col((l) => l.cred.child.Ay),
        Sx: col((l) => l.cred.child.Sx), Sy: col((l) => l.cred.child.Sy),
        scope: col((l) => l.cred.scope), expires: col((l) => l.cred.expires),
        credR8x: col((l) => l.cred.sig.R8x), credR8y: col((l) => l.cred.sig.R8y), credS: col((l) => l.cred.sig.S),
        hbEpoch: col((l) => l.hb.epoch), hbR8x: col((l) => l.hb.sig.R8x), hbR8y: col((l) => l.hb.sig.R8y),
        hbS: col((l) => l.hb.sig.S), leafSecret: String(leaf.idSecret),
    };
}

function artifacts(depth) {
    return { wasm: path.join(BUILD, `hbhc_d${depth}_js`, `hbhc_d${depth}.wasm`),
             zkey: path.join(BUILD, `hbhc_d${depth}.zkey`),
             vkey: path.join(BUILD, `hbhc_d${depth}.vkey.json`) };
}

// Returns {proof, publicSignals}; throws if the chain does not satisfy the circuit
// (forged signature, stale heartbeat, escalated scope, ...): no proof can be made.
async function prove(root, links, leaf, nowEpoch, actionMask, challenge) {
    const a = artifacts(links.length);
    const w = witness(root, links, leaf, nowEpoch, actionMask, challenge);
    return snarkjs.groth16.fullProve(w, a.wasm, a.zkey);
}

// ---- verifying -------------------------------------------------------------------------
// public signals order = public inputs in declaration order
const PUB = ["rootSx", "rootSy", "nowEpoch", "actionMask", "challenge"];

class ZkVerifier {
    constructor(rootSx, rootSy, depth) {
        this.root = [String(rootSx), String(rootSy)];
        this.depth = depth;
        this.vkey = JSON.parse(fs.readFileSync(artifacts(depth).vkey));
        this.challenges = new Set();
    }
    issueChallenge() {
        const c = randField();
        this.challenges.add(String(c));
        return c;
    }
    // Checks the public inputs against the verifier's own view, then the proof.
    async verify(proof, publicSignals, nowEpoch, actionMask) {
        const pub = Object.fromEntries(PUB.map((k, i) => [k, publicSignals[i]]));
        if (!this.challenges.delete(pub.challenge)) return { ok: false, reason: "unknown_or_used_challenge" };
        if (pub.rootSx !== this.root[0] || pub.rootSy !== this.root[1]) return { ok: false, reason: "wrong_root" };
        if (pub.nowEpoch !== String(nowEpoch)) return { ok: false, reason: "wrong_epoch" };
        if (pub.actionMask !== String(actionMask)) return { ok: false, reason: "wrong_action" };
        const ok = await snarkjs.groth16.verify(this.vkey, publicSignals, proof);
        return ok ? { ok: true, reason: "ok" } : { ok: false, reason: "invalid_proof" };
    }
}

module.exports = { init, newAgent, issue, heartbeat, prove, witness, ZkVerifier, artifacts, randField,
                   credHash, PUB, get F() { return F; } };
