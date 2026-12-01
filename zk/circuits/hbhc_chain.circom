pragma circom 2.1.6;

// Fix 7: zero-knowledge HBHC chain proof.
//
// Statement (public: rootSx, rootSy, nowEpoch, actionMask, challenge):
//   "I know a chain of D credentials from the root down to me such that, at
//    every level, the parent signed the credential and a fresh heartbeat for
//    it, no credential has expired or holds a scope its parent lacks, I own
//    the leaf's identity key, and actionMask is within the leaf's scope."
// Everything else (names, keys, scopes, epochs, depth beyond D) stays hidden.
//
// ZK mode uses circuit-friendly primitives: EdDSA over BabyJubJub with Poseidon
// (instead of ECDSA secp256k1 + SHA-256), and scopes as an NB-bit mask.
//   credential hash  C_j = Poseidon(1, id, Ax, Ay, Sx, Sy, scope, expires, pSx, pSy)
//   heartbeat msg    Poseidon(2, C_j, epoch)            (per child: Fix 2)
// (Ax, Ay) = identity key, (Sx, Sy) = signing key for the agent's own children,
// (pSx, pSy) = parent's signing key (the root's for level 0).

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

template HbhcChain(D, NB, MAXAGE) {
    // ---- public inputs
    signal input rootSx;
    signal input rootSy;
    signal input nowEpoch;
    signal input actionMask;
    signal input challenge;

    // ---- private inputs, one entry per level (0 = root's child, D-1 = prover)
    signal input id[D];
    signal input Ax[D];
    signal input Ay[D];
    signal input Sx[D];
    signal input Sy[D];
    signal input scope[D];
    signal input expires[D];
    signal input credR8x[D];
    signal input credR8y[D];
    signal input credS[D];
    signal input hbEpoch[D];
    signal input hbR8x[D];
    signal input hbR8y[D];
    signal input hbS[D];
    signal input leafSecret;

    // epochs are range-checked to 40 bits so the comparators are sound
    component nowBits = Num2Bits(40);
    nowBits.in <== nowEpoch;

    component credHash[D];
    component credSig[D];
    component hbHash[D];
    component hbSig[D];
    component epochBits[D];
    component expBits[D];
    component notFuture[D];
    component notStale[D];
    component notExpired[D];
    component scopeBits[D];
    signal age[D];

    for (var j = 0; j < D; j++) {
        // 1. credential, signed by the parent
        credHash[j] = Poseidon(10);
        credHash[j].inputs[0] <== 1;
        credHash[j].inputs[1] <== id[j];
        credHash[j].inputs[2] <== Ax[j];
        credHash[j].inputs[3] <== Ay[j];
        credHash[j].inputs[4] <== Sx[j];
        credHash[j].inputs[5] <== Sy[j];
        credHash[j].inputs[6] <== scope[j];
        credHash[j].inputs[7] <== expires[j];
        credSig[j] = EdDSAPoseidonVerifier();
        credSig[j].enabled <== 1;
        if (j == 0) {
            credHash[j].inputs[8] <== rootSx;
            credHash[j].inputs[9] <== rootSy;
            credSig[j].Ax <== rootSx;
            credSig[j].Ay <== rootSy;
        } else {
            credHash[j].inputs[8] <== Sx[j - 1];
            credHash[j].inputs[9] <== Sy[j - 1];
            credSig[j].Ax <== Sx[j - 1];
            credSig[j].Ay <== Sy[j - 1];
        }
        credSig[j].S <== credS[j];
        credSig[j].R8x <== credR8x[j];
        credSig[j].R8y <== credR8y[j];
        credSig[j].M <== credHash[j].out;

        // 2. heartbeat for this credential, signed by the same parent
        hbHash[j] = Poseidon(3);
        hbHash[j].inputs[0] <== 2;
        hbHash[j].inputs[1] <== credHash[j].out;
        hbHash[j].inputs[2] <== hbEpoch[j];
        hbSig[j] = EdDSAPoseidonVerifier();
        hbSig[j].enabled <== 1;
        if (j == 0) {
            hbSig[j].Ax <== rootSx;
            hbSig[j].Ay <== rootSy;
        } else {
            hbSig[j].Ax <== Sx[j - 1];
            hbSig[j].Ay <== Sy[j - 1];
        }
        hbSig[j].S <== hbS[j];
        hbSig[j].R8x <== hbR8x[j];
        hbSig[j].R8y <== hbR8y[j];
        hbSig[j].M <== hbHash[j].out;

        // 3. freshness: hbEpoch <= nowEpoch and nowEpoch - hbEpoch <= MAXAGE
        epochBits[j] = Num2Bits(40);
        epochBits[j].in <== hbEpoch[j];
        notFuture[j] = LessEqThan(40);
        notFuture[j].in[0] <== hbEpoch[j];
        notFuture[j].in[1] <== nowEpoch;
        notFuture[j].out === 1;
        age[j] <== nowEpoch - hbEpoch[j];
        notStale[j] = LessEqThan(40);
        notStale[j].in[0] <== age[j];
        notStale[j].in[1] <== MAXAGE;
        notStale[j].out === 1;

        // 4. expiry (in epochs): nowEpoch <= expires
        expBits[j] = Num2Bits(40);
        expBits[j].in <== expires[j];
        notExpired[j] = LessEqThan(40);
        notExpired[j].in[0] <== nowEpoch;
        notExpired[j].in[1] <== expires[j];
        notExpired[j].out === 1;

        // 5. scope: every bit of the child's scope is also in the parent's
        scopeBits[j] = Num2Bits(NB);
        scopeBits[j].in <== scope[j];
        if (j > 0) {
            for (var k = 0; k < NB; k++) {
                scopeBits[j].out[k] * (1 - scopeBits[j - 1].out[k]) === 0;
            }
        }
    }

    // 6. the prover owns the leaf's identity key
    component pub = BabyPbk();
    pub.in <== leafSecret;
    pub.Ax === Ax[D - 1];
    pub.Ay === Ay[D - 1];

    // 7. the requested action is non-empty and within the leaf's scope
    component actBits = Num2Bits(NB);
    actBits.in <== actionMask;
    for (var k = 0; k < NB; k++) {
        actBits.out[k] * (1 - scopeBits[D - 1].out[k]) === 0;
    }
    component actZero = IsZero();
    actZero.in <== actionMask;
    actZero.out === 0;

    // 8. bind the proof to the verifier's challenge (keeps it a constrained input)
    signal challengeSq;
    challengeSq <== challenge * challenge;
}
