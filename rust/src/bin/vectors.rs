//! Cross-implementation check: recompute every value in docs/test_vectors.json
//! (produced by `python -m hbhc.vectors`) and require byte equality.
//! Usage: hbhc-vectors [path/to/test_vectors.json]
use hbhc::*;
use serde_json::Value;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "../docs/test_vectors.json".into());
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("read vectors")).unwrap();
    let checks = std::cell::Cell::new(0usize);
    let fail = std::cell::Cell::new(0usize);
    let eq = |name: &str, a: &[u8], b: &[u8]| {
        checks.set(checks.get() + 1);
        if a != b {
            fail.set(fail.get() + 1);
            eprintln!("MISMATCH {name}\n  rust   {}\n  python {}", hex::encode(a), hex::encode(b));
        }
    };

    let r = &v["root"];
    let sk: [u8; 32] = hx(&r["sk"]).try_into().unwrap();
    let root = AgentKeys::from_secret(sk);
    eq("root.pk", &root.pk, &hx(&r["pk"]));
    eq("root.hsk", &root.hsk_bytes, &hx(&r["hsk"]));
    eq("root.hpk", &root.hpk, &hx(&r["hpk"]));
    eq("root.cdk", &root.cdk, &hx(&r["cdk"]));

    for c in v["children"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let k = root.derive_child(id);
        eq(&format!("{id}.sk"), &k.sk_bytes, &hx(&c["sk"]));
        eq(&format!("{id}.pk"), &k.pk, &hx(&c["pk"]));
        eq(&format!("{id}.hsk"), &k.hsk_bytes, &hx(&c["hsk"]));
        eq(&format!("{id}.hpk"), &k.hpk, &hx(&c["hpk"]));
        eq(&format!("{id}.cdk"), &k.cdk, &hx(&c["cdk"]));
        eq(&format!("{id}.hb_binding"), &hb_binding(&root.hpk, id), &hx(&c["hb_binding"]));
    }

    let rvk = load_vk(&root.hpk).unwrap();
    for hbv in v["heartbeats"].as_array().unwrap() {
        let e = hbv["epoch"].as_u64().unwrap();
        let hb = heartbeat_for_epoch(&root, e);
        eq(&format!("hb[{e}].commitment"), &hb.commitment, &hx(&hbv["commitment"]));
        eq(&format!("hb[{e}].sig"), &hb.sig, &hx(&hbv["sig"]));
        eq(&format!("hb[{e}].encoded"), &hb.encode(), &hx(&hbv["encoded"]));
        let py_sig: Sig = hx(&hbv["sig"]).try_into().unwrap();
        checks.set(checks.get() + 1);
        if !verify_heartbeat_sig(&rvk, &root.hpk, e, &py_sig) {
            fail.set(fail.get() + 1);
            eprintln!("python heartbeat sig for epoch {e} does not verify in rust");
        }
    }

    let ck = root.derive_child("worker-1");
    let cred = create_credential("worker-1", &ck.pk, &root.hpk, Some("root"), 1);
    for p in v["proofs"].as_array().unwrap() {
        let e = p["epoch"].as_u64().unwrap();
        let ch: [u8; 32] = hx(&p["challenge"]).try_into().unwrap();
        let hb = heartbeat_for_epoch(&root, e);
        let pr = auth_proof(&ck, &cred, &hb, vec![], &ch);
        eq(&format!("proof[{e}].proof_data"), &proof_data(&ch, e, &hb.sig), &hx(&p["proof_data"]));
        eq(&format!("proof[{e}].child_sig"), &pr.child_sig, &hx(&p["child_sig"]));
        let mut py = pr.clone();
        py.child_sig = hx(&p["child_sig"]).try_into().unwrap();
        let t = (e as f64) * 10.0 + 1.0;
        checks.set(checks.get() + 1);
        if !verify_auth(&py, &root.hpk, &rvk, &ch, t, &Params::default()).ok {
            fail.set(fail.get() + 1);
            eprintln!("python proof for epoch {e} rejected by rust verify_auth");
        }
    }

    // ---- improvements (Fixes 1, 2, 3, 5, 6)
    let f = &v["fixed"];
    let fc = &f["credential"];
    let cj: CredentialJson = serde_json::from_value(fc["json"].clone()).unwrap();
    let fcred = cj.to_cred().unwrap();
    eq("fixed.cred.signed_part", &fcred.signed_part(), &hx(&fc["signed_part"]));
    eq("fixed.cred.digest", &cred_digest(&fcred), &hx(&fc["digest"]));
    let scope: Vec<&str> = fcred.scope.iter().map(String::as_str).collect();
    let rcred = create_credential_signed("worker-1", &ck.pk, &root, Some("root"), 1, &scope, fcred.expires_at,
                                         Some((fcred.chain_anchor.unwrap(), fcred.chain_start, fcred.chain_len)));
    eq("fixed.cred.parent_sig", &rcred.parent_sig, &hx(&fc["parent_sig"]));
    eq("fixed.cred.json_roundtrip", serde_json::to_string(&CredentialJson::from_cred(&rcred)).unwrap().as_bytes(),
       serde_json::to_string(&CredentialJson::from_cred(&fcred)).unwrap().as_bytes());
    let rkey = HbKey::from_hpk(&root.hpk).unwrap();
    for pc in f["per_child"].as_array().unwrap() {
        let cid = pc["child"].as_str().unwrap();
        let e = pc["epoch"].as_u64().unwrap();
        let hb = heartbeat_to(&root, e, Some(cid));
        eq(&format!("fixed.per_child[{cid}].commitment"), &hb.commitment, &hx(&pc["commitment"]));
        eq(&format!("fixed.per_child[{cid}].sig"), &hb.sig, &hx(&pc["sig"]));
        checks.set(checks.get() + 1);
        if verify_heartbeat_to(&rkey, &root.hpk, e, &hb.sig, Some("someone-else")) {
            fail.set(fail.get() + 1);
            eprintln!("per-child heartbeat verified for the wrong child");
        }
    }
    let pa = &f["proof_action"];
    let ch: [u8; 32] = hx(&pa["challenge"]).try_into().unwrap();
    let e = pa["epoch"].as_u64().unwrap();
    let act = pa["action"].as_str().unwrap();
    let hb = heartbeat_to(&root, e, Some("worker-1"));
    eq("fixed.proof_action.proof_data", &proof_data_v(&ch, e, &hb.sig, Some(act)), &hx(&pa["proof_data"]));
    let pr = auth_proof_v(&ck, &fcred, e, &hb.sig, vec![], &ch, Some(act));
    eq("fixed.proof_action.child_sig", &pr.child_sig, &hx(&pa["child_sig"]));
    let hc = &f["hash_chain"];
    let seed: [u8; 32] = hx(&hc["seed"]).try_into().unwrap();
    let len = hc["length"].as_u64().unwrap();
    let chain = HashChain::new(hc["child"].as_str().unwrap(), len, seed);
    eq("fixed.chain.anchor", &chain.anchor, &hx(&hc["anchor"]));
    for (i, val) in hc["values"].as_object().unwrap() {
        let i: u64 = i.parse().unwrap();
        eq(&format!("fixed.chain.x[{i}]"), &chain.value_at(i).unwrap(), &hx(val));
        checks.set(checks.get() + 1);
        if !verify_chain_value(&chain.anchor, "worker-1", i, &hx(val), len) {
            fail.set(fail.get() + 1);
            eprintln!("python chain value {i} rejected by rust");
        }
    }
    let th = &f["threshold"];
    let y = threshold::point_from_bytes(&hx(&th["group_pk"])).unwrap();
    let msg = hx(&th["msg"]);
    let tsig = hx(&th["sig"]);
    let r = threshold::point_from_bytes(&tsig[..64]).unwrap();
    eq("fixed.threshold.challenge", &threshold::challenge(&r, &y, &msg).to_bytes(), &hx(&th["challenge"]));
    checks.set(checks.get() + 1);
    if !threshold::schnorr_verify(&y, &msg, &tsig) {
        fail.set(fail.get() + 1);
        eprintln!("python threshold signature rejected by rust");
    }
    let rs = threshold::deal(2, 3);
    let rsig = rs.sign(&msg).unwrap();
    println!("rust threshold sig (for python check): {} {}", hex::encode(rs.hpk()), hex::encode(&rsig));

    // ---- HBHC-v2 (Fixes 8, 9)
    if let Some(v2) = v.get("v2") {
        let vc = &v2["credential"];
        let cj: CredentialJson = serde_json::from_value(vc["json"].clone()).unwrap();
        let c2 = cj.to_cred().unwrap();
        eq("v2.cred.signed_part", &c2.signed_part(), &hx(&vc["signed_part"]));
        eq("v2.cred.digest", &cred_digest(&c2), &hx(&vc["digest"]));
        let rc2 = create_credential_v2("worker-1", &ck.pk, Some(&ck.hpk), &root, Some("root"), 1, &["pay"], 0.0, None);
        eq("v2.cred.parent_sig", &rc2.parent_sig, &hx(&vc["parent_sig"]));
        let vp = &v2["proof"];
        let ch: [u8; 32] = hx(&vp["challenge"]).try_into().unwrap();
        let e = vp["epoch"].as_u64().unwrap();
        let (act, aud, cb) = (vp["action"].as_str().unwrap(), vp["audience"].as_str().unwrap(), hx(&vp["channel_binding"]));
        let hb = heartbeat_to(&root, e, Some("worker-1"));
        eq("v2.audience_digest", &audience_digest(aud, &cb), &hx(&vp["audience_digest"]));
        eq("v2.proof_data", &proof_data_full(&ch, e, &hb.sig, Some(act), Some(aud), &cb), &hx(&vp["proof_data"]));
        let pr = auth_proof_full(&ck, &rc2, e, &hb.sig, vec![], &ch, Some(act), Some(aud), &cb);
        eq("v2.child_sig", &pr.child_sig, &hx(&vp["child_sig"]));
        // The Python proof, parsed from JSON, is accepted by a Rust v2 verifier.
        let pj: AuthProofJson = serde_json::from_value(vp["json"].clone()).unwrap();
        let py = pj.to_proof().unwrap();
        let mut ver = Verifier::new(Params::v2(10.0, 30.0));
        ver.verifier_id = aud.to_string();
        ver.track_challenges = false;
        ver.register_key("root", &root.hpk, true);
        checks.set(checks.get() + 1);
        let r = ver.verify_full(&py, &ch, e as f64 * 10.0 + 1.0, Some(act), &cb);
        if !r.ok {
            fail.set(fail.get() + 1);
            eprintln!("python v2 proof rejected by rust: {:?}", r.reason);
        }
    }

    println!("{} checks, {} mismatches", checks.get(), fail.get());
    std::process::exit(if fail.get() == 0 { 0 } else { 1 });
}
