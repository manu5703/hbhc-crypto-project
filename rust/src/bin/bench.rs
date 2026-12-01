//! Table 4 (crypto latency, 100 iterations + 10 warmup) and Table 9 (scalability).
//! Usage: hbhc-bench [--iters 100] [--sizes 10,50,100,500,1000,5000,10000] [--json out.json]
use std::time::Instant;

use hbhc::*;

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn stats(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    let k = (v.len() - 1) as f64 * 0.99;
    let (f, c) = (k.floor() as usize, k.ceil() as usize);
    (mean, v[f] + (v[c] - v[f]) * (k - f as f64))
}

fn time<F: FnMut()>(iters: usize, warmup: usize, mut f: F) -> Vec<f64> {
    for _ in 0..warmup {
        f();
    }
    (0..iters).map(|_| {
        let s = Instant::now();
        f();
        s.elapsed().as_secs_f64() * 1000.0
    }).collect()
}

fn rnd() -> [u8; 32] {
    let mut c = [0u8; 32];
    getrandom::getrandom(&mut c).unwrap();
    c
}

fn main() {
    let iters: usize = arg("--iters").and_then(|s| s.parse().ok()).unwrap_or(100);
    let sizes: Vec<usize> = arg("--sizes").unwrap_or_else(|| "10,50,100,500,1000,5000,10000".into())
        .split(',').map(|s| s.parse().unwrap()).collect();
    let p = Params::default();
    let root = AgentKeys::generate();
    let child = root.derive_child("c");
    let cred = create_credential("c", &child.pk, &root.hpk, Some("root"), 1);
    let vk = load_vk(&root.hpk).unwrap();
    let t = 1_700_000_000.0;
    let hb = heartbeat_gen(&root, t, p.dh);
    let ch = rnd();
    let proof = auth_proof(&child, &cred, &hb, vec![], &ch);
    assert!(verify_auth(&proof, &root.hpk, &vk, &ch, t, &p).ok);
    let mut i = 0u64;

    let paper = [
        ("key_generation", 0.050, 0.113), ("child_derivation", 0.048, 0.076),
        ("heartbeat_generation", 0.052, 0.113), ("heartbeat_verification", 0.079, 0.218),
        ("credential_creation", 0.0003, 0.0004), ("proof_creation", 0.050, 0.060),
        ("full_verification", 0.156, 0.368), ("auth_flow_total", 0.261, 0.398),
    ];
    let mut res: Vec<(&str, f64, f64)> = Vec::new();
    for (name, _, _) in paper.iter() {
        let v = match *name {
            "key_generation" => time(iters, 10, || { std::hint::black_box(AgentKeys::generate()); }),
            "child_derivation" => time(iters, 10, || { i += 1; std::hint::black_box(root.derive_child(&format!("c{i}"))); }),
            "heartbeat_generation" => time(iters, 10, || { std::hint::black_box(heartbeat_gen(&root, t, p.dh)); }),
            "heartbeat_verification" => time(iters, 10, || { assert!(verify_heartbeat_sig(&vk, &root.hpk, hb.epoch, &hb.sig)); }),
            "credential_creation" => time(iters, 10, || { std::hint::black_box(create_credential("c", &child.pk, &root.hpk, Some("root"), 1)); }),
            "proof_creation" => time(iters, 10, || { std::hint::black_box(auth_proof(&child, &cred, &hb, vec![], &ch)); }),
            "full_verification" => time(iters, 10, || { assert!(verify_auth(&proof, &root.hpk, &vk, &ch, t, &p).ok); }),
            _ => time(iters, 10, || {
                let h = heartbeat_gen(&root, t, p.dh);
                let c = rnd();
                let pr = auth_proof(&child, &cred, &h, vec![], &c);
                assert!(verify_auth(&pr, &root.hpk, &vk, &c, t, &p).ok);
            }),
        };
        let (m, p99) = stats(v);
        res.push((name, m, p99));
    }
    println!("Table 4 (Rust, k256, {iters} iterations + 10 warmup)");
    println!("| operation | ours mean ms | ours P99 ms | paper mean ms | paper P99 ms |");
    println!("|---|---|---|---|---|");
    for ((name, m, p99), (_, pm, pp)) in res.iter().zip(paper.iter()) {
        println!("| {name} | {m:.4} | {p99:.4} | {pm} | {pp} |");
    }

    // Table 9: scalability
    println!("\nTable 9 (Rust): N, mean ms, P99 ms, verif/s, revoked");
    let mut scal = Vec::new();
    for &n in &sizes {
        let r = AgentKeys::generate();
        let rvk = load_vk(&r.hpk).unwrap();
        let hb = heartbeat_gen(&r, t, p.dh);
        let proofs: Vec<(AuthProof, [u8; 32])> = (0..n).map(|k| {
            let id = format!("agent-{k}");
            let ck = r.derive_child(&id);
            let cred = create_credential(&id, &ck.pk, &r.hpk, Some("root"), 1);
            let c = rnd();
            (auth_proof(&ck, &cred, &hb, vec![], &c), c)
        }).collect();
        let wall = Instant::now();
        let mut lat = Vec::with_capacity(n);
        let mut ok = 0;
        for (pr, c) in &proofs {
            let s = Instant::now();
            ok += verify_auth(pr, &r.hpk, &rvk, c, t, &p).ok as usize;
            lat.push(s.elapsed().as_secs_f64() * 1000.0);
        }
        let wall = wall.elapsed().as_secs_f64();
        let after = t + p.zombie_bound(0.0) + 0.001;
        let revoked = proofs.iter().filter(|(pr, c)| !verify_auth(pr, &r.hpk, &rvk, c, after, &p).ok).count();
        let (m, p99) = stats(lat);
        println!("| {n} | {m:.3} | {p99:.3} | {:.0} | {revoked}/{n} | accepted {ok}", n as f64 / wall);
        scal.push(serde_json::json!({"n": n, "mean_ms": m, "p99_ms": p99, "verif_per_s": n as f64 / wall, "revoked": revoked, "accepted_before": ok}));
    }
    // Improvements: per-operation cost and full verification by mode and depth.
    let fx = bench_fixes(iters, t);
    println!("\nImprovements (Rust, {iters} iterations + 10 warmup)");
    println!("| operation | mean ms | P99 ms |");
    println!("|---|---|---|");
    for (name, m, p99) in &fx {
        println!("| {name} | {m:.4} | {p99:.4} |");
    }
    if let Some(path) = arg("--json") {
        let ops: serde_json::Map<String, serde_json::Value> = res.iter()
            .map(|(n, m, p)| (n.to_string(), serde_json::json!({"mean": m, "p99": p}))).collect();
        let fixes: serde_json::Map<String, serde_json::Value> = fx.iter()
            .map(|(n, m, p)| (n.clone(), serde_json::json!({"mean": m, "p99": p}))).collect();
        let out = serde_json::json!({"experiment": "rust_bench", "iters": iters, "ops": ops, "scalability": scal,
            "fixes": fixes,
            "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0)});
        std::fs::write(&path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
        println!("[saved] {path}");
    }
}

// ------------------------------------------------------------------ improvements
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Paper,
    FixedEcdsa,     // Fixes 1, 2, 4, 6
    FixedChain,     // Fixes 1, 3, 4, 6
    ThresholdChain, // Fixes 1, 3, 4, 5, 6
}

fn params_for(m: Mode) -> Params {
    let mut p = Params::default();
    if m != Mode::Paper {
        p.signed_creds = true;
        p.replay_memory = true;
        p.bind_action = true;
        if m == Mode::FixedEcdsa {
            p.per_child_hb = true;
        } else {
            p.hb_scheme = HbScheme::HashChain;
        }
    }
    p
}

/// Build a chain root -> a1 -> ... -> leaf of the given depth and n ready proofs for the leaf.
fn build(m: Mode, depth: usize, n: usize, t: f64) -> (Verifier, Vec<(AuthProof, [u8; 32])>) {
    let p = params_for(m);
    let e = epoch_of(t, p.dh);
    let start = e as i64 - 1;
    let mut v = Verifier::new(p);
    let ts = threshold::deal(2, 3);
    let root_keys = AgentKeys::generate();
    let root: &dyn HbSigner = if m == Mode::ThresholdChain { &ts } else { &root_keys };
    if m == Mode::ThresholdChain {
        v.register_key_with("root", &ts.hpk(), true, HbKey::Schnorr(ts.group_pk));
    } else {
        v.register_key("root", &root.hpk(), true);
    }
    let scope: &[&str] = if m == Mode::Paper { &[] } else { &["read"] };
    // agents[0] is the root's child, agents[depth-1] is the leaf
    let mut agents: Vec<(AgentKeys, Credential, Vec<u8>)> = Vec::new();
    for d in 0..depth {
        let id = format!("a{d}");
        let keys = AgentKeys::generate();
        let parent: &dyn HbSigner = if d == 0 { root } else { &agents[d - 1].0 };
        let parent_id = if d == 0 { "root".to_string() } else { format!("a{}", d - 1) };
        let (cred, hbv) = match m {
            Mode::Paper => {
                let c = create_credential(&id, &keys.pk, &parent.hpk(), Some(&parent_id), d as u32 + 1);
                (c, parent.sign_hb_digest(&commitment_to(&parent.hpk(), e, None)))
            }
            Mode::FixedEcdsa => {
                let c = create_credential_signed(&id, &keys.pk, parent, Some(&parent_id), d as u32 + 1, scope, 0.0, None);
                (c, parent.sign_hb_digest(&commitment_to(&parent.hpk(), e, Some(&id))))
            }
            _ => {
                let chain = HashChain::random(&id, 360);
                let c = create_credential_signed(&id, &keys.pk, parent, Some(&parent_id), d as u32 + 1, scope, 0.0,
                                                 Some((chain.anchor, start, 360)));
                (c, chain.value_at(1).unwrap().to_vec())
            }
        };
        if d + 1 < depth {
            v.register_key(&id, &keys.hpk, false);
        }
        agents.push((keys, cred, hbv));
    }
    let (leaf_keys, leaf_cred, leaf_hb) = &agents[depth - 1];
    let links: Vec<ChainLink> = (0..depth - 1).rev()
        .map(|d| ChainLink { cred: agents[d].1.clone(), epoch: e, sig: agents[d].2.clone() }).collect();
    let action = if m == Mode::Paper { None } else { Some("read") };
    let proofs = (0..n).map(|_| {
        let c = v.issue_challenge(t);
        (auth_proof_v(leaf_keys, leaf_cred, e, leaf_hb, links.clone(), &c, action), c)
    }).collect();
    (v, proofs)
}

fn bench_fixes(iters: usize, t: f64) -> Vec<(String, f64, f64)> {
    let mut out = Vec::new();
    let mut push = |name: &str, v: Vec<f64>| {
        let (m, p99) = stats(v);
        out.push((name.to_string(), m, p99));
    };
    let root = AgentKeys::generate();
    let child = root.derive_child("c");
    let e = epoch_of(t, 10.0);
    // Fix 1
    push("fix1_signed_credential_creation", time(iters, 10, || {
        std::hint::black_box(create_credential_signed("c", &child.pk, &root, Some("root"), 1, &["read"], 0.0, None));
    }));
    let sc = create_credential_signed("c", &child.pk, &root, Some("root"), 1, &["read"], 0.0, None);
    let rk = HbKey::from_hpk(&root.hpk).unwrap();
    push("fix1_credential_signature_check", time(iters, 10, || {
        assert!(rk.verify_digest(&sc.parent_sig, &cred_digest(&sc)));
    }));
    // Fix 2
    push("fix2_per_child_heartbeat_generation", time(iters, 10, || {
        std::hint::black_box(heartbeat_to(&root, e, Some("c")));
    }));
    let hbc = heartbeat_to(&root, e, Some("c"));
    push("fix2_per_child_heartbeat_verification", time(iters, 10, || {
        assert!(verify_heartbeat_to(&rk, &root.hpk, e, &hbc.sig, Some("c")));
    }));
    // Fix 3
    let chain = HashChain::random("c", 360);
    push("fix3_chain_setup_T360", time(iters, 10, || { std::hint::black_box(HashChain::random("c", 360)); }));
    let mut k = 0u64;
    push("fix3_chain_value_release", time(iters, 10, || { k = k % 360 + 1; std::hint::black_box(chain.value_at(k)); }));
    let (x4, x5) = (chain.value_at(4).unwrap(), chain.value_at(5).unwrap());
    push("fix3_chain_verify_cached_1_hash", time(iters, 10, || { assert!(verify_from_cache(&x4, 4, "c", 5, &x5)); }));
    push("fix3_chain_verify_cold_5_hashes", time(iters, 10, || { assert!(verify_chain_value(&chain.anchor, "c", 5, &x5, 360)); }));
    // Fix 5
    let t23 = threshold::deal(2, 3);
    let t35 = threshold::deal(3, 5);
    let msg = [0x5Au8; 32];
    push("fix5_threshold_sign_2of3", time(iters, 10, || { std::hint::black_box(t23.sign(&msg).unwrap()); }));
    push("fix5_threshold_sign_3of5", time(iters, 10, || { std::hint::black_box(t35.sign(&msg).unwrap()); }));
    let tsig = t23.sign(&msg).unwrap();
    push("fix5_schnorr_verify", time(iters, 10, || { assert!(threshold::schnorr_verify(&t23.group_pk, &msg, &tsig)); }));
    // Full verification (verify only; proofs pre-built; caches warm after the first call)
    for depth in [1usize, 3] {
        for (m, label) in [(Mode::Paper, "paper"), (Mode::FixedEcdsa, "fixes_ecdsa_1_2_4_6"),
                           (Mode::FixedChain, "fixes_chain_1_3_4_6"), (Mode::ThresholdChain, "fixes_threshold_chain_1_3_4_5_6")] {
            let (v, proofs) = build(m, depth, iters + 10, t);
            let action = if m == Mode::Paper { None } else { Some("read") };
            let mut it = proofs.into_iter();
            let lat = time(iters, 10, || {
                let (pr, c) = it.next().unwrap();
                let r = v.verify_action(&pr, &c, t, action);
                assert!(r.ok, "{label} depth {depth}: {:?}", r);
            });
            push(&format!("full_verification_depth{depth}_{label}"), lat);
        }
    }
    out
}
