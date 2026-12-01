//! actix-web verifier service (paper Sec. 6.2.9, Table 11, Rust side).
//! Multi-threaded, backlog 2048, max connections 10,000 (as in the paper).
//!
//!   POST /bench/auth   full flow per request: heartbeat gen + proof + verify
//!   GET  /challenge    fresh challenge
//!   POST /verify       {"challenge": hex, "proof": {...}} (same JSON as Python)
//!   GET  /health
//!
//! Usage: hbhc-server [--port 8080] [--bind 127.0.0.1] [--workers N] [--dh 10] [--wmax 30]
use std::sync::Arc;

use actix_web::{get, post, web, App, HttpResponse, HttpServer};
use hbhc::*;
use serde::Deserialize;

struct State {
    params: Params,
    root: AgentKeys,
    root_vk: k256::ecdsa::VerifyingKey,
    child: AgentKeys,
    cred: Credential,
    verifier: Verifier,
}

#[post("/bench/auth")]
async fn bench_auth(st: web::Data<Arc<State>>) -> HttpResponse {
    let t = now_secs();
    let hb = heartbeat_gen(&st.root, t, st.params.dh); // Algorithm 1
    let mut c = [0u8; 32];
    getrandom::getrandom(&mut c).unwrap();
    let p = auth_proof(&st.child, &st.cred, &hb, vec![], &c); // Algorithm 2
    let r = verify_auth(&p, &st.root.hpk, &st.root_vk, &c, t, &st.params); // Algorithm 3
    HttpResponse::Ok().json(serde_json::json!({"ok": r.ok, "reason": r.reason}))
}

#[get("/challenge")]
async fn challenge(st: web::Data<Arc<State>>) -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({"challenge": hex::encode(st.verifier.issue_challenge(now_secs()))}))
}

#[derive(Deserialize)]
struct VerifyIn {
    challenge: String,
    proof: AuthProofJson,
}

#[post("/verify")]
async fn verify(st: web::Data<Arc<State>>, body: web::Json<VerifyIn>) -> HttpResponse {
    let c: Option<[u8; 32]> = hex::decode(&body.challenge).ok().and_then(|v| v.try_into().ok());
    match (c, body.proof.to_proof()) {
        (Some(c), Some(p)) => HttpResponse::Ok().json(st.verifier.verify(&p, &c, now_secs())),
        _ => HttpResponse::BadRequest().json(serde_json::json!({"ok": false, "reason": "malformed_proof"})),
    }
}

#[get("/health")]
async fn health(st: web::Data<Arc<State>>) -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({"ok": true, "dh": st.params.dh, "w_max": st.params.w_max}))
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let port: u16 = arg("--port").and_then(|s| s.parse().ok()).unwrap_or(8080);
    let bind = arg("--bind").unwrap_or_else(|| "127.0.0.1".into());
    let workers: usize = arg("--workers").and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4));
    let params = Params::new(arg("--dh").and_then(|s| s.parse().ok()).unwrap_or(10.0),
                             arg("--wmax").and_then(|s| s.parse().ok()).unwrap_or(30.0));
    let root = AgentKeys::generate();
    let child = root.derive_child("bench-child");
    let cred = create_credential("bench-child", &child.pk, &root.hpk, Some("root"), 1);
    let mut verifier = Verifier::new(params);
    verifier.register_key("root", &root.hpk, true);
    let st = Arc::new(State { params, root_vk: load_vk(&root.hpk).unwrap(), root, child, cred, verifier });
    eprintln!("hbhc-server on {bind}:{port}, {workers} workers");
    HttpServer::new(move || {
        App::new().app_data(web::Data::new(st.clone()))
            .service(bench_auth).service(challenge).service(verify).service(health)
    })
    .workers(workers)
    .backlog(2048)
    .max_connections(10_000)
    .bind((bind.as_str(), port))?
    .run()
    .await
}
