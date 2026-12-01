//! ab-style HTTP load generator: N POST requests, C concurrent.
//! Usage: hbhc-load --url http://127.0.0.1:8080/bench/auth -n 50000 -c 100
//!                  [--no-keepalive] [--timeout 30] [--json]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn flag(name: &str) -> bool {
    std::env::args().any(|x| x == name)
}

#[tokio::main]
async fn main() {
    let url = arg("--url").unwrap_or_else(|| "http://127.0.0.1:8080/bench/auth".into());
    let n: usize = arg("-n").and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let c: usize = arg("-c").and_then(|s| s.parse().ok()).unwrap_or(100);
    let timeout: u64 = arg("--timeout").and_then(|s| s.parse().ok()).unwrap_or(60);
    let keepalive = !flag("--no-keepalive");
    let mut b = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(timeout))
        .pool_max_idle_per_host(if keepalive { c } else { 0 });
    if !keepalive {
        b = b.http1_only();
    }
    let client = b.build().unwrap();
    let next = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..c {
        let (client, next, url) = (client.clone(), next.clone(), url.clone());
        tasks.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            let mut errors = 0usize;
            while next.fetch_add(1, Ordering::Relaxed) < n {
                let s = Instant::now();
                let mut req = client.post(&url);
                if !keepalive {
                    req = req.header("connection", "close");
                }
                let ok = match req.send().await {
                    Ok(r) => r.status().is_success() && r.bytes().await.map(|b| b.starts_with(b"{\"ok\":true")).unwrap_or(false),
                    Err(_) => false,
                };
                lat.push(s.elapsed().as_secs_f64() * 1000.0);
                errors += !ok as usize;
            }
            (lat, errors)
        }));
    }
    let mut lat = Vec::with_capacity(n);
    let mut errors = 0;
    for t in tasks {
        let (l, e) = t.await.unwrap();
        lat.extend(l);
        errors += e;
    }
    let wall = t0.elapsed().as_secs_f64();
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = lat.iter().sum::<f64>() / lat.len() as f64;
    let p = |q: f64| lat[((lat.len() - 1) as f64 * q).round() as usize];
    let out = serde_json::json!({"n": lat.len(), "c": c, "keepalive": keepalive, "mean_ms": mean,
        "p50_ms": p(0.5), "p99_ms": p(0.99), "max_ms": p(1.0), "rps": lat.len() as f64 / wall,
        "errors": errors, "wall_s": wall});
    if flag("--json") {
        println!("{out}");
    } else {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    }
}
