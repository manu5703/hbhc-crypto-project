"""Numbers reported in the paper (arXiv 2605.20704v1), for side-by-side comparison.
Transcribed from the arXiv HTML; double-check against the PDF before quoting.
"""

TABLE4_LATENCY_MS = {  # op: (rust_mean, rust_p99, python_mean)
    "key_generation": (0.050, 0.113, 1.33),
    "child_derivation": (0.048, 0.076, 1.31),
    "heartbeat_generation": (0.052, 0.113, 0.70),
    "heartbeat_verification": (0.079, 0.218, 2.59),
    "credential_creation": (0.0003, 0.0004, 0.007),
    "proof_creation": (0.050, 0.060, 0.71),
    "full_verification": (0.156, 0.368, 5.41),
    "auth_flow_total": (0.261, 0.398, 6.82),
}

ZOMBIE_WINDOW = {  # dh: (measured_s, bound_s)
    2: (7.8, 8.0),
    10: (39.2, 40.0),
}

TABLE3_REVOCATION = [  # mechanism, connected, partitioned
    ("OAuth 2.0 (1 h tokens)", "0-3600 s", "3600 s"),
    ("Short-lived certs (5 min)", "0-300 s", "300 s"),
    ("W3C Bitstring Status List", "0-3600 s", "3600 s+"),
    ("HBHC (dh=10 s, Wmax=30 s)", "0-40 s", "0-40 s"),
]

PARTITION = {"accept_ages": [0, 1, 2, 3], "reject_age": 4, "revocation_s": 8}

EDGE_CASES = {
    "dh1_window_s": (4.68, 5.0),
    "three_level_grandchild_s": (8.16, 8.0),
    "fifty_children_all_denied_within_s": 9.04,
}

TABLE5_BANDWIDTH = {  # n: {dh: paper string}
    10: {2: "840 B/s", 10: "168 B/s", 30: "56 B/s"},
    50: {2: "4.1 KB/s", 10: "840 B/s", 30: "280 B/s"},
    100: {2: "8.2 KB/s", 10: "1.64 KB/s", 30: "560 B/s"},
    500: {2: "41 KB/s", 10: "8.2 KB/s", 30: "2.7 KB/s"},
    1000: {2: "82 KB/s", 10: "16.4 KB/s", 30: "5.5 KB/s"},
}

TABLE6_FPRR = {  # drop: (base %, buffer %, dual %, max consecutive drops); None = not reported
    0.00: (0.00, 0.00, None, 0),
    0.01: (0.01, None, 0.00, 1),
    0.05: (0.07, None, 0.00, 3),
    0.10: (0.15, 0.01, 0.01, 4),
    0.20: (0.39, None, 0.05, 6),
    0.30: (1.24, None, None, 6),
}
FPRR_WMAX10_AT_10PCT = 1.11

TABLE7_SKEW = {  # eps: (measured, bound, vs_oauth)
    0: (40, 40, "90x"), 5: (40, 45, "90x"), 10: (50, 50, "72x"),
    20: (60, 60, "60x"), 30: (70, 70, "51x"), 45: (80, 85, "45x"),
}

TABLE9_SCALABILITY = {  # n: (mean_ms, p99_ms, verif_per_s)  (Rust)
    10: (0.229, 0.328, 4374), 50: (0.211, 0.314, 4747), 100: (0.209, 0.332, 4774),
    500: (0.209, 0.290, 4786), 1000: (0.211, 0.255, 4742), 5000: (0.209, 0.283, 4784),
    10000: (0.208, 0.259, 4814),
}
PYTHON_VERIFY_MS = 5.4

GOSSIP_FPRR = {3: 10.84, 5: 0.0}  # fan-out: FPRR % at 10% per-hop loss

TABLE11_HTTP = {  # C: {impl: (mean_ms, p99_ms, rps)}
    1: {"python": (8.37, 10.28, 119), "rust": (0.36, 1, 2765)},
    10: {"python": (73.8, 116.0, 134), "rust": (0.62, 1, 16141)},
    100: {"python": (693.8, 917.6, 134), "rust": (5.18, 34, 19312)},
    500: {"rust": (28.9, 76, 17294)},
    1000: {"rust": (54.9, 87, 18214)},
}

TABLE12_WAN = [  # scenario, delay ms, loss %, C, mean, p99, rps
    ("baseline", 0, 0.0, 100, 7.6, 44, 13143),
    ("same-region", 1, 0.0, 100, 8.6, 20, 11565),
    ("cross-region", 50, 0.1, 100, 105, 133, 954),
    ("cross-continent", 150, 0.5, 100, 320, 681, 313),
    ("degraded", 200, 2.0, 100, 458, 1449, 218),
    ("cross-region", 50, 0.1, 500, 216, 1372, 2314),
    ("cross-continent", 150, 0.5, 500, 543, 1884, 921),
]

LLM = {
    "overhead": {"hbhc_ms": 19700, "baseline_ms": 19561, "pct": 0.71, "per_call_auth_ms": 6.5},
    "zombie": {"oauth_calls": 175, "oauth_s": 44.7, "hbhc_calls": 48, "hbhc_window_s": 11.9,
               "bound_s": 20},
    "injection": {"guardrail_calls": 20, "hbhc_success": 0, "hbhc_denied": 10},
    "cascade": {"agents": 49, "shape": [1, 3, 15, 30], "level_max_s": [16.0, 16.0, 15.4],
                "bound_s": 20},
    "theft": {"denied_at_s": 13.2, "claimed_reduction": "295x"},
}
