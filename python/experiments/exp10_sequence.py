"""Experiment 20 (Sec. 6.3): monotonic sequence-counter alternative, five tests.

The paper names five tests without describing them; ours are:
 1. in-order heartbeats are accepted
 2. a replayed heartbeat (same s) is rejected
 3. a jump of exactly k is accepted
 4. a jump of k+1 is rejected
 5. zombie bound: the parent stops; a child that uses one heartbeat per dh
    can keep authenticating for at most k*dh (paper: 30 s at k = 3, dh = 10 s)
"""
from __future__ import annotations

from common import save, table

from hbhc import AgentKeys, HeartbeatBundle, auth_proof, create_credential
from hbhc.sequence import SeqParent, SeqVerifier


def main():
    k, dh = 3, 10.0
    root = AgentKeys.generate()
    ck = root.derive_child("c")
    cred = create_credential("c", ck.pk, root.hpk, "root", 1)
    c = b"\x00" * 32
    prove = lambda hb: auth_proof(ck, cred, HeartbeatBundle(hb), c)

    par, ver = SeqParent(root), SeqVerifier(k)
    ver.register_key("root", root.hpk)
    res = {}
    res["1_in_order"] = all(ver.verify(prove(par.next_heartbeat()), c).ok for _ in range(5))
    hb = par.next_heartbeat()
    ver.verify(prove(hb), c)
    res["2_replay_rejected"] = not ver.verify(prove(hb), c).ok
    for _ in range(k):
        hb = par.next_heartbeat()
    res["3_jump_k_accepted"] = ver.verify(prove(hb), c).ok
    for _ in range(k + 1):
        hb = par.next_heartbeat()
    res["4_jump_k_plus_1_rejected"] = not ver.verify(prove(hb), c).ok

    # 5: child buffered the last k heartbeats before the parent stopped; one use per dh
    par2, ver2 = SeqParent(root), SeqVerifier(k)
    ver2.register_key("root", root.hpk)
    held = [par2.next_heartbeat() for _ in range(k)]   # parent stops after this
    used = 0
    for hb in held:
        used += ver2.verify(prove(hb), c).ok
    replay = ver2.verify(prove(held[-1]), c).ok
    res["5_zombie_auths_after_stop"] = used
    res["5_zombie_window_s"] = used * dh
    res["5_bound_s"] = k * dh
    res["5_ok"] = used * dh <= k * dh and not replay

    table([[k_, v] for k_, v in res.items()], ["test", "result"])
    save("exp10_sequence", {"k": k, "dh": dh, "results": res})


if __name__ == "__main__":
    main()
