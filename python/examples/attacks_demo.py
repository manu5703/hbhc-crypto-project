"""Before/after attack demos for the HBHC improvements.

  python examples/attacks_demo.py

Each attack runs twice on simulated time: once with the paper's protocol
(all switches off), once with the matching fix switched on.
"""
import os
import sys
import time
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hbhc import Agent, AgentKeys, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock
from hbhc.credential import Credential, hb_binding
from hbhc.hashchain import WIRE_LEN, HashChain, verify_chain_value, verify_from_cache
from hbhc.heartbeat import HEARTBEAT_LEN, heartbeat_for_epoch, verify_heartbeat_sig
from hbhc.primitives import load_vk, sign_msg
from hbhc.proof import AuthProof, auth_proof, proof_data

BASE = Params(dh=2.0, w_max=6.0)   # zombie bound 8 s


def verdict(r):
    return "ACCEPTED" if r.ok else f"DENIED ({r.reason.value})"


def world(params, clock_offset=None):
    s = SimScheduler()
    net = Network(s)
    off = clock_offset if clock_offset is not None else [0.0]
    v = Verifier(params, FuncClock(lambda: s.now() + off[0]))
    root = Agent.root("root", params, s, net, [v])
    return s, v, root


def forge_proof(v, cred, keys, bundle, action=None):
    """Build a proof by hand from a captured heartbeat bundle."""
    c = v.issue_challenge()
    sig = sign_msg(keys.sk_obj, proof_data(c, bundle.hb.epoch, bundle.hb.sig, action))
    p = AuthProof(cred=cred, epoch=bundle.hb.epoch, hb_sig=bundle.hb.sig, child_sig=sig,
                  ancestors=bundle.ancestors, action=action)
    return v.verify(p, c, action)


def header(n, title, purpose):
    print("=" * 78)
    print(f"ATTACK {n}: {title}")
    print(f"Purpose of the fix: {purpose}")
    print("=" * 78)


# ---------------------------------------------------------------------------
def attack1(params):
    """An outsider who has only seen a heartbeat mints their own agent."""
    s, v, root = world(params)
    coord = root.spawn("coordinator")
    worker = coord.spawn("worker-1")
    s.run_until(3.0)
    captured = worker.current_bundle(s.now())           # sniffed off the network
    mallory = AgentKeys.generate()                      # Mallory's own keys
    fake = Credential(id="mallory", pk=mallory.pk,
                      hb_binding=hb_binding(coord.keys.hpk, "mallory"),
                      parent_id="coordinator", depth=2)
    print(f"  honest worker-1 authenticates:          {verdict(worker.authenticate(v))}")
    print(f"  Mallory's invented credential:          {verdict(forge_proof(v, fake, mallory, captured))}")
    # Try copying worker-1's parent signature onto her credential.
    stolen = replace(fake, parent_sig=worker.cred.parent_sig)
    if params.signed_creds:
        print(f"  ...with worker-1's parent_sig copied:   {verdict(forge_proof(v, stolen, mallory, captured))}")


def attack2(params):
    """A child cut off by its parent borrows a sibling's heartbeat."""
    s, v, root = world(params)
    coord = root.spawn("coordinator")
    w1, w2 = coord.spawn("worker-1"), coord.spawn("worker-2")
    s.run_until(3.0)
    coord.revoke_child("worker-2")
    print(f"  t=3   coordinator withholds heartbeats from worker-2")
    s.run_until(20.0)                                   # far past the 8 s bound
    print(f"  t=20  worker-2 with its own (old) heartbeat:  {verdict(w2.authenticate(v))}")
    sibling = w1.current_bundle(s.now())                # worker-1 shares, or it is sniffed
    print(f"  t=20  worker-2 using worker-1's heartbeat:    {verdict(forge_proof(v, w2.cred, w2.keys, sibling))}")
    print(f"  t=20  worker-1 (still authorised):            {verdict(w1.authenticate(v))}")


def attack3(params):
    """A compromised child ignores an explicit revocation (sentinel)."""
    s, v, root = world(params)
    coord = root.spawn("coordinator")
    worker = coord.spawn("worker-1")
    s.run_until(20.5)
    saved = worker.current_bundle(s.now())              # attacker keeps a copy
    coord.revoke_explicit()                             # signed sentinel sent at t=20.5
    s.run_until(20.6)
    print(f"  t=20.5 coordinator sends a signed revocation sentinel")
    t = 20.6
    denied = None
    while t <= 32.0:
        s.run_until(t)
        r = forge_proof(v, worker.cred, worker.keys, saved)
        if t in (20.6, 22.0, 24.0, 26.0) or (not r.ok and denied is None):
            print(f"  t={t:<5} worker-1 replays its saved heartbeat:   {verdict(r)}")
        if not r.ok and denied is None:
            denied = t
            break
        t = round(t + 0.1, 1)
    print(f"  -> denied {denied - 20.5:.1f} s after the sentinel")


def attack4(params):
    """After revocation, the attacker winds the verifier's clock back."""
    off = [0.0]
    s, v, root = world(params, off)
    coord = root.spawn("coordinator")
    worker = coord.spawn("worker-1")
    s.run_until(20.0)
    saved = worker.current_bundle(s.now())
    coord.revoke()
    print(f"  t=20  coordinator revoked (implicit)")
    s.run_until(40.0)
    print(f"  t=40  worker-1 replays saved heartbeat:              {verdict(forge_proof(v, worker.cred, worker.keys, saved))}")
    off[0] = -19.0                                      # e.g. spoofed NTP reply
    print(f"  t=40  verifier clock pushed back 19 s (reads t=21)")
    print(f"  t=40  worker-1 replays saved heartbeat again:        {verdict(forge_proof(v, worker.cred, worker.keys, saved))}")


def attack5(params):
    """A worker takes an action it was never given; a parent over-grants."""
    s, v, root = world(params)
    coord = root.spawn("coordinator", scope=("read:files", "send:email"))
    worker = coord.spawn("worker-1", scope=("read:files",))
    rogue = coord.spawn("worker-2", scope=("read:files", "delete:database"))
    s.run_until(3.0)
    print(f"  worker-1 (scope read:files) does read:files:         {verdict(worker.authenticate(v, 'read:files'))}")
    print(f"  worker-1 (scope read:files) does send:email:         {verdict(worker.authenticate(v, 'send:email'))}")
    print(f"  worker-2 granted delete:database, which coordinator")
    print(f"    never had, does delete:database:                   {verdict(rogue.authenticate(v, 'delete:database'))}")


def attack6():
    """Fix 3 is about cost and expiry, not a new attack; measure it."""
    keys, child = AgentKeys.generate(), "worker-1"
    epoch = 1000
    hb = heartbeat_for_epoch(keys, epoch)
    vk = load_vk(keys.hpk)
    T, i = 360, 5                                       # 1 hour of 10 s epochs
    chain = HashChain.new(child, T)
    x_prev, x = chain.value_at(i - 1), chain.value_at(i)

    def bench(fn, n=2000):
        t0 = time.perf_counter()
        for _ in range(n):
            fn()
        return (time.perf_counter() - t0) / n * 1e6

    ecdsa_us = bench(lambda: verify_heartbeat_sig(vk, keys.hpk, epoch, hb.sig), 500)
    cached_us = bench(lambda: verify_from_cache(x_prev, i - 1, child, i, x))
    cold_us = bench(lambda: verify_chain_value(chain.anchor, child, i, x, T))
    print(f"  heartbeat on the wire:      ECDSA {HEARTBEAT_LEN} B   ->  hash chain {WIRE_LEN} B")
    print(f"  verify one heartbeat:       ECDSA {ecdsa_us:7.1f} us ->  hash chain {cached_us:5.1f} us (cached),"
          f" {cold_us:5.1f} us (cold, {i} hashes)")
    print(f"  speed-up (cached):          {ecdsa_us / cached_us:.0f}x")
    # Revocation: parent stops after releasing x_i. Holding x_1..x_i does not help.
    guess = os.urandom(32)
    print(f"  after revocation at i={i}: attacker's x_{i+1} guess verifies? "
          f"{verify_chain_value(chain.anchor, child, i + 1, guess, T)}")
    print(f"  replaying x_{i} as x_{i+1} verifies?                 "
          f"{verify_chain_value(chain.anchor, child, i + 1, x, T)}")
    print(f"  value for epoch T+1={T + 1} (past expiry) verifies?    "
          f"{verify_chain_value(chain.anchor, child, T + 1, x, T)}")


def attack4b(trusted):
    """The attacker spoofs the verifier's time source (no earlier reading to compare)."""
    from hbhc.primitives import sign_msg
    from hbhc.trusted_time import (AuthenticatedClock, TimeResponse, TimeServer, TimeSource,
                                   _signed_bytes)
    s = SimScheduler()
    net = Network(s)
    spoof = [False]
    servers = [TimeServer(f"time-{i}", s.now) for i in range(3)]
    mallory = AgentKeys.generate()

    def ask_first(nonce):                       # path to time-0, which Mallory intercepts
        if spoof[0]:
            mid = s.now() - 19
            return TimeResponse(mid, 0.01, sign_msg(mallory.sk_obj, _signed_bytes(nonce, mid, 0.01)))
        return servers[0].respond(nonce)
    if trusted:
        clock = AuthenticatedClock([TimeSource(ask_first, servers[0].pk)] +
                                   [TimeSource(x.respond, x.pk) for x in servers[1:]], s.now)
        clock.sync()
    else:                                       # plain clock that believes time-0 (e.g. NTP)
        clock = FuncClock(lambda: s.now() - 19 if spoof[0] else s.now())
    v = Verifier(BASE, clock)
    root = Agent.root("root", BASE, s, net, [v])
    coord = root.spawn("coordinator")
    worker = coord.spawn("worker-1")
    s.run_until(20.0)
    saved = worker.current_bundle(s.now())
    coord.revoke()
    s.run_until(40.0)
    print(f"  t=40  coordinator revoked at t=20; a fresh verifier (no history) starts now")
    spoof[0] = True
    if trusted:
        clock.sync()
        print(f"  t=40  Mallory answers for time-0 with t=21, signed with her own key")
        print(f"        verifier's clock reads t={clock.now():.0f}, rejected replies: {clock.rejected}")
    else:
        print(f"  t=40  Mallory answers the clock's time query with t=21")
        print(f"        verifier's clock reads t={clock.now():.0f}")
    print(f"  t=40  worker-1 replays saved heartbeat:              {verdict(forge_proof(v, worker.cred, worker.keys, saved))}")


def attack6b(params):
    """Fix 3 wired in: bandwidth, forged chain values, and built-in expiry."""
    import os
    s, v, root = world(params)
    coord = root.spawn("coordinator")
    worker = coord.spawn("worker-1")
    s.run_until(10.0)
    b = worker.current_bundle(s.now())
    print(f"  heartbeat type on the wire: {type(b.hb).__name__}, {len(b.hb.encode())} B")
    print(f"  worker-1 authenticates:                              {verdict(worker.authenticate(v))}")
    c = v.issue_challenge()
    fake = replace(b, hb=replace(b.hb, sig=os.urandom(32)))
    p = auth_proof(worker.keys, worker.cred, fake, c)
    print(f"  Mallory invents the next heartbeat value:            {verdict(v.verify(p, c))}")
    n = 200
    t0 = time.perf_counter()
    for _ in range(n):
        cc = v.issue_challenge()
        v.verify(worker.make_proof(cc), cc)
    print(f"  prove + verify, depth 2 (warm caches):            {(time.perf_counter() - t0) / n * 1e3:6.2f} ms")


def attack7(threshold):
    """The root's signing key is stolen; the thief mints a backdoor agent."""
    import dataclasses
    from hbhc.credential import cred_digest, create_credential
    from hbhc.primitives import sign_digest
    from hbhc.threshold import Operator, ThresholdRootSigner
    p = replace(BASE, signed_creds=True)
    s = SimScheduler()
    v = Verifier(p, FuncClock(s.now))
    if threshold:
        root = Agent.threshold_root("root", 2, 3, p, s, Network(s), [v])
        op = root.keys.signer.operators[0]
        stolen = ThresholdRootSigner(1, [Operator(op.index, op.share)],
                                     root.keys.signer.group_pk,
                                     root.keys.signer.verification_shares)
        print("  root key split 2-of-3 among three operators; Mallory steals operator 1's share")
    else:
        root = Agent.root("root", p, s, Network(s), [v])
        stolen = root.keys.hsk_obj
        print("  root key on one server; Mallory steals it")
    legit = root.spawn("coordinator")
    s.run_until(3.0)
    mallory = AgentKeys.generate()
    cred = create_credential("backdoor", mallory.pk, root.keys.hpk, "root", 1)
    cred = dataclasses.replace(cred, parent_sig=sign_digest(stolen, cred_digest(cred)))
    bundle = legit.current_bundle(s.now())
    c = v.issue_challenge()
    r = v.verify(auth_proof(mallory, cred, bundle, c), c)
    print(f"  Mallory signs a 'backdoor' agent as root:            {verdict(r)}")
    print(f"  honest coordinator still works:                      {verdict(legit.authenticate(v))}")


# --- HBHC-v2: attacks that survive Fixes 1-7 ---------------------------------------
FIXES_1_TO_7 = replace(BASE, signed_creds=True, per_child_hb=True, replay_memory=True,
                       bind_action=True)
V2 = Params.v2(dh=BASE.dh, w_max=BASE.w_max)


def v2_world(params, *ids):
    s = SimScheduler()
    net = Network(s)
    vs = [Verifier(params, FuncClock(s.now), verifier_id=i) for i in ids]
    root = Agent.root("orchestrator", params, s, net, vs)
    return s, net, vs, root


def attack8(params):
    """A compromised worker names its child like the root and takes the root's place."""
    from hbhc import TrustConflict
    s, net, (v,), root = v2_world(params, "v")
    good = root.spawn("good", scope=("read",))
    w = root.spawn("w", scope=("read",))
    s.run_until(1.0)
    print(f"  honest agent 'good' authenticates:                   {verdict(good.authenticate(v, 'read'))}")
    fake = w.spawn("orchestrator", scope=("read",))
    print(f"  compromised w spawns a child named 'orchestrator'")
    s.run_until(2.0)
    print(f"  honest agent 'good' authenticates:                   {verdict(good.authenticate(v, 'read'))}")
    forged = Agent("orchestrator", fake.keys, params, s, net, verifiers=[v])
    backdoor = forged.spawn("backdoor", scope=("read", "delete"))
    root.revoke_child("w")
    w.revoke()
    print(f"  t=2   operator revokes w")
    s.run_until(122.0)
    print(f"  t=122 backdoor agent minted by w does 'delete':       {verdict(backdoor.authenticate(v, 'delete'))}")
    print(f"  keys the verifier must hold:                         {v.trusted_key_count()}")
    try:
        Agent.root("orchestrator", params, s, net, [v])
        print(f"  re-registering the root ID with a new key:           accepted")
    except TrustConflict:
        print(f"  re-registering the root ID with a new key:           refused (TrustConflict)")


def attack9(params):
    """A malicious service relays another verifier's challenge to the agent."""
    s, net, (bank, shop), root = v2_world(params, "bank", "evil-shop")
    w = root.spawn("w", scope=("pay",))
    s.run_until(1.0)
    c = bank.issue_challenge()
    print(f"  evil-shop fetches a challenge from the bank and gives it to w as its own")
    proof = w.make_proof(c, action="pay", audience="evil-shop")
    print(f"  bank checks the proof w made for evil-shop:          {verdict(bank.verify(proof, c, 'pay'))}")
    print(f"  w authenticating to the bank directly:               {verdict(w.authenticate(bank, 'pay'))}")


def attack10(params):
    """A compromised parent recomputes its child's private key and acts as the child."""
    s, net, (v,), root = v2_world(params, "v")
    coord = root.spawn("coord", scope=("read", "pay"))
    w = coord.spawn("w", scope=("read", "pay"))
    s.run_until(1.0)
    stolen = coord.keys.derive_child("w")
    c = v.issue_challenge()
    p = auth_proof(stolen, w.cred, w.current_bundle(s.now()), c, "pay",
                   v.verifier_id if params.bind_audience else None)
    print(f"  coord recomputes w's key and pays in w's name:        {verdict(v.verify(p, c, 'pay'))}")
    print(f"  w itself pays:                                       {verdict(w.authenticate(v, 'pay'))}")


def run(n, title, purpose, fn, fix_params, before=BASE, before_label="paper's protocol"):
    header(n, title, purpose)
    print(f"BEFORE ({before_label}):")
    fn(before)
    print("AFTER (fix on):")
    fn(fix_params)
    print()


def main():
    print(f"Delta_h={BASE.dh:g}s  W_max={BASE.w_max:g}s  zombie bound={BASE.zombie_bound():g}s\n")
    run(1, "Forged agent from a sniffed heartbeat  [Fix 1: signed credentials]",
        "only a real parent can create a child", attack1, replace(BASE, signed_creds=True))
    run(2, "Selective-revocation bypass  [Fix 2: per-child heartbeats]",
        "a heartbeat signed for one child is useless to any other", attack2,
        replace(BASE, per_child_hb=True))
    run(3, "Ignoring an explicit revocation  [Fix 4: verifier remembers sentinels]",
        "explicit revocation takes effect at once, even for a dishonest child", attack3,
        replace(BASE, replay_memory=True))
    run(4, "Clock rollback revives a revoked agent  [Fix 4: clock high-water mark]",
        "a verifier whose clock is wound back fails closed", attack4,
        replace(BASE, replay_memory=True))
    run("4b", "Spoofed time source  [Fix 4: authenticated time]",
        "the verifier only trusts signed time from a majority of pinned sources",
        attack4b, True, before=False, before_label="plain clock, paper's protocol")
    run(5, "Out-of-scope action and over-granting  [Fix 6 (+Fix 1): signed scopes]",
        "an agent can only do what it was granted, never more than its parent",
        attack5, replace(BASE, signed_creds=True, bind_action=True))
    run(6, "Root signing key stolen  [Fix 5: threshold root]",
        "no single stolen key or rogue operator can sign as the root", attack7, True,
        before=False, before_label="one root key, Fix 1 on")
    header(7, "Hash-chain heartbeats  [Fix 3]",
           "smaller, much cheaper heartbeats with built-in expiry")
    print("BEFORE (ECDSA heartbeats, Fix 1 on):")
    attack6b(replace(BASE, signed_creds=True))
    print("AFTER (hash-chain heartbeats):")
    attack6b(replace(BASE, signed_creds=True, hb_scheme="hashchain", chain_len=360))
    print("Micro-benchmark (Python):")
    attack6()
    print()
    print("#" * 78)
    print("HBHC-v2: attacks that still work with Fixes 1, 2, 4 and 6 all on")
    print("#" * 78)
    v2 = dict(before=FIXES_1_TO_7, before_label="Fixes 1, 2, 4, 6 on")
    run(8, "Agent-ID collision takes over the root  [Fix 8: anchored trust]",
        "verifiers trust only a pinned root key; every other key comes from a signed credential",
        attack8, V2, **v2)
    run(9, "Proof relayed to another verifier  [Fix 9: audience binding]",
        "a proof is only valid at the verifier the agent meant it for", attack9, V2, **v2)
    run(10, "Parent signs as its child  [Fix 10: self-generated keys]",
        "no ancestor holds a descendant's private key, so every action is attributable",
        attack10, V2, **v2)


if __name__ == "__main__":
    main()
