#!/usr/bin/env python3
"""Generate the ProVerif models of HBHC, one per protocol variant.

  python formal/gen_models.py        -> formal/models/<variant>.pv

One template, switched by the same features as hbhc.Params, so each row of
the results table differs from its neighbour in exactly the switch named.

What is modelled (Dolev-Yao attacker who controls the network)
  * an honest root R (pinned, never compromised), which spawns any number of
    middle agents M; each M spawns any number of leaves L (depth 2);
  * parents heartbeat children for attacker-chosen epochs;
  * any M or L can be compromised at any time (its secret key is leaked);
  * any number of verifiers, each issuing fresh single-use challenges;
  * a "registry" of heartbeat keys by agent ID, as the paper's trust
    establishment (D10). In the "agents register" setting, any compromised
    agent can add entries, which is what spawn() does in the implementation.

What is abstracted
  * signatures are perfect (EUF-CMA); hashes are one-way free functions;
  * time is not modelled: epochs are opaque values. The timing theorem follows
    from property A1/A2 plus the verifier's freshness check (docs/HBHC_V2.md);
  * explicit-revocation sentinels, clocks, hash chains (Fix 3), threshold
    roots (Fix 5) and ZK proofs (Fix 7) are out of scope of this model.

Properties (all are correspondence queries on the verifier's Accept event)
  A1 root-anchored liveness: an accepted chain under top-level agent m at
     epoch e1 implies the root heartbeated m for e1. Revoking m (no more
     heartbeats) therefore kills everything below m within the bound.
  A2 parent-authorised liveness: the leaf's heartbeat for epoch e2 was sent
     by the middle agent whose credential is in the chain (unless that agent
     is compromised). Selective revocation by M is enforced.
  A3 credential origin: the leaf's credential was issued by that middle agent.
  A4 audience binding: an honest leaf made this proof for this verifier,
     this challenge and this action.
  A5 non-repudiation: an honest leaf's key signed this challenge and action,
     even if its parent is compromised (no key escrow).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, replace

HERE = os.path.dirname(os.path.abspath(__file__))


@dataclass(frozen=True)
class Variant:
    name: str
    label: str
    per_child: bool = False   # Fix 2
    signed: bool = False      # Fix 1
    action: bool = False      # Fix 6
    registry: str = "operator"  # operator | agents | pin_root | anchored (Fix 8)
    audience: bool = False    # Fix 9
    self_keys: bool = False   # Fix 10


PAPER = Variant("v00_paper", "Paper, operator-only registry")
FIXES = replace(PAPER, per_child=True, signed=True, action=True)
V2 = replace(FIXES, registry="anchored", audience=True, self_keys=True)

VARIANTS = [
    PAPER,
    replace(PAPER, name="v01_paper_agents_register", label="Paper, agents register (as implemented)"),
    replace(FIXES, name="v02_fixes", label="Fixes 1, 2, 6, operator-only registry"),
    replace(FIXES, name="v03_fixes_agents_register", registry="agents",
            label="Fixes 1, 2, 6, agents register (as implemented)"),
    replace(FIXES, name="v04_pin_root", registry="pin_root", label="... + root key pinned"),
    replace(FIXES, name="v05_anchored", registry="anchored", label="... + Fix 8 anchored trust"),
    replace(FIXES, name="v06_audience", registry="anchored", audience=True,
            label="... + Fix 9 audience binding"),
    replace(V2, name="v07_v2", label="... + Fix 10 self-generated keys = HBHC-v2"),
    replace(V2, name="v08_v2_minus_fix8", registry="agents", label="HBHC-v2 without Fix 8"),
    replace(V2, name="v09_v2_minus_fix9", audience=False, label="HBHC-v2 without Fix 9"),
    replace(V2, name="v10_v2_minus_fix10", self_keys=False, label="HBHC-v2 without Fix 10"),
    replace(V2, name="v11_v2_minus_fix2", per_child=False, label="HBHC-v2 without Fix 2"),
    replace(V2, name="v12_v2_minus_fix6", action=False, label="HBHC-v2 without Fix 6"),
]

# What we expect ProVerif to report (True = property holds). run.py flags any
# difference, so this table is also a regression test of the reasoning.
EXPECTED = {
    "v00_paper":                 (False, False, False, False, False),
    "v01_paper_agents_register": (False, False, False, False, False),
    "v02_fixes":                 (True,  True,  True,  False, False),
    "v03_fixes_agents_register": (False, False, False, False, False),
    "v04_pin_root":              (True,  False, False, False, False),
    "v05_anchored":              (True,  True,  True,  False, False),
    "v06_audience":              (True,  True,  True,  True,  False),
    "v07_v2":                    (True,  True,  True,  True,  True),
    "v08_v2_minus_fix8":         (False, False, False, True,  True),
    "v09_v2_minus_fix9":         (True,  True,  True,  False, True),
    "v10_v2_minus_fix10":        (True,  True,  True,  True,  False),
    "v11_v2_minus_fix2":         (False, False, True,  True,  True),
    "v12_v2_minus_fix6":         (True,  True,  True,  False, False),
}
PROPERTIES = ["A1 root-anchored liveness", "A2 parent-authorised liveness",
              "A3 credential origin", "A4 audience binding", "A5 non-repudiation"]


def model(v: Variant) -> str:
    hb = (lambda k, who, e: f"hbmsgc({k}, {who}, {e})") if v.per_child else \
         (lambda k, who, e: f"hbmsg({k}, {e})")
    hpk_field = (lambda x: x) if v.registry == "anchored" else (lambda x: "nohpk")
    act = (lambda a: a) if v.action else (lambda a: "noact")
    aud = (lambda a: a) if v.audience else (lambda a: "noaud")
    keygen = (lambda var, parent, name: f"new {var}: skey;") if v.self_keys else \
             (lambda var, parent, name: f"let {var} = derive({parent}, {name}) in")
    sign_cred = (lambda msg, k: f"sign({msg}, {k})") if v.signed else (lambda msg, k: "nosig")
    check_cred = (lambda sig, msg, k: f"if verify({sig}, {msg}, {k}) = true then") if v.signed \
        else (lambda sig, msg, k: "")
    register = v.registry in ("operator", "agents", "pin_root")

    if v.registry in ("operator", "agents"):
        root_key = "get roots(=rid) in get registry(=rid, rk) in"
    else:
        root_key = "let rk = rhpk in"
    mid_key = "let mk = mhpk in" if v.registry == "anchored" else "get registry(=m, mk) in"

    feats = [f"Fix 2 per-child heartbeats: {v.per_child}", f"Fix 1 signed credentials: {v.signed}",
             f"Fix 6 action binding: {v.action}", f"trust: {v.registry}",
             f"Fix 9 audience binding: {v.audience}", f"Fix 10 self-generated keys: {v.self_keys}"]
    return f"""(* HBHC symbolic model -- variant {v.name}: {v.label}
   Generated by formal/gen_models.py; edit the generator, not this file.
   {chr(10).join('   ' + f for f in feats).strip()} *)

free c: channel.

type skey. type pkey. type id. type epoch. type nonce. type vid. type act.

fun pk(skey): pkey.
fun hbkey(skey): skey.                 (* heartbeat key from identity key *)
fun derive(skey, id): skey.            (* paper: child key = HDDerive(parent key, child id) *)
fun sign(bitstring, skey): bitstring.
reduc forall m: bitstring, k: skey; verify(sign(m, k), m, pk(k)) = true.

fun hbmsg(pkey, epoch): bitstring.        (* paper commitment H(hpk || e) *)
fun hbmsgc(pkey, id, epoch): bitstring.   (* Fix 2: H(hpk || H(id) || e) *)
fun bind(pkey, id): bitstring.            (* hb_binding = H(hpk_parent || id) *)
fun credmsg(id, pkey, bitstring, pkey): bitstring.             (* signed credential *)
fun proofmsg(nonce, epoch, bitstring, act, vid): bitstring.    (* c || e || sig_h [|| act] [|| aud] *)

free rid: id.                          (* the root's ID, public *)
const nohpk: pkey.  const nosig: bitstring.  const noact: act.  const noaud: vid.

table registry(id, pkey).              (* heartbeat key by agent ID (paper D10) *)
table roots(id).

event RootHB(id, epoch).
event HB(pkey, id, epoch).
event Issue(pkey, id, pkey).
event CorruptMid(pkey).
event CorruptLeaf(pkey).
event LeafKey(pkey).
event Prove(pkey, vid, nonce, act).
event ProveAny(pkey, nonce, act).
event Accept(vid, id, pkey, epoch, id, pkey, epoch, nonce, act).

(* A1 *) query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) ==> event(RootHB(m, e1)).
(* A2 *) query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) ==> event(HB(mpk, l, e2)) || event(CorruptMid(mpk)).
(* A3 *) query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) ==> event(Issue(mpk, l, lpk)) || event(CorruptMid(mpk)).
(* A4 *) query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) && event(LeafKey(lpk)) ==>
    event(Prove(lpk, v, ch, a)) || event(CorruptLeaf(lpk)) || event(CorruptMid(mpk)).
(* A5 *) query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) && event(LeafKey(lpk)) ==>
    event(ProveAny(lpk, ch, a)) || event(CorruptLeaf(lpk)).

(* Sanity: "Accept with an honest leaf key never happens" must be FALSE, i.e.
   the honest protocol runs to completion. Otherwise A1-A5 would hold vacuously. *)
query v: vid, m: id, mpk: pkey, e1: epoch, l: id, lpk: pkey, e2: epoch, ch: nonce, a: act;
  event(Accept(v, m, mpk, e1, l, lpk, e2, ch, a)) && event(LeafKey(lpk)).

(* An honest leaf: answers challenges for the audience it is talking to. *)
let Leaf(lsk: skey, lpk: pkey) =
  ! in(c, (au: vid, ch: nonce, a: act, e2: epoch, hb2: bitstring));
    event Prove(lpk, au, ch, a);
    event ProveAny(lpk, ch, a);
    out(c, sign(proofmsg(ch, e2, hb2, {act('a')}, {aud('au')}), lsk)).

(* A middle agent: spawns leaves, heartbeats them, may be compromised. *)
let Mid(msk: skey, mpk: pkey, mhsk: skey, mhpk: pkey) =
    (in(c, x: bitstring); event CorruptMid(mpk); out(c, msk))
  | (! new l: id; out(c, l);
       {keygen('lsk', 'msk', 'l')}
       let lpk = pk(lsk) in
       let lhpk = pk(hbkey(lsk)) in
       let lbind = bind(mhpk, l) in
       event Issue(mpk, l, lpk);
       event LeafKey(lpk);
       out(c, (l, lpk, lhpk, lbind, {sign_cred(f"credmsg(l, lpk, lbind, {hpk_field('lhpk')})", 'mhsk')}));
       (  (! in(c, e: epoch); event HB(mpk, l, e); out(c, sign({hb('mhpk', 'l', 'e')}, mhsk)))
        | (in(c, y: bitstring); event CorruptLeaf(lpk); out(c, lsk))
        | Leaf(lsk, lpk) )).

(* The honest root: spawns middle agents with fresh names and heartbeats them. *)
let Root(rsk: skey) =
  let rhsk = hbkey(rsk) in
  let rhpk = pk(rhsk) in
  ! new m: id; out(c, m);
    {keygen('msk', 'rsk', 'm')}
    let mpk = pk(msk) in
    let mhsk = hbkey(msk) in
    let mhpk = pk(mhsk) in
    let mbind = bind(rhpk, m) in
    {"insert registry(m, mhpk);" if register else ""}
    out(c, (m, mpk, mhpk, mbind, {sign_cred(f"credmsg(m, mpk, mbind, {hpk_field('mhpk')})", 'rhsk')}));
    (  (! in(c, e: epoch); event RootHB(m, e); out(c, sign({hb('rhpk', 'm', 'e')}, rhsk)))
     | Mid(msk, mpk, mhsk, mhpk) ).

(* A verifier: one fresh challenge per session, then the full chain check. *)
let Verifier(rhpk: pkey) =
  ! in(c, v: vid); new ch: nonce; out(c, ch);
    in(c, (m: id, mpk: pkey, mhpk: pkey, mbind: bitstring, mcsig: bitstring, e1: epoch, hb1: bitstring,
           l: id, lpk: pkey, lhpk: pkey, lbind: bitstring, lcsig: bitstring, e2: epoch, hb2: bitstring,
           a: act, au: vid, lsig: bitstring));
    (* link 1: root -> m *)
    {root_key}
    if verify(hb1, {hb('rk', 'm', 'e1')}, rk) = true then
    if mbind = bind(rk, m) then
    {check_cred('mcsig', f"credmsg(m, mpk, mbind, {hpk_field('mhpk')})", 'rk')}
    (* link 2: m -> l *)
    {mid_key}
    if verify(hb2, {hb('mk', 'l', 'e2')}, mk) = true then
    if lbind = bind(mk, l) then
    {check_cred('lcsig', f"credmsg(l, lpk, lbind, {hpk_field('lhpk')})", 'mk')}
    {"if au = v then" if v.audience else ""}
    if verify(lsig, proofmsg(ch, e2, hb2, {act('a')}, {aud('v')}), lpk) = true then
    event Accept(v, m, mpk, e1, l, lpk, e2, ch, a).

{"(* Any compromised agent can add registry entries, as spawn() does. *)" if v.registry in ("agents", "pin_root") else ""}
{"let OpenRegistry = ! in(c, (x: id, k: pkey)); insert registry(x, k)." if v.registry in ("agents", "pin_root") else ""}

process
  new rsk: skey;
  let rhpk = pk(hbkey(rsk)) in
  out(c, rhpk);
  insert roots(rid);
  {"insert registry(rid, rhpk);" if register else ""}
  ( Root(rsk) | Verifier(rhpk){" | OpenRegistry" if v.registry in ("agents", "pin_root") else ""} )
"""


def main() -> None:
    out = os.path.join(HERE, "models")
    os.makedirs(out, exist_ok=True)
    for v in VARIANTS:
        with open(os.path.join(out, f"{v.name}.pv"), "w") as f:
            f.write(model(v))
    print(f"wrote {len(VARIANTS)} models to {out}")


if __name__ == "__main__":
    main()
