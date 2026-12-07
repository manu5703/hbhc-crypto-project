// Fix 7 demo, attack checks and benchmark.
//   node zk_demo.js            attacks + benchmark (depths 1-3)
//   node zk_demo.js --json out.json
"use strict";
const z = require("./hbhc_zk");
const snarkjs = require("snarkjs");

const READ = 0b001, PAY = 0b010, DELETE = 0b100;   // scope bits
const NOW = 1000;                                  // verifier's current epoch
const show = (label, r) => console.log(`  ${label.padEnd(58)} ${r}`);

// root -> coord -> ... -> leaf, with fresh heartbeats; returns everything needed.
function tree(depth, opts = {}) {
    const root = z.newAgent("root");
    const agents = [];
    const links = [];
    let parent = root;
    for (let d = 0; d < depth; d++) {
        const a = z.newAgent(d === depth - 1 ? "leaf" : `coord-${d}`);
        const scope = d === depth - 1 ? (opts.leafScope ?? READ) : READ | PAY;
        const cred = z.issue(parent, a, scope, opts.expires ?? NOW + 100);
        links.push({ cred, hb: z.heartbeat(parent, cred, opts.hbEpoch ?? NOW - 1) });
        agents.push(a);
        parent = a;
    }
    return { root, agents, links, leaf: agents[depth - 1] };
}

async function tryProve(t, links, leaf, action, now = NOW) {
    const v = new z.ZkVerifier(t.root.Sx, t.root.Sy, links.length);
    const c = v.issueChallenge();
    try {
        const { proof, publicSignals } = await z.prove(t.root, links, leaf, now, action, c);
        return (await v.verify(proof, publicSignals, NOW, action)).ok ? "ACCEPTED" : "DENIED (verifier)";
    } catch (e) {
        return "DENIED (no valid proof can be built)";
    }
}

async function attacks() {
    console.log("=".repeat(78));
    console.log("Fix 7: zero-knowledge chain proof (depth 2: root -> coordinator -> leaf)");
    console.log("=".repeat(78));
    const t = tree(2);
    show("honest leaf, action read", await tryProve(t, t.links, t.leaf, READ));

    // what the verifier sees
    const v = new z.ZkVerifier(t.root.Sx, t.root.Sy, 2);
    const c = v.issueChallenge();
    const { proof, publicSignals } = await z.prove(t.root, t.links, t.leaf, NOW, READ, c);
    console.log("  verifier sees only: " + z.PUB.join(", ") + " + a 256-byte proof");
    console.log("  hidden: coordinator and leaf names, keys, scopes, heartbeat epochs");
    show("verifier checks it", JSON.stringify(await v.verify(proof, publicSignals, NOW, READ)));
    show("same proof replayed", JSON.stringify(await v.verify(proof, publicSignals, NOW, READ)));
    const c2 = v.issueChallenge();
    const swapped = [...publicSignals];
    swapped[4] = String(c2);
    show("same proof with a new challenge swapped in", JSON.stringify(await v.verify(proof, swapped, NOW, READ)));
    const c3 = v.issueChallenge();
    const r3 = await z.prove(t.root, t.links, t.leaf, NOW, READ, c3);
    const relabeled = [...r3.publicSignals];
    relabeled[3] = String(PAY);
    show("valid read proof relabelled as pay", JSON.stringify(await v.verify(r3.proof, relabeled, NOW, PAY)));
    const c4 = v.issueChallenge();
    const oldLinks = [{ cred: t.links[0].cred, hb: z.heartbeat(t.root, t.links[0].cred, NOW - 3) },
                      { cred: t.links[1].cred, hb: z.heartbeat(t.agents[0], t.links[1].cred, NOW - 3) }];
    const r4 = await z.prove(t.root, oldLinks, t.leaf, NOW - 2, READ, c4);   // made 2 epochs ago
    show("proof made for an old epoch", JSON.stringify(await v.verify(r4.proof, r4.publicSignals, NOW, READ)));

    // a challenge issued in epoch NOW, verified after the clock moved to NOW + 1
    const c5 = v.issueChallenge(NOW);
    const r5 = await z.prove(t.root, t.links, t.leaf, NOW, READ, c5);
    show("proof crosses into the next epoch", JSON.stringify(await v.verify(r5.proof, r5.publicSignals, NOW + 1, READ)));

    // Fix 9 in ZK form: proofs name the verifier they are for
    const plain = new z.ZkVerifier(t.root.Sx, t.root.Sy, 2);
    const c6 = plain.issueChallenge(NOW);                        // a malicious shop relays this
    const r6 = await z.prove(t.root, t.links, t.leaf, NOW, READ, c6);
    show("relayed proof, no audience binding", JSON.stringify(await plain.verify(r6.proof, r6.publicSignals, NOW, READ)));
    const bank = new z.ZkVerifier(t.root.Sx, t.root.Sy, 2, "bank");
    const c7 = bank.issueChallenge(NOW);
    const r7 = await z.prove(t.root, t.links, t.leaf, NOW, READ, c7, "evil-shop");   // agent talks to the shop
    show("relayed proof, audience bound", JSON.stringify(await bank.verify(r7.proof, r7.publicSignals, NOW, READ)));

    // attacks that cannot even produce a proof
    const mallory = z.newAgent("mallory");
    const coord = t.agents[0];
    const forged = z.issue(mallory, mallory, READ, NOW + 100);       // signed by herself
    forged.parentSx = coord.Sx; forged.parentSy = coord.Sy;
    show("Mallory's self-signed credential (Fix 1)", await tryProve(t,
        [t.links[0], { cred: forged, hb: t.links[1].hb }], mallory, READ));

    const sib = z.newAgent("sibling");
    const sibCred = z.issue(coord, sib, READ, NOW + 100);
    const sibHb = z.heartbeat(coord, sibCred, NOW - 1);
    show("cut-off leaf uses its sibling's heartbeat (Fix 2)", await tryProve(t,
        [t.links[0], { cred: t.links[1].cred, hb: sibHb }], t.leaf, READ));

    const staleHb = z.heartbeat(coord, t.links[1].cred, NOW - 4);   // parent stopped 4 epochs ago
    show("parent stopped heartbeating (revoked)", await tryProve(t,
        [t.links[0], { cred: t.links[1].cred, hb: staleHb }], t.leaf, READ));

    show("leaf with scope read asks to pay (Fix 6)", await tryProve(t, t.links, t.leaf, PAY));

    const greedy = z.issue(coord, t.leaf, READ | DELETE, NOW + 100);
    show("coordinator grants delete, which it never had (Fix 6)", await tryProve(t,
        [t.links[0], { cred: greedy, hb: z.heartbeat(coord, greedy, NOW - 1) }], t.leaf, DELETE));

    const old = z.issue(coord, t.leaf, READ, NOW - 10);
    show("expired credential", await tryProve(t,
        [t.links[0], { cred: old, hb: z.heartbeat(coord, old, NOW - 1) }], t.leaf, READ));

    show("someone else proves with the leaf's chain (no leaf key)", await tryProve(t, t.links, mallory, READ));
    console.log();
}

async function bench(runs) {
    const rows = [];
    console.log("Benchmark (snarkjs Groth16, BN254, " + runs + " runs per depth)");
    console.log("| depth | constraints | prove ms | verify ms (after proving) | Groth16 verify ms (back to back) | proof bytes |");
    console.log("|---|---|---|---|---|---|");
    for (const depth of [1, 2, 3]) {
        const info = await snarkjs.r1cs.info(z.artifacts(depth).wasm.replace(/_js\/.*$/, ".r1cs"));
        const t = tree(depth);
        const v = new z.ZkVerifier(t.root.Sx, t.root.Sy, depth);
        const pt = [], vt = [];
        for (let i = 0; i < runs + 3; i++) {
            const c = v.issueChallenge();
            let s = performance.now();
            const { proof, publicSignals } = await z.prove(t.root, t.links, t.leaf, NOW, READ, c);
            const p = performance.now() - s;
            s = performance.now();
            const r = await v.verify(proof, publicSignals, NOW, READ);
            const q = performance.now() - s;
            if (!r.ok) throw new Error("honest proof rejected");
            if (i > 2) { pt.push(p); vt.push(q); }     // first 3 runs are warm-up
        }
        // Groth16 verification alone, back to back (no proving in between to trigger GC)
        const c = v.issueChallenge();
        const { proof, publicSignals } = await z.prove(t.root, t.links, t.leaf, NOW, READ, c);
        const vkey = v.vkey;
        const gt = [];
        for (let i = 0; i < 23; i++) {
            const s = performance.now();
            if (!(await snarkjs.groth16.verify(vkey, publicSignals, proof))) throw new Error("verify");
            if (i > 2) gt.push(performance.now() - s);
        }
        const mean = (a) => a.reduce((x, y) => x + y, 0) / a.length;
        const row = { depth, constraints: info.nConstraints, prove_ms: mean(pt), verify_ms: mean(vt),
                      groth16_verify_ms: mean(gt), proof_bytes: 256 };
        rows.push(row);
        console.log(`| ${depth} | ${row.constraints} | ${row.prove_ms.toFixed(0)} | ${row.verify_ms.toFixed(1)} | ${row.groth16_verify_ms.toFixed(1)} | 256 |`);
    }
    return rows;
}

(async () => {
    await z.init();
    await attacks();
    const runs = Number(process.argv.includes("--runs") ? process.argv[process.argv.indexOf("--runs") + 1] : 5);
    const rows = await bench(runs);
    const i = process.argv.indexOf("--json");
    if (i > 0) require("fs").writeFileSync(process.argv[i + 1], JSON.stringify({ experiment: "zk_fix7", runs, rows }, null, 2));
    process.exit(0);
})();
