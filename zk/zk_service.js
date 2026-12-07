// JSON-lines service so Python can drive the ZK prototype (python/hbhc/zk.py).
// Request:  {"id": n, "cmd": "...", ...}   Response: {"id": n, "ok": true, "result": ...}
"use strict";
const fs = require("fs");
const readline = require("readline");
const snarkjs = require("snarkjs");
const z = require("./hbhc_zk");

const trees = new Map();   // handle -> {root, links, leaf}
let next = 1;

const S = (x) => String(x);
const pubKey = (a) => ({ Sx: S(a.Sx), Sy: S(a.Sy) });

const cmds = {
    // Build root -> ... -> leaf. scopes[d] is level d's scope mask; hb_epochs[d] its heartbeat epoch.
    async tree({ depth, scopes, expires, hb_epochs }) {
        const root = z.newAgent("root");
        const links = [];
        let parent = root;
        const agents = [];
        for (let d = 0; d < depth; d++) {
            const a = z.newAgent(d === depth - 1 ? "leaf" : `coord-${d}`);
            const cred = z.issue(parent, a, scopes[d], expires[d]);
            links.push({ cred, hb: z.heartbeat(parent, cred, hb_epochs[d]) });
            agents.push(a);
            parent = a;
        }
        const h = next++;
        trees.set(h, { root, links, leaf: agents[depth - 1], agents });
        return { handle: h, root: pubKey(root) };
    },
    // The parent of level d issues a new heartbeat (or stops: just don't call this).
    async heartbeat({ handle, level, epoch }) {
        const t = trees.get(handle);
        const parent = level === 0 ? t.root : t.agents[level - 1];
        t.links[level].hb = z.heartbeat(parent, t.links[level].cred, epoch);
        return true;
    },
    // audience (optional): the verifier the agent is talking to (Fix 9 in ZK form).
    async prove({ handle, now_epoch, action_mask, challenge, audience = null }) {
        const t = trees.get(handle);
        try {
            return await z.prove(t.root, t.links, t.leaf, now_epoch, action_mask, BigInt(challenge), audience);
        } catch (e) {
            return null;   // the chain does not satisfy the statement: no proof exists
        }
    },
    // The public challenge for (challenge, audience): what a verifier expects to see.
    async bind({ challenge, audience }) {
        return String(z.bindChallenge(BigInt(challenge), audience));
    },
    // Pure Groth16 check; the caller has already checked root, epoch, action, challenge.
    async verify({ depth, proof, public_signals }) {
        const vkey = JSON.parse(fs.readFileSync(z.artifacts(depth).vkey));
        return snarkjs.groth16.verify(vkey, public_signals, proof);
    },
};

(async () => {
    await z.init();
    const rl = readline.createInterface({ input: process.stdin });
    for await (const line of rl) {
        if (!line.trim()) continue;
        const req = JSON.parse(line);
        try {
            const result = await cmds[req.cmd](req);
            process.stdout.write(JSON.stringify({ id: req.id, ok: true, result }) + "\n");
        } catch (e) {
            process.stdout.write(JSON.stringify({ id: req.id, ok: false, error: String(e) }) + "\n");
        }
    }
    process.exit(0);
})();
