#!/usr/bin/env node
"use strict";
/**
 * EB-SSE benchmark (Epoch-Bounded Searchable Encryption) - v3
 *
 * Reproduces Table 2 (prototype run) and Table 3 (multi-scale comparison)
 * of the paper from ONE script. Everything reported is measured, nothing is hard-coded.
 *
 * Usage:  node eb_sse_benchmark.js [--scales 500,1000,2500,5000] [--epochs 12]
 *                                  [--runs 5] [--queries 500] [--seed 1337]
 *                                  [--tagHex 16] [--out eb_sse_results.json]
 */
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");

// ---------------------------------------------------------------- config
function parseArgs(argv) {
  const o = {};
  for (let i = 2; i < argv.length; i++) {
    if (!argv[i].startsWith("--")) continue;
    const k = argv[i].slice(2);
    const next = argv[i + 1];
    o[k] = next !== undefined && !next.startsWith("--") ? argv[++i] : "true";
  }
  return o;
}
const args = parseArgs(process.argv);
const CFG = {
  scales: (args.scales || "500,1000,2500,5000").split(",").map(Number),
  epochs: Number(args.epochs || 12),
  runs: Number(args.runs || 5),
  queries: Number(args.queries || 500),
  warmupQueries: 200,
  seed: Number(args.seed || 1337),
  tagHex: Number(args.tagHex || 16), // 16 hex chars = 64-bit truncated HMAC tag
  kwPerRecord: 3,
  protoRecords: 60,
  protoEpochs: 6,
  out: args.out || "eb_sse_results.json",
};

const DOMAIN = "eb-sse:v3";
const VOCAB = [
  "phq9_baseline", "gad7_baseline", "triage", "intake", "sertraline", "fluoxetine",
  "lithium", "dose_adjustment", "cbt_session", "dbt_session", "relapse_risk", "risk_screen",
  "sleep_disturbance", "anxiety", "depression", "psychosis_screen", "adherence", "side_effects",
  "crisis_plan", "family_session", "hospitalization", "discharge_plan", "followup", "labs",
];
const SENTENCES = [
  "Patient completed the PHQ-9 and GAD-7 self-assessment before admission.",
  "Mood remained low with intermittent sleep disturbance over the review period.",
  "Medication titration was discussed and adherence was reviewed with the patient.",
  "Structured psychotherapy session held; coping strategies were rehearsed.",
  "Relapse risk assessed as moderate; a crisis plan was updated and shared.",
  "Family session scheduled to support continuity of care after discharge.",
];

// ---------------------------------------------------------------- utils
const nowMs = () => Number(process.hrtime.bigint()) / 1e6;
const hmacRaw = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
const hmacHex = (key, data) => crypto.createHmac("sha256", key).update(data).digest("hex");
const round = (x, d = 3) => Number(x.toFixed(d));

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// sample standard deviation (n-1); 0 when n = 1
function meanSd(arr) {
  const n = arr.length;
  const mean = arr.reduce((a, b) => a + b, 0) / n;
  const sd = n > 1 ? Math.sqrt(arr.reduce((s, v) => s + (v - mean) ** 2, 0) / (n - 1)) : 0;
  return { mean: round(mean), sd: round(sd) };
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(buf) {
  let n = BigInt("0x" + buf.toString("hex"));
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of buf) { if (b === 0) s = "1" + s; else break; }
  return s;
}
// CIDv0-formatted identifier: base58(0x12 0x20 || sha256(ciphertext)).
// NOTE: a real `ipfs add` hashes the UnixFS DAG node, so the value differs, but the format/length (46 chars) is the same.
function cidV0(ct) {
  return base58(Buffer.concat([Buffer.from([0x12, 0x20]), crypto.createHash("sha256").update(ct).digest()]));
}

// ---------------------------------------------------------------- crypto
// K_ek = HMAC(K_master, epoch); two independent subkeys per epoch (no key reuse across primitives).
function makeKeyring(masterKey) {
  const cache = new Map();
  return (epoch) => {
    let k = cache.get(epoch);
    if (!k) {
      const kEp = hmacRaw(masterKey, `${DOMAIN}:epoch:${epoch}`);
      k = { enc: hmacRaw(kEp, `${DOMAIN}:enc`), idx: hmacRaw(kEp, `${DOMAIN}:idx`) };
      cache.set(epoch, k);
    }
    return k;
  };
}
const aadFor = (rec) => Buffer.from(`${DOMAIN}|${rec.pid}|${rec.epoch}|${rec.id}`, "utf8");

function encryptRecord(encKey, rec, plaintext) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", encKey, iv);
  c.setAAD(aadFor(rec)); // binds ciphertext to patient pseudonym + epoch + record id
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return { iv, ct, tag: c.getAuthTag(), cid: cidV0(ct) };
}
function decryptRecord(encKey, b, rec) {
  const d = crypto.createDecipheriv("aes-256-gcm", encKey, b.iv);
  d.setAAD(aadFor(rec));
  d.setAuthTag(b.tag);
  return Buffer.concat([d.update(b.ct), d.final()]).toString("utf8"); // throws on auth failure
}
// Algorithm 1 step 4: tag = HMAC(K_idx_ek, w). The epoch is NOT mixed into the HMAC input,
// so isolation comes from the key itself, not from string namespacing.
const tagFor = (idxKey, kw) => hmacHex(idxKey, kw).slice(0, CFG.tagHex);

// ---------------------------------------------------------------- workload
function makeDataset(n, epochs, seed) {
  const r = mulberry32(seed);
  const recs = [];
  for (let i = 0; i < n; i++) {
    const kws = [];
    while (kws.length < CFG.kwPerRecord) {
      const w = VOCAB[Math.floor(r() * VOCAB.length)];
      if (!kws.includes(w)) kws.push(w); // keywords are independent of the epoch -> they recur across epochs
    }
    const target = 200 + Math.floor(r() * 1800); // 200..1999 byte clinical note
    let note = "";
    while (note.length < target) note += SENTENCES[Math.floor(r() * SENTENCES.length)] + " ";
    recs.push({ id: i, pid: `PID-${i % 50}`, epoch: i % epochs, kws, note: note.slice(0, target) });
  }
  return recs;
}
function makeQueries(count, epochs, seed) {
  const r = mulberry32(seed ^ 0x9e3779b9);
  return Array.from({ length: count }, () => ({
    ep: Math.floor(r() * epochs),
    kw: VOCAB[Math.floor(r() * VOCAB.length)],
  }));
}

// ---------------------------------------------------------------- EB-SSE (setup + index)
function setupEBSSE(records, keyring) {
  const index = new Map(); // `${epoch}:${tag}` -> [{id,cid}]   (what the ledger would key on)
  const tagOnly = new Map(); // tag -> [epoch,...]               (audit view: no epoch namespace)
  const bundles = new Array(records.length);
  const payloads = new Array(records.length);
  const metas = new Array(records.length);
  const t0 = nowMs();
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const k = keyring(rec.epoch);
    const payload = JSON.stringify({ id: rec.id, pid: rec.pid, epoch: rec.epoch, note: rec.note });
    const b = encryptRecord(k.enc, rec, payload);
    const tags = rec.kws.map((w) => tagFor(k.idx, w));
    const meta = JSON.stringify({ id: rec.id, pid: rec.pid, ep: rec.epoch, tags, cid: b.cid });
    for (const tg of tags) {
      const key = `${rec.epoch}:${tg}`;
      let l = index.get(key);
      if (!l) index.set(key, (l = []));
      l.push({ id: rec.id, cid: b.cid });
      let t = tagOnly.get(tg);
      if (!t) tagOnly.set(tg, (t = []));
      t.push(rec.epoch);
    }
    bundles[i] = b; payloads[i] = payload; metas[i] = meta;
  }
  const setupMs = nowMs() - t0;
  let raw = 0, off = 0, meta = 0;
  for (let i = 0; i < records.length; i++) {
    raw += Buffer.byteLength(payloads[i], "utf8");
    off += bundles[i].iv.length + bundles[i].ct.length + bundles[i].tag.length;
    meta += Buffer.byteLength(metas[i], "utf8");
  }
  return { index, tagOnly, bundles, payloads, setupMs, bytes: { raw, off, meta } };
}

// ---------------------------------------------------------------- baselines
function buildStatic(records, staticKey) {
  const idx = new Map();
  for (const r of records) for (const w of r.kws) {
    const tok = hmacHex(staticKey, w);
    let l = idx.get(tok);
    if (!l) idx.set(tok, (l = []));
    l.push({ id: r.id, epoch: r.epoch });
  }
  return idx;
}
// Simplified counter-based forward-private baseline (as described in the paper):
// each update stores label = HMAC(K, kw|counter); search walks counters 1..c_kw.
function buildCounterFP(records, fpKey) {
  const counters = new Map();
  const labels = new Map();
  for (const r of records) for (const w of r.kws) {
    const c = (counters.get(w) || 0) + 1;
    counters.set(w, c);
    labels.set(hmacHex(fpKey, `${w}|${c}`), { id: r.id, epoch: r.epoch });
  }
  return { counters, labels };
}

// ---------------------------------------------------------------- measurement helpers
function timeMethod(fn, queries) {
  let sink = 0;
  for (let i = 0; i < CFG.warmupQueries; i++) {
    const q = queries[i % queries.length];
    sink += fn(q.ep, q.kw).length;
  }
  let total = 0;
  for (const q of queries) {
    const t0 = process.hrtime.bigint();
    const res = fn(q.ep, q.kw);
    total += Number(process.hrtime.bigint() - t0);
    sink += res.length;
  }
  return { meanMs: total / queries.length / 1e6, sink };
}
const sortedKey = (ids) => ids.slice().sort((a, b) => a - b).join(",");

function verifyCrypto(records, ctx, keyring, epochs, sample) {
  let ok = 0, wrongKey = 0, aad = 0, n = 0;
  const step = Math.max(1, Math.floor(records.length / sample));
  for (let i = 0; i < records.length; i += step) {
    n++;
    const rec = records[i], b = ctx.bundles[i];
    try { if (decryptRecord(keyring(rec.epoch).enc, b, rec) === ctx.payloads[i]) ok++; } catch (_) {}
    try { decryptRecord(keyring((rec.epoch + 1) % epochs).enc, b, rec); } catch (_) { wrongKey++; }
    try { decryptRecord(keyring(rec.epoch).enc, b, { ...rec, id: rec.id + 1 }); } catch (_) { aad++; }
  }
  return { sampled: n, roundTripOk: ok, wrongEpochKeyRejected: wrongKey, aadTamperRejected: aad };
}

// Cross-epoch audit. Trapdoors made under epoch a are replayed against everything else.
// Static SSE is run through the same audit as a positive control (it MUST leak on this workload).
function auditIsolation(epochs, keyring, ctx, staticIdx, staticKey) {
  let ebTagOnly = 0, ebComposite = 0, staticControl = 0, compositeQueries = 0, queries = 0;
  for (let a = 0; a < epochs; a++) {
    for (const w of VOCAB) {
      queries++;
      const tag = tagFor(keyring(a).idx, w);
      for (const e of ctx.tagOnly.get(tag) || []) if (e !== a) ebTagOnly++;
      for (let b = 0; b < epochs; b++) {
        if (b === a) continue;
        compositeQueries++;
        ebComposite += (ctx.index.get(`${b}:${tag}`) || []).length;
      }
      for (const x of staticIdx.get(hmacHex(staticKey, w)) || []) if (x.epoch !== a) staticControl++;
    }
  }
  let collisions = 0;
  for (const eps of ctx.tagOnly.values()) if (new Set(eps).size > 1) collisions++;
  return {
    ebSSE_crossEpochMatches_tagOnlyIndex: ebTagOnly,
    ebSSE_crossEpochMatches_compositeLookup: ebComposite,
    staticSSE_crossEpochMatches_positiveControl: staticControl,
    trapdoorsTested: queries,
    crossEpochLookupsTested: compositeQueries,
    tagCollisionsAcrossEpochs: collisions,
  };
}

// ---------------------------------------------------------------- one run
function runOne(n, epochs, seed, runIdx, withQueries) {
  const master = crypto.createHash("sha256").update(`${DOMAIN}:master:${seed}`).digest(); // benchmark-only key
  const staticKey = crypto.createHash("sha256").update(`${DOMAIN}:static:${seed}`).digest();
  const fpKey = crypto.createHash("sha256").update(`${DOMAIN}:fp:${seed}`).digest();
  const keyring = makeKeyring(master);
  const records = makeDataset(n, epochs, seed);

  const eb = setupEBSSE(records, keyring);
  const staticIdx = buildStatic(records, staticKey);
  const fp = buildCounterFP(records, fpKey);
  const plain = records.map((r) => ({ id: r.id, epoch: r.epoch, kws: r.kws }));

  const methods = {
    unindexed: (ep, kw) => plain.filter((r) => r.epoch === ep && r.kws.includes(kw)).map((r) => r.id),
    staticSSE: (ep, kw) =>
      (staticIdx.get(hmacHex(staticKey, kw)) || []).filter((x) => x.epoch === ep).map((x) => x.id),
    counterFPSSE: (ep, kw) => {
      const out = [];
      const c = fp.counters.get(kw) || 0;
      for (let i = 1; i <= c; i++) {
        const e = fp.labels.get(hmacHex(fpKey, `${kw}|${i}`));
        if (e && e.epoch === ep) out.push(e.id);
      }
      return out;
    },
    ebSSE: (ep, kw) => (eb.index.get(`${ep}:${tagFor(keyring(ep).idx, kw)}`) || []).map((x) => x.id),
  };

  const res = {
    setupMs: eb.setupMs,
    bytes: eb.bytes,
    crypto: verifyCrypto(records, eb, keyring, epochs, withQueries ? 200 : records.length),
    isolation: auditIsolation(epochs, keyring, eb, staticIdx, staticKey),
  };

  if (withQueries) {
    const queries = makeQueries(CFG.queries, epochs, seed);
    // correctness (untimed): every method must return exactly the plaintext ground truth
    let mismatches = 0, nonEmpty = 0;
    for (const q of queries) {
      const truth = sortedKey(methods.unindexed(q.ep, q.kw));
      if (truth) nonEmpty++;
      for (const m of ["staticSSE", "counterFPSSE", "ebSSE"]) {
        if (sortedKey(methods[m](q.ep, q.kw)) !== truth) mismatches++;
      }
    }
    res.correctness = { queriesChecked: queries.length, nonEmptyResultQueries: nonEmpty, mismatches };
    // timed, method order rotated per run to avoid ordering bias
    const names = Object.keys(methods);
    const order = names.map((_, i) => names[(i + runIdx) % names.length]);
    res.latencyMs = {};
    let sink = 0;
    for (const m of order) {
      const t = timeMethod(methods[m], queries);
      res.latencyMs[m] = t.meanMs;
      sink += t.sink;
    }
    res.sink = sink;
  }
  return res;
}

// ---------------------------------------------------------------- experiments
function aggregateIsolation(list) {
  const keys = Object.keys(list[0]);
  const out = {};
  for (const k of keys) out[k] = k.startsWith("trapdoors") || k.startsWith("crossEpochLookups")
    ? list[0][k] : list.reduce((s, r) => s + r[k], 0);
  return out;
}
function sumCrypto(list) {
  const out = { sampled: 0, roundTripOk: 0, wrongEpochKeyRejected: 0, aadTamperRejected: 0 };
  for (const c of list) for (const k of Object.keys(out)) out[k] += c[k];
  return out;
}
const pct = (a, b) => round(((a - b) / a) * 100, 2);

function runPrototype() {
  const runs = [];
  for (let r = 0; r < CFG.runs; r++) runs.push(runOne(CFG.protoRecords, CFG.protoEpochs, CFG.seed + r, r, false));
  const warm = runs.slice(1).map((r) => r.setupMs);
  const b = runs[0].bytes;
  return {
    table: "Table 2 - prototype run",
    records: CFG.protoRecords,
    epochs: CFG.protoEpochs,
    runs: CFG.runs,
    batchSetupMs_coldFirstRun: round(runs[0].setupMs),
    batchSetupMs_warmRuns: warm.length ? meanSd(warm) : null,
    bytes_firstRun: {
      plaintextPayload: b.raw,
      offChainEncryptedBundle: b.off,
      onLedgerMetadata: b.meta,
      metadataVsOffChainReductionPct: pct(b.off, b.meta),
    },
    crypto: sumCrypto(runs.map((r) => r.crypto)),
    isolation: aggregateIsolation(runs.map((r) => r.isolation)),
  };
}

function runScale(n) {
  const runs = [];
  for (let r = 0; r < CFG.runs; r++) runs.push(runOne(n, CFG.epochs, CFG.seed + r, r, true));
  const col = (f) => runs.map(f);
  const avg = (f) => col(f).reduce((a, b) => a + b, 0) / runs.length;
  const off = avg((r) => r.bytes.off), meta = avg((r) => r.bytes.meta), raw = avg((r) => r.bytes.raw);
  return {
    records: n,
    epochs: CFG.epochs,
    runs: CFG.runs,
    queriesPerRun: CFG.queries,
    ebSSE_setupMs: meanSd(col((r) => r.setupMs)),
    queryLatencyMs: {
      unindexed: meanSd(col((r) => r.latencyMs.unindexed)),
      staticSSE: meanSd(col((r) => r.latencyMs.staticSSE)),
      counterFPSSE: meanSd(col((r) => r.latencyMs.counterFPSSE)),
      ebSSE: meanSd(col((r) => r.latencyMs.ebSSE)),
    },
    bytesMeanOverRuns: {
      plaintextPayload: Math.round(raw),
      offChainEncryptedBundle: Math.round(off),
      onLedgerMetadata: Math.round(meta),
      metadataPerRecord: round(meta / n, 1),
      metadataVsOffChainReductionPct: pct(off, meta),
    },
    isolation: aggregateIsolation(col((r) => r.isolation)),
    crypto: sumCrypto(col((r) => r.crypto)),
    correctness: {
      queriesChecked: col((r) => r.correctness.queriesChecked).reduce((a, b) => a + b, 0),
      nonEmptyResultQueries: col((r) => r.correctness.nonEmptyResultQueries).reduce((a, b) => a + b, 0),
      mismatchesVsPlaintextGroundTruth: col((r) => r.correctness.mismatches).reduce((a, b) => a + b, 0),
    },
    resultCountChecksum: col((r) => r.sink).reduce((a, b) => a + b, 0),
  };
}

// ---------------------------------------------------------------- main
function main() {
  // untimed JIT warm-up so the first reported scale is not penalised
  runOne(300, CFG.epochs, CFG.seed + 999, 0, true);

  const prototype = runPrototype(); // measured first-run (cold) AND warm runs
  const scales = CFG.scales.map(runScale);

  const last = scales[scales.length - 1].bytesMeanOverRuns;
  const payloadSensitivity = [100, 500, 1000, 2000, 10000].map((p) => ({
    payloadBytes: p,
    metadataVsOffChainReductionPct: round((1 - last.metadataPerRecord / (p + 28)) * 100, 2), // +28 = IV(12)+tag(16)
  }));

  const output = {
    framework: "EB-SSE (Epoch-Bounded Searchable Encryption)",
    scriptVersion: "v3",
    generatedAt: new Date().toISOString(),
    environment: {
      node: process.version,
      platform: `${os.platform()} ${os.release()}`,
      arch: os.arch(),
      cpu: (os.cpus()[0] || {}).model,
      logicalCpus: os.cpus().length,
      totalMemGB: round(os.totalmem() / 2 ** 30, 1),
    },
    parameters: { ...CFG, vocabularySize: VOCAB.length },
    methodology: {
      workload: "Synthetic psychiatric-style records, 200-1999 B notes, 3 keywords/record drawn independently of the epoch (keywords recur across epochs).",
      bytes: "metadataVsOffChainReduction = (iv+ciphertext+authTag bytes - on-ledger metadata JSON bytes) / (iv+ciphertext+authTag bytes). Depends on payload size; see payloadSensitivity.",
      latency: "Per-query wall time via process.hrtime (ns). Includes trapdoor/token HMAC and lookup; epoch keys are assumed already held by the authorised clinician. 200 warm-up queries discarded; method order rotated per run. Mean +/- sample SD (n-1) across runs.",
      baselines: "unindexed = linear scan over plaintext records; staticSSE = one key for all epochs + post-filter by epoch; counterFPSSE = simplified counter-based baseline (labels HMAC(K, kw|counter), search walks all counters); not Sophos or any specific published scheme.",
      isolation: "Trapdoors from epoch a are replayed against every other epoch, once against a tag-only index (no epoch namespace) and once against composite keys. Static SSE goes through the same audit as a positive control and must leak.",
      excludedFromScope: "Fabric endorsement/commit latency and live IPFS transfer are NOT measured. CIDs are CIDv0-formatted identifiers over the ciphertext, not real IPFS DAG hashes.",
    },
    prototype,
    scales,
    payloadSensitivity,
  };

  const json = JSON.stringify(output, null, 2);
  fs.writeFileSync(CFG.out, json + "\n");
  console.log(json);

  // human-readable summary on stderr
  console.error("\nTable 3 summary (ms, mean +/- SD over runs)");
  for (const s of scales) {
    const q = s.queryLatencyMs;
    console.error(
      `N=${s.records}  setup ${s.ebSSE_setupMs.mean}+/-${s.ebSSE_setupMs.sd} | scan ${q.unindexed.mean} | static ${q.staticSSE.mean} | FP ${q.counterFPSSE.mean} | EB ${q.ebSSE.mean}+/-${q.ebSSE.sd} | EB leak ${s.isolation.ebSSE_crossEpochMatches_tagOnlyIndex + s.isolation.ebSSE_crossEpochMatches_compositeLookup} vs static control ${s.isolation.staticSSE_crossEpochMatches_positiveControl} | mismatches ${s.correctness.mismatchesVsPlaintextGroundTruth}`
    );
  }
  console.error(`\nwrote ${CFG.out}`);
}

main();
