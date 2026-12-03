/* ==========================================================
   MuSig2 Custom Lab — custom_sim.js
   Supports user-defined prime-order subgroup (p, q, g) and
   optional custom private keys. Vanilla JS + BigInt.
   ========================================================== */

'use strict';

let GROUP = { p: 10007n, q: 5003n, g: 25n };

const SIGNER_DEFS = [
  { name: 'Max',    seed: 'maximus-seed' },
  { name: 'Lucie',  seed: 'lucie-seed'   },
  { name: 'Alicia', seed: 'alicia-seed'  },
  { name: 'Rahul',  seed: 'rahul-seed'   },
];

/* ═══════════════════════════════════════════════════════════
   MATH & VALIDATION HELPERS
   ═══════════════════════════════════════════════════════════ */

function modpow(base, exp, m) {
  if (m === 1n) return 0n;
  if (exp < 0n) return modpow(modinv(base, m), -exp, m);
  let result = 1n;
  base = ((base % m) + m) % m;
  while (exp > 0n) {
    if (exp & 1n) result = result * base % m;
    exp >>= 1n;
    base = base * base % m;
  }
  return result;
}

function modinv(a, m) { return modpow(a, m - 2n, m); }

/** Deterministic / Miller-Rabin primality test for BigInt. */
function isPrime(n) {
  if (n < 2n) return false;
  if (n === 2n || n === 3n) return true;
  if (n % 2n === 0n) return false;
  if (n < 10000000n) {
    for (let d = 3n; d * d <= n; d += 2n) {
      if (n % d === 0n) return false;
    }
    return true;
  }
  let d = n - 1n, s = 0n;
  while (d % 2n === 0n) { d /= 2n; s++; }
  for (const a of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
    if (a >= n) continue;
    let x = modpow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let comp = true;
    for (let r = 1n; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) { comp = false; break; }
    }
    if (comp) return false;
  }
  return true;
}

function validateGroup(p, q, g) {
  if (!isPrime(p)) return `p = ${p} is not a prime number.`;
  if (!isPrime(q) || q < 3n) return `q = ${q} must be an odd prime (>= 3).`;
  if ((p - 1n) % q !== 0n) return `q = ${q} does not divide p - 1 = ${p - 1n}.`;
  if (g <= 1n || g >= p) return `g = ${g} must satisfy 1 < g < p.`;
  if (modpow(g, q, p) !== 1n) return `g^q mod p = ${modpow(g, q, p)} (must equal 1 for order-q subgroup).`;
  return null;
}

function findGenerator(p, q) {
  const cofactor = (p - 1n) / q;
  for (let h = 2n; h < p; h++) {
    const g = modpow(h, cofactor, p);
    if (g !== 1n) return g;
  }
  throw new Error('No generator found for this (p, q).');
}

/** CSPRNG scalar in [1, q). */
function randomScalar(q) {
  const range = Number(q - 1n);
  if (range <= 0) return 1n;
  if (range <= 0xFFFFFFFF) {
    const buf = new Uint32Array(1);
    const limit = 0x100000000 - (0x100000000 % range);
    let r;
    do {
      crypto.getRandomValues(buf);
      r = buf[0];
    } while (r >= limit);
    return BigInt(r % range) + 1n;
  }
  const buf = new Uint32Array(2);
  crypto.getRandomValues(buf);
  const val = (BigInt(buf[0]) << 32n) | BigInt(buf[1]);
  return (val % (q - 1n)) + 1n;
}

async function H(...args) {
  const str = args.map(String).join('|');
  const encoded = new TextEncoder().encode(str);
  const hashBuf = await crypto.subtle.digest('SHA-256', encoded);
  const bytes = new Uint8Array(hashBuf).slice(0, 8);
  let val = 0n;
  for (const b of bytes) val = (val << 8n) | BigInt(b);
  val = val % GROUP.q;
  return val === 0n ? 1n : val;
}

/* ═══════════════════════════════════════════════════════════
   KEY AGGREGATION
   ═══════════════════════════════════════════════════════════ */

async function keyAggregation(pubkeys) {
  const sorted = [...pubkeys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const L_str = sorted.map(String).join('|');
  const coefficients = [];
  for (const X_i of pubkeys) {
    coefficients.push(await H(L_str, String(X_i)));
  }
  let X_tilde = 1n;
  for (let i = 0; i < pubkeys.length; i++) {
    X_tilde = X_tilde * modpow(pubkeys[i], coefficients[i], GROUP.p) % GROUP.p;
  }
  return { L_str, coefficients, X_tilde };
}

/* ═══════════════════════════════════════════════════════════
   STATE & UI HELPERS
   ═══════════════════════════════════════════════════════════ */

const STATE = {
  phase: 'INIT',
  message: 'MuSig2 Custom Demo',
  signers: [],
  coefficients: [],
  X_tilde: null,
  R1_agg: null,
  R2_agg: null,
  b: null,
  R: null,
  signature: null,
};

const PHASE_PCT = { INIT: 0, ROUND1: 25, ROUND2: 50, AGGREGATED: 75, VERIFIED: 100 };

function fmt(val) {
  if (val === null || val === undefined) return '-';
  return `${val.toString()} (0x${val.toString(16).toUpperCase()})`;
}

function log(msg, type = 'info') {
  const container = document.getElementById('log');
  if (!container) return;
  if (!msg) { container.appendChild(document.createElement('br')); return; }
  const now = new Date();
  const ts = [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map(n => String(n).padStart(2, '0')).join(':');
  const div = document.createElement('div');
  div.className = type === 'step' ? 'log-step' : `log-${type}`;
  div.textContent = type === 'step' ? msg : `[${ts}] ${msg}`;
  container.appendChild(div);
  while (container.children.length > 200) container.removeChild(container.firstChild);
  container.scrollTop = container.scrollHeight;
}

function showStatus(text, type, desc) {
  const badge = document.getElementById('statusBadge');
  if (!badge) return;
  if (!text || !type) {
    badge.style.display = 'none';
    badge.className = '';
    badge.innerHTML = '';
    return;
  }
  badge.className = `status-${type}`;
  badge.style.display = 'block';
  badge.innerHTML = `<div class="badge-title">${text}</div>${desc ? `<div class="badge-desc">${desc}</div>` : ''}`;
}

function updateUI() {
  const ph = STATE.phase;
  document.getElementById('progressFill').style.width = (PHASE_PCT[ph] || 0) + '%';

  const rows = [
    { id: 'step-row-1', active: ph === 'INIT',   done: ['ROUND1','ROUND2','AGGREGATED','VERIFIED'].includes(ph) },
    { id: 'step-row-2', active: ph === 'ROUND1', done: ['ROUND2','AGGREGATED','VERIFIED'].includes(ph) },
    { id: 'step-row-3', active: ph === 'ROUND2', done: ['AGGREGATED','VERIFIED'].includes(ph) },
  ];
  for (const r of rows) {
    const el = document.getElementById(r.id);
    if (el) el.className = 'step-row ' + (r.done ? 'done' : r.active ? 'active' : 'locked');
  }

  document.getElementById('btn-round1').disabled = ph !== 'INIT';
  document.getElementById('btn-round2').disabled = ph !== 'ROUND1';
  document.getElementById('btn-agg').disabled    = ph !== 'ROUND2';
  document.getElementById('btn-verify').disabled = ph !== 'AGGREGATED' && ph !== 'VERIFIED';
}

function renderCards() {
  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];
    const set = (id, v, cls) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = v !== null ? fmt(v) : (cls === 've-s' ? 'round 2' : 'round 1');
      el.className = 'cv-val ' + (v !== null ? cls : 've');
    };
    set(`c${i}-x`,  s.x,  'vk');
    set(`c${i}-X`,  s.X,  'vk');
    set(`c${i}-R1`, s.R1, 'vn');
    set(`c${i}-R2`, s.R2, 'vn');
    set(`c${i}-s`,  s.s,  'vs');
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL EXECUTION
   ═══════════════════════════════════════════════════════════ */

async function applyGroupAndInit() {
  const pRaw = document.getElementById('in-p').value.trim();
  const qRaw = document.getElementById('in-q').value.trim();
  const gRaw = document.getElementById('in-g').value.trim();

  let pVal, qVal, gVal;
  try {
    pVal = BigInt(pRaw);
    qVal = BigInt(qRaw);
    gVal = BigInt(gRaw);
  } catch {
    throw new Error('p, q, and g must be valid integers.');
  }

  const err = validateGroup(pVal, qVal, gVal);
  if (err) throw new Error('Invalid group parameters: ' + err);

  GROUP = { p: pVal, q: qVal, g: gVal };
  document.getElementById('groupSummary').textContent = `p=${GROUP.p}, q=${GROUP.q}, g=${GROUP.g}`;

  STATE.signers = [];
  STATE.coefficients = [];
  STATE.X_tilde = null;
  STATE.R1_agg = null;
  STATE.R2_agg = null;
  STATE.b = null;
  STATE.R = null;
  STATE.signature = null;
  STATE.phase = 'INIT';

  for (let i = 0; i < SIGNER_DEFS.length; i++) {
    const def = SIGNER_DEFS[i];
    const customInput = document.getElementById(`in-x${i}`).value.trim();
    let x;
    if (customInput !== '') {
      let parsed;
      try { parsed = BigInt(customInput); } catch { throw new Error(`${def.name}'s private key must be an integer.`); }
      x = ((parsed % GROUP.q) + GROUP.q) % GROUP.q;
      if (x === 0n) x = 1n;
    } else {
      x = await H(def.seed);
    }
    const X = modpow(GROUP.g, x, GROUP.p);
    STATE.signers.push({ name: def.name, x, X, r1: null, R1: null, r2: null, R2: null, s: null });
  }

  const agg = await keyAggregation(STATE.signers.map(s => s.X));
  STATE.X_tilde = agg.X_tilde;
  STATE.coefficients = agg.coefficients;

  document.getElementById('aggKey').textContent = fmt(STATE.X_tilde);
  document.getElementById('sigR').textContent = '-';
  document.getElementById('sigS').textContent = '-';
  showStatus('', null);
  renderCards();
  updateUI();

  log(`Group active: p=${GROUP.p}, q=${GROUP.q}, g=${GROUP.g} (g^q mod p = ${modpow(GROUP.g, GROUP.q, GROUP.p)})`, 'info');
  log(`Aggregate key X_tilde = ${fmt(STATE.X_tilde)}`, 'success');
}

async function round1() {
  if (STATE.phase !== 'INIT') throw new Error('Reset or apply group parameters first.');
  const msg = document.getElementById('msgInput').value.trim();
  if (!msg) throw new Error('Message cannot be empty.');
  STATE.message = msg;

  log('--- ROUND 1: Nonce Generation (CSPRNG) ---', 'step');
  for (const s of STATE.signers) {
    s.r1 = randomScalar(GROUP.q);
    s.R1 = modpow(GROUP.g, s.r1, GROUP.p);
    s.r2 = randomScalar(GROUP.q);
    s.R2 = modpow(GROUP.g, s.r2, GROUP.p);
    s.s  = null;
    log(`  ${s.name.padEnd(6)}: R1=${fmt(s.R1)}, R2=${fmt(s.R2)}`, 'info');
  }
  STATE.phase = 'ROUND1';
  renderCards();
  updateUI();
  showStatus('Round 1 Complete', 'warning', 'Nonces committed. Click Partial Sign for Round 2.');
}

async function round2() {
  if (STATE.phase !== 'ROUND1') throw new Error('Run Round 1 first.');
  log('--- ROUND 2: Partial Signing ---', 'step');

  STATE.R1_agg = STATE.signers.reduce((a, s) => a * s.R1 % GROUP.p, 1n);
  STATE.R2_agg = STATE.signers.reduce((a, s) => a * s.R2 % GROUP.p, 1n);
  STATE.b = await H(STATE.R1_agg, STATE.R2_agg, STATE.X_tilde, STATE.message);
  STATE.R = STATE.R1_agg * modpow(STATE.R2_agg, STATE.b, GROUP.p) % GROUP.p;
  const e = await H(STATE.R, STATE.X_tilde, STATE.message);

  log(`  b = ${fmt(STATE.b)}, R = ${fmt(STATE.R)}, e = ${fmt(e)}`, 'info');
  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];
    const a_i = STATE.coefficients[i];
    s.s = ((s.r1 + STATE.b * s.r2 + e * a_i * s.x) % GROUP.q + GROUP.q) % GROUP.q;
    log(`  ${s.name.padEnd(6)}: si = ${fmt(s.s)}`, 'info');
  }

  STATE.phase = 'ROUND2';
  renderCards();
  updateUI();
  showStatus('Round 2 Complete', 'warning', 'Partial signatures ready. Click Aggregate.');
}

async function aggregateSig() {
  if (STATE.phase !== 'ROUND2') throw new Error('Run Round 2 first.');
  log('--- AGGREGATION ---', 'step');
  const s = STATE.signers.reduce((acc, sn) => (acc + sn.s) % GROUP.q, 0n);
  STATE.signature = { R: STATE.R, s };
  document.getElementById('sigR').textContent = fmt(STATE.signature.R);
  document.getElementById('sigS').textContent = fmt(STATE.signature.s);
  log(`  Final (R, s) = (${fmt(STATE.signature.R)}, ${fmt(STATE.signature.s)})`, 'success');
  STATE.phase = 'AGGREGATED';
  updateUI();
  showStatus('Signature Ready', 'warning', 'Click Verify Signature to check g^s == R * X_tilde^e (mod p).');
}

async function verify() {
  if (STATE.phase !== 'AGGREGATED' && STATE.phase !== 'VERIFIED') {
    throw new Error('Complete Rounds 1, 2, and Aggregate first.');
  }
  const msg = document.getElementById('msgInput').value;
  if (!msg.trim()) {
    showStatus('Empty Message', 'error', 'Enter a message to verify.');
    return;
  }
  const e = await H(STATE.signature.R, STATE.X_tilde, msg);
  const lhs = modpow(GROUP.g, STATE.signature.s, GROUP.p);
  const rhs = STATE.signature.R * modpow(STATE.X_tilde, e, GROUP.p) % GROUP.p;

  log('--- VERIFICATION ---', 'step');
  log(`  Message: "${msg}" | e = ${fmt(e)}`, 'info');
  log(`  LHS g^s        = ${fmt(lhs)}`, 'info');
  log(`  RHS R*X_tilde^e = ${fmt(rhs)}`, 'info');

  if (lhs === rhs) {
    log('  VALID: LHS == RHS', 'success');
    showStatus('SIGNATURE VALID', 'success', `Verified under custom group (p=${GROUP.p}, q=${GROUP.q}, g=${GROUP.g}).`);
  } else {
    log('  INVALID: LHS != RHS', 'error');
    showStatus('SIGNATURE INVALID', 'error', 'Message mismatch or invalid signature.');
  }
  STATE.phase = 'VERIFIED';
  updateUI();
}

async function rogueKeyAttack() {
  log('--- ROGUE KEY ATTACK DEMO ---', 'step');
  const T = modpow(GROUP.g, 7n % GROUP.q || 1n, GROUP.p);
  const X1 = STATE.signers[0].X;
  const X2_rogue = T * modinv(X1, GROUP.p) % GROUP.p;
  const naive = X1 * X2_rogue % GROUP.p;
  const agg = await keyAggregation([X1, X2_rogue]);

  log(`  Target T = ${fmt(T)}, Max X1 = ${fmt(X1)}, Rogue X2 = ${fmt(X2_rogue)}`, 'warning');
  log(`  Naive X1*X2 = ${fmt(naive)} (${naive === T ? 'BROKEN - equals T' : 'ok'})`, naive === T ? 'error' : 'info');
  log(`  MuSig2 X_tilde = ${fmt(agg.X_tilde)} (${agg.X_tilde !== T ? 'SAFE - != T' : 'BROKEN'})`, agg.X_tilde !== T ? 'success' : 'error');

  showStatus(
    agg.X_tilde !== T ? 'MuSig2 Defeated Rogue Key Attack' : 'Attack Warning',
    agg.X_tilde !== T ? 'success' : 'error',
    `Naive aggregate = ${T}, MuSig2 aggregate = ${agg.X_tilde}`
  );
}

/* ═══════════════════════════════════════════════════════════
   BOOT & PRESETS
   ═══════════════════════════════════════════════════════════ */

const safe = fn => async () => {
  try { await fn(); } catch (err) {
    log('Error: ' + err.message, 'error');
    showStatus('Invalid Input / Error', 'error', err.message);
  }
};

document.addEventListener('DOMContentLoaded', async () => {
  await safe(applyGroupAndInit)();

  document.getElementById('presetSelect').addEventListener('change', async (e) => {
    const [pV, qV, gV] = e.target.value.split(',');
    document.getElementById('in-p').value = pV;
    document.getElementById('in-q').value = qV;
    document.getElementById('in-g').value = gV;
    await safe(applyGroupAndInit)();
  });

  document.getElementById('btn-apply').addEventListener('click', safe(applyGroupAndInit));
  document.getElementById('btn-find-g').addEventListener('click', safe(async () => {
    const pV = BigInt(document.getElementById('in-p').value.trim());
    const qV = BigInt(document.getElementById('in-q').value.trim());
    if (!isPrime(pV) || !isPrime(qV) || (pV - 1n) % qV !== 0n) {
      throw new Error('Enter valid primes p and q where q divides p - 1 first.');
    }
    const gV = findGenerator(pV, qV);
    document.getElementById('in-g').value = gV.toString();
    await applyGroupAndInit();
  }));

  document.getElementById('btn-round1').addEventListener('click', safe(round1));
  document.getElementById('btn-round2').addEventListener('click', safe(round2));
  document.getElementById('btn-agg').addEventListener('click', safe(aggregateSig));
  document.getElementById('btn-verify').addEventListener('click', safe(verify));
  document.getElementById('btn-attack').addEventListener('click', safe(rogueKeyAttack));
  document.getElementById('btn-reset').addEventListener('click', safe(async () => {
    document.getElementById('log').innerHTML = '';
    document.getElementById('msgInput').value = 'MuSig2 Custom Demo';
    await applyGroupAndInit();
  }));

  document.getElementById('msgInput').addEventListener('input', async (e) => {
    STATE.message = e.target.value;
    if (STATE.phase === 'AGGREGATED' || STATE.phase === 'VERIFIED') {
      await safe(verify)();
    }
  });
});
