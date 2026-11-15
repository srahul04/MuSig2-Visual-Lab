/* ==========================================================
   MuSig2 Visual Lab — sim.js
   Vanilla JS + BigInt arithmetic. No external dependencies.
   ========================================================== */

'use strict';

/* ── Group parameters ── */
const p = 10007n, g = 5n, q = 5003n;

/* ── Signer definitions ── */
const SIGNER_DEFS = [
  { name: 'Maximus',     seed: 'maximus-seed' },
  { name: 'Lucie Chase', seed: 'lucie-seed'   },
  { name: 'Alicia',      seed: 'alicia-seed'  },
  { name: 'Rahul',       seed: 'rahul-seed'   },
];

/* ─────────────────────────────────────────────
   MATH HELPERS
   ───────────────────────────────────────────── */

/** Fast binary exponentiation: base^exp mod mod (BigInt). */
function modpow(base, exp, mod) {
  if (mod === 1n) return 0n;
  // Handle negative exponent via modular inverse
  if (exp < 0n) {
    return modpow(modinv(base, mod), -exp, mod);
  }
  let result = 1n;
  base = ((base % mod) + mod) % mod;
  while (exp > 0n) {
    if (exp & 1n) result = result * base % mod;
    exp >>= 1n;
    base = base * base % mod;
  }
  return result;
}

/** Modular inverse using Fermat's little theorem (mod must be prime). */
function modinv(a, mod) {
  return modpow(a, mod - 2n, mod);
}

/**
 * SHA-256 hash of all arguments joined by "|".
 * Returns first 8 bytes as big-endian BigInt, reduced mod q.
 * Never returns 0n (returns 1n instead).
 */
async function H(...args) {
  const str = args.map(String).join('|');
  const encoded = new TextEncoder().encode(str);
  const hashBuf = await crypto.subtle.digest('SHA-256', encoded);
  const bytes = new Uint8Array(hashBuf).slice(0, 8);
  let val = 0n;
  for (const b of bytes) {
    val = (val << 8n) | BigInt(b);
  }
  val = val % q;
  return val === 0n ? 1n : val;
}

/* ─────────────────────────────────────────────
   APPLICATION STATE
   ───────────────────────────────────────────── */

const STATE = {
  phase: 'INIT',
  message: 'MuSig2 Demo',
  signers: [],
  coefficients: [],
  X_tilde: null,
  R1_agg: null,
  R2_agg: null,
  b: null,
  R: null,
  signature: null,
};

/* ─────────────────────────────────────────────
   KEY AGGREGATION (reusable)
   ───────────────────────────────────────────── */

/**
 * Given an array of public key BigInts, computes MuSig2 key aggregation.
 * Returns { L_str, coefficients, X_tilde }.
 */
async function keyAggregation(pubkeys) {
  // Sort pubkeys lexicographically by their string representation for determinism
  const sorted = [...pubkeys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const L_str = sorted.map(String).join('|');
  const L_hash = await H(L_str);  // single hash representing the key list

  const coefficients = [];
  for (const X_i of pubkeys) {
    let a_i = await H(L_str, String(X_i));
    if (a_i === 0n) a_i = 1n;
    coefficients.push(a_i);
  }

  let X_tilde = 1n;
  for (let i = 0; i < pubkeys.length; i++) {
    X_tilde = X_tilde * modpow(pubkeys[i], coefficients[i], p) % p;
  }

  return { L_str, coefficients, X_tilde };
}

/* ─────────────────────────────────────────────
   INITIALISATION
   ───────────────────────────────────────────── */

async function initKeys() {
  STATE.signers = [];
  STATE.coefficients = [];
  STATE.X_tilde = null;
  STATE.R1_agg = null;
  STATE.R2_agg = null;
  STATE.b = null;
  STATE.R = null;
  STATE.signature = null;
  STATE.phase = 'INIT';

  // Derive private / public keys from seeds
  for (const def of SIGNER_DEFS) {
    let x = await H(def.seed);
    if (x === 0n) x = 1n;
    const X = modpow(g, x, p);
    STATE.signers.push({ name: def.name, x, X, r1: null, R1: null, r2: null, R2: null, s: null });
  }

  // Aggregate keys
  const pubkeys = STATE.signers.map(s => s.X);
  const agg = await keyAggregation(pubkeys);
  STATE.X_tilde = agg.X_tilde;
  STATE.coefficients = agg.coefficients;

  // Update DOM
  document.getElementById('aggKey').textContent = fmt(STATE.X_tilde);
  renderCards();
  updateButtons();
  showStatus('', null);
  document.getElementById('sigR').textContent = '—';
  document.getElementById('sigS').textContent = '—';

  log('Keys initialised. Aggregated key X̃ = ' + STATE.X_tilde.toString(16).toUpperCase(), 'info');
  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];
    log(`  ${s.name}: X = ${s.X.toString(16).toUpperCase()}  a = ${STATE.coefficients[i].toString(16).toUpperCase()}`, 'info');
  }
}

/* ─────────────────────────────────────────────
   ROUND 1 — Generate Nonces
   ───────────────────────────────────────────── */

async function round1() {
  log('── Round 1: Generating nonces ──', 'info');

  for (const signer of STATE.signers) {
    signer.r1 = BigInt(Math.floor(Math.random() * Number(q - 1n))) + 1n;
    signer.R1 = modpow(g, signer.r1, p);
    signer.r2 = BigInt(Math.floor(Math.random() * Number(q - 1n))) + 1n;
    signer.R2 = modpow(g, signer.r2, p);
    signer.s  = null;
    log(`  ${signer.name}: R1 = ${signer.R1.toString(16).toUpperCase()}  R2 = ${signer.R2.toString(16).toUpperCase()}`, 'info');
  }

  STATE.phase = 'ROUND1';
  renderCards();
  updateButtons();
  showStatus('Round 1 complete — nonces generated', 'warning');
}

/* ─────────────────────────────────────────────
   ROUND 2 — Partial Sign
   ───────────────────────────────────────────── */

async function round2() {
  log('── Round 2: Computing partial signatures ──', 'info');

  // Aggregate nonce commitments
  STATE.R1_agg = STATE.signers.reduce((acc, s) => acc * s.R1 % p, 1n);
  STATE.R2_agg = STATE.signers.reduce((acc, s) => acc * s.R2 % p, 1n);
  log(`  R1_agg = ${STATE.R1_agg.toString(16).toUpperCase()}`, 'info');
  log(`  R2_agg = ${STATE.R2_agg.toString(16).toUpperCase()}`, 'info');

  // b = H(R1_agg, R2_agg, X_tilde, message)
  STATE.b = await H(STATE.R1_agg, STATE.R2_agg, STATE.X_tilde, STATE.message);
  if (STATE.b === 0n) STATE.b = 1n;
  log(`  b = ${STATE.b.toString(16).toUpperCase()}`, 'info');

  // R = R1_agg * R2_agg^b mod p
  STATE.R = STATE.R1_agg * modpow(STATE.R2_agg, STATE.b, p) % p;
  log(`  R = ${STATE.R.toString(16).toUpperCase()}`, 'info');

  // Challenge e = H(R, X_tilde, message)
  let e = await H(STATE.R, STATE.X_tilde, STATE.message);
  if (e === 0n) e = 1n;
  log(`  e = ${e.toString(16).toUpperCase()}`, 'info');

  // Partial signatures s_i = (r1_i + b * r2_i + e * a_i * x_i) mod q
  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];
    const a_i = STATE.coefficients[i];
    s.s = ((s.r1 + STATE.b * s.r2 + e * a_i * s.x) % q + q) % q;
    log(`  ${s.name}: s_i = ${s.s.toString(16).toUpperCase()}`, 'info');
  }

  STATE.phase = 'ROUND2';
  renderCards();
  updateButtons();
  showStatus('Round 2 complete — partial signatures computed', 'warning');
}

/* ─────────────────────────────────────────────
   AGGREGATE SIGNATURE
   ───────────────────────────────────────────── */

async function aggregateSig() {
  log('── Aggregating signatures ──', 'info');

  const s = STATE.signers.reduce((acc, signer) => (acc + signer.s) % q, 0n);
  STATE.signature = { R: STATE.R, s };

  document.getElementById('sigR').textContent = STATE.signature.R.toString(16).toUpperCase();
  document.getElementById('sigS').textContent = STATE.signature.s.toString(16).toUpperCase();

  log(`  Final (R, s) = (${STATE.signature.R.toString(16).toUpperCase()}, ${STATE.signature.s.toString(16).toUpperCase()})`, 'success');

  STATE.phase = 'AGGREGATED';
  updateButtons();
  showStatus('Signature aggregated — click Verify to check', 'warning');
}

/* ─────────────────────────────────────────────
   VERIFY SIGNATURE
   ───────────────────────────────────────────── */

async function verify() {
  if (!STATE.signature) return;

  const msg = document.getElementById('msgInput').value;
  log(`── Verifying signature for message: "${msg}" ──`, 'info');

  // Recompute challenge with the current message (may differ if tampered)
  let e = await H(STATE.signature.R, STATE.X_tilde, msg);
  if (e === 0n) e = 1n;

  // LHS: g^s mod p
  const lhs = modpow(g, STATE.signature.s, p);
  // RHS: R * X_tilde^e mod p
  const rhs = STATE.signature.R * modpow(STATE.X_tilde, e, p) % p;

  log(`  e = ${e.toString(16).toUpperCase()}`, 'info');
  log(`  LHS (g^s)         = ${lhs.toString(16).toUpperCase()}`, 'info');
  log(`  RHS (R·X̃^e)      = ${rhs.toString(16).toUpperCase()}`, 'info');

  const valid = lhs === rhs;

  if (valid) {
    log('✅ SIGNATURE VALID', 'success');
    showStatus('✅ SIGNATURE VALID', 'success');
  } else {
    log('❌ SIGNATURE INVALID — message was tampered or wrong key', 'error');
    showStatus('❌ SIGNATURE INVALID', 'error');
  }

  STATE.phase = 'VERIFIED';
  updateButtons();
}

/* ─────────────────────────────────────────────
   ROGUE KEY ATTACK DEMO
   ───────────────────────────────────────────── */

async function rogueKeyAttack() {
  log('═══════════════════════════════════════', 'warning');
  log('=== ROGUE KEY ATTACK DEMO ===', 'warning');
  log('═══════════════════════════════════════', 'warning');

  // Attacker targets T = g^42 mod p (a valid group element)
  const T = modpow(g, 42n, p);
  log(`  Target key T = g^42 = ${T.toString(16).toUpperCase()}`, 'warning');

  // Maximus's public key
  const X1 = STATE.signers[0].X;
  log(`  Maximus X1 = ${X1.toString(16).toUpperCase()}`, 'warning');

  // Attacker crafts a rogue key: X2_rogue = T * X1^{-1} mod p
  // So that naive aggregate X1 * X2_rogue = T
  const X2_rogue = T * modinv(X1, p) % p;
  log(`  Attacker's rogue key X2_rogue = T·X1⁻¹ = ${X2_rogue.toString(16).toUpperCase()}`, 'warning');

  // ── Naive (no key aggregation) ──
  const naive_agg = X1 * X2_rogue % p;
  const naiveSucceeded = naive_agg === T;
  log(
    naiveSucceeded
      ? `❌ NAIVE SCHEME: ATTACK SUCCEEDED — naive_agg (${naive_agg.toString(16).toUpperCase()}) === T — attacker controls the aggregate key!`
      : `  NAIVE: naive_agg = ${naive_agg.toString(16).toUpperCase()} (unexpected — check math)`,
    naiveSucceeded ? 'error' : 'info'
  );

  // ── MuSig2 key aggregation with rogue key ──
  log('  Running MuSig2 key aggregation with [X1, X2_rogue]…', 'warning');
  const agg = await keyAggregation([X1, X2_rogue]);

  log(`  MuSig2 coeff a1 = ${agg.coefficients[0].toString(16).toUpperCase()}`, 'warning');
  log(`  MuSig2 coeff a2 = ${agg.coefficients[1].toString(16).toUpperCase()}`, 'warning');
  log(`  MuSig2 X̃        = ${agg.X_tilde.toString(16).toUpperCase()}`, 'warning');
  log(`  Target T         = ${T.toString(16).toUpperCase()}`, 'warning');

  const attackFailed = agg.X_tilde !== T;
  log(
    attackFailed
      ? `✅ MUSIG2: ATTACK FAILED — X̃ (${agg.X_tilde.toString(16).toUpperCase()}) ≠ T — the rogue key technique is neutralised!`
      : `❌ MUSIG2: Unexpected — X̃ equals target (this should not happen with correct coefficients)`,
    attackFailed ? 'success' : 'error'
  );

  log('  WHY IT WORKS: MuSig2 multiplies each X_i^{a_i} where a_i = H(L, X_i).', 'info');
  log('  The attacker cannot predict a1 and a2 before committing to X2_rogue,', 'info');
  log('  so the product X1^a1 · X2_rogue^a2 no longer equals T.', 'info');
  log('═══════════════════════════════════════', 'warning');

  showStatus(
    attackFailed ? '✅ MuSig2 defeated the rogue key attack' : '❌ Unexpected result',
    attackFailed ? 'success' : 'error'
  );
}

/* ─────────────────────────────────────────────
   RESET
   ───────────────────────────────────────────── */

async function reset() {
  document.getElementById('log').innerHTML = '';
  document.getElementById('msgInput').value = 'MuSig2 Demo';
  STATE.message = 'MuSig2 Demo';
  showStatus('', null);
  document.getElementById('sigR').textContent = '—';
  document.getElementById('sigS').textContent = '—';
  log('↺ Reset — reinitialising keys…', 'info');
  await initKeys();
}

/* ─────────────────────────────────────────────
   RENDER CARDS
   ───────────────────────────────────────────── */

function fmt(val) {
  if (val === null || val === undefined) return '—';
  const hex = val.toString(16).toUpperCase();
  return hex.length > 8 ? hex.slice(0, 8) + '…' : hex;
}

function renderCards() {
  const container = document.getElementById('cardsRow');

  // Build cards on first call, update spans on subsequent calls
  if (container.children.length === 0) {
    for (let i = 0; i < STATE.signers.length; i++) {
      const s = STATE.signers[i];
      const card = document.createElement('div');
      card.className = 'card';
      card.id = `card-${i}`;
      card.innerHTML = `
        <div class="card-name">${s.name}</div>
        <div class="card-row"><span class="lbl">pub:</span><span class="val" id="c${i}-X">—</span></div>
        <div class="card-row"><span class="lbl">R₁: </span><span class="val" id="c${i}-R1">—</span></div>
        <div class="card-row"><span class="lbl">R₂: </span><span class="val" id="c${i}-R2">—</span></div>
        <div class="card-row"><span class="lbl">s:  </span><span class="val" id="c${i}-s">—</span></div>
      `;
      container.appendChild(card);
    }
  }

  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];
    document.getElementById(`c${i}-X`).textContent  = fmt(s.X);
    document.getElementById(`c${i}-R1`).textContent = fmt(s.R1);
    document.getElementById(`c${i}-R2`).textContent = fmt(s.R2);
    document.getElementById(`c${i}-s`).textContent  = fmt(s.s);
  }
}

/* ─────────────────────────────────────────────
   LOGGING
   ───────────────────────────────────────────── */

function log(msg, type = 'info') {
  const container = document.getElementById('log');
  const now = new Date();
  const ts = [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map(n => String(n).padStart(2, '0'))
    .join(':');
  const div = document.createElement('div');
  div.className = `log-${type}`;
  div.textContent = `[${ts}] ${msg}`;
  container.appendChild(div);

  // Keep max 100 entries
  while (container.children.length > 100) {
    container.removeChild(container.firstChild);
  }
  container.scrollTop = container.scrollHeight;
}

/* ─────────────────────────────────────────────
   STATUS BADGE
   ───────────────────────────────────────────── */

function showStatus(text, type) {
  const badge = document.getElementById('statusBadge');
  if (!text || !type) {
    badge.style.display = 'none';
    badge.className = '';
    badge.textContent = '';
    return;
  }
  badge.textContent = text;
  badge.className = `status-${type}`;
  badge.style.display = 'block';
}

/* ─────────────────────────────────────────────
   BUTTON STATE
   ───────────────────────────────────────────── */

function updateButtons() {
  const ph = STATE.phase;
  document.getElementById('btn-round1').disabled = (ph !== 'INIT');
  document.getElementById('btn-round2').disabled = (ph !== 'ROUND1');
  document.getElementById('btn-agg').disabled    = (ph !== 'ROUND2');
  document.getElementById('btn-verify').disabled = (ph !== 'AGGREGATED' && ph !== 'VERIFIED');
  // btn-attack and btn-reset are always enabled
}

/* ─────────────────────────────────────────────
   BOOT
   ───────────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', async () => {
  await initKeys();

  const wrap = fn => async () => { try { await fn(); } catch (err) { log(err.message, 'error'); } };

  document.getElementById('btn-round1').addEventListener('click', wrap(round1));
  document.getElementById('btn-round2').addEventListener('click', wrap(round2));
  document.getElementById('btn-agg').addEventListener('click',    wrap(aggregateSig));
  document.getElementById('btn-verify').addEventListener('click', wrap(verify));
  document.getElementById('btn-attack').addEventListener('click', wrap(rogueKeyAttack));
  document.getElementById('btn-reset').addEventListener('click',  wrap(reset));

  document.getElementById('msgInput').addEventListener('input', async (e) => {
    STATE.message = e.target.value;
    if (STATE.phase === 'AGGREGATED' || STATE.phase === 'VERIFIED') {
      try { await verify(); } catch (err) { log(err.message, 'error'); }
    }
  });
});
