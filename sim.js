/* ==========================================================
   MuSig2 Visual Lab — sim.js
   Vanilla JS + BigInt arithmetic.  No external dependencies.
   Fully self-contained: runs directly from index.html in any
   modern browser that supports crypto.subtle + BigInt.
   ========================================================== */

'use strict';

/* ── Group parameters (safe prime p=2q+1, prime-order subgroup q, generator g=25) ── */
const p = 10007n, g = 25n, q = 5003n;

/* ── Signer roster — order matches the 4 cards in HTML ── */
const SIGNER_DEFS = [
  { name: 'Max',    seed: 'maximus-seed' },
  { name: 'Lucie',  seed: 'lucie-seed'   },
  { name: 'Alicia', seed: 'alicia-seed'  },
  { name: 'Rahul',  seed: 'rahul-seed'   },
];

/* ═══════════════════════════════════════════════════════════
   MATH HELPERS
   ═══════════════════════════════════════════════════════════ */

/** Fast binary exponentiation: base^exp mod m (BigInt). */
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

/** Modular inverse via Fermat's little theorem (m must be prime). */
function modinv(a, m) { return modpow(a, m - 2n, m); }

/** Cryptographically secure random scalar in [1, q). */
function randomScalar() {
  const buf = new Uint32Array(1);
  const limit = 0x100000000 - (0x100000000 % Number(q - 1n));
  let r;
  do {
    crypto.getRandomValues(buf);
    r = buf[0];
  } while (r >= limit);
  return BigInt(r % Number(q - 1n)) + 1n;
}

/**
 * SHA-256 hash of all arguments joined by "|".
 * Returns 8-byte big-endian BigInt reduced mod q.
 * Never returns 0 (falls back to 1).
 */
async function H(...args) {
  const str = args.map(String).join('|');
  const encoded = new TextEncoder().encode(str);
  const hashBuf = await crypto.subtle.digest('SHA-256', encoded);
  const bytes = new Uint8Array(hashBuf).slice(0, 8);
  let val = 0n;
  for (const b of bytes) val = (val << 8n) | BigInt(b);
  val = val % q;
  return val === 0n ? 1n : val;
}

/* ═══════════════════════════════════════════════════════════
   KEY AGGREGATION
   ═══════════════════════════════════════════════════════════ */

/**
 * MuSig2 key aggregation with coefficient binding.
 * L = H(sorted pubkeys)
 * aᵢ = H(L, Xᵢ)   (binding coefficient per signer)
 * X̃  = ∏ Xᵢ^aᵢ mod p
 */
async function keyAggregation(pubkeys) {
  const sorted = [...pubkeys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const L_str = sorted.map(String).join('|');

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

/* ═══════════════════════════════════════════════════════════
   APPLICATION STATE
   ═══════════════════════════════════════════════════════════ */

const STATE = {
  phase:        'INIT',      // INIT | ROUND1 | ROUND2 | AGGREGATED | VERIFIED
  message:      'MuSig2 Demo',
  signers:      [],          // [{name, x, X, r1, R1, r2, R2, s}, ...]
  coefficients: [],          // [a0, a1, a2, a3]
  X_tilde:      null,
  R1_agg:       null,
  R2_agg:       null,
  b:            null,
  R:            null,
  signature:    null,        // {R, s}
};

/* ── Progress bar: phase → completion % ── */
const PHASE_PCT = { INIT: 0, ROUND1: 25, ROUND2: 50, AGGREGATED: 75, VERIFIED: 100 };

/* ═══════════════════════════════════════════════════════════
   UI HELPERS
   ═══════════════════════════════════════════════════════════ */

/** Format BigInt as decimal + short hex for projector clarity. */
function fmt(val) {
  if (val === null || val === undefined) return '—';
  return `${val.toString()} (0x${val.toString(16).toUpperCase()})`;
}

/** Append a line to the activity log. Pass '' for a blank spacer line. */
function log(msg, type = 'info') {
  const container = document.getElementById('log');
  if (!container) return;
  if (!msg) { container.appendChild(document.createElement('br')); return; }
  const now = new Date();
  const ts = [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map(n => String(n).padStart(2, '0')).join(':');
  const div = document.createElement('div');
  div.className = type === 'step' ? 'log-step' : `log-${type}`;
  div.textContent = type === 'step' ? msg : `[${ts}]  ${msg}`;
  container.appendChild(div);
  while (container.children.length > 200) container.removeChild(container.firstChild);
  container.scrollTop = container.scrollHeight;
}

/** Show or clear the status badge below the signature panel. */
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
  badge.innerHTML = `
    <div class="badge-title">${text}</div>
    ${desc ? `<div class="badge-desc">${desc}</div>` : ''}
  `;
  badge.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/** Update the horizontal progress bar. */
function updateProgress() {
  const pct = PHASE_PCT[STATE.phase] || 0;
  const el = document.getElementById('progressFill');
  if (el) el.style.width = pct + '%';
}

/** Update visual state of step rows (active / done / locked). */
function updateStepRows() {
  const ph = STATE.phase;
  const rows = [
    { id: 'step-row-1', active: ph === 'INIT',   done: ['ROUND1','ROUND2','AGGREGATED','VERIFIED'].includes(ph) },
    { id: 'step-row-2', active: ph === 'ROUND1', done: ['ROUND2','AGGREGATED','VERIFIED'].includes(ph) },
    { id: 'step-row-3', active: ph === 'ROUND2', done: ['AGGREGATED','VERIFIED'].includes(ph) },
  ];
  for (const r of rows) {
    const el = document.getElementById(r.id);
    if (!el) continue;
    el.className = 'step-row ' + (r.done ? 'done' : r.active ? 'active' : 'locked');
  }
}

/** Enable/disable action buttons based on current phase. */
function updateButtons() {
  const ph = STATE.phase;
  const setDisabled = (id, disabled) => {
    const el = document.getElementById(id);
    if (el && !el.classList.contains('busy')) el.disabled = disabled;
  };
  setDisabled('btn-round1', ph !== 'INIT');
  setDisabled('btn-round2', ph !== 'ROUND1');
  setDisabled('btn-agg',    ph !== 'ROUND2');
  setDisabled('btn-verify', ph !== 'AGGREGATED' && ph !== 'VERIFIED');
}

/** Mark a button as "busy" (loading state) while async work is in flight. */
function setBusy(id, busy) {
  const el = document.getElementById(id);
  if (!el) return;
  if (busy) {
    el.dataset.orig = el.textContent;
    el.textContent = '⏳  Working…';
    el.disabled = true;
    el.classList.add('busy');
  } else {
    el.textContent = el.dataset.orig || el.textContent;
    el.classList.remove('busy');
  }
}

/** Throw a friendly user-facing error if the current phase doesn't match. */
function requirePhase(needed, action) {
  if (STATE.phase !== needed) {
    const hint = {
      INIT:       'Please click "🎲 Round 1: Generate Nonces" first.',
      ROUND1:     'Round 1 is done — please click "✍️ Partial Sign" next.',
      ROUND2:     'Round 2 is done — please click "🔗 Aggregate" next.',
      AGGREGATED: 'Signature is ready — click "✅ Verify Signature".',
      VERIFIED:   'Already complete — click "↺ Reset" to start again.',
    };
    throw new Error(`Cannot ${action} right now. ${hint[STATE.phase] || 'Try resetting with the ↺ button.'}`);
  }
}

/* ═══════════════════════════════════════════════════════════
   RENDER PARTICIPANT CARDS
   Cards are pre-built in HTML; this function only updates values.
   ═══════════════════════════════════════════════════════════ */

function setCardVal(id, text, cls) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = 'card-val ' + (cls || 'v-pubkey');
}

function renderCards() {
  for (let i = 0; i < STATE.signers.length; i++) {
    const s = STATE.signers[i];

    // Public key — always available after initKeys
    if (s.X !== null) {
      setCardVal(`c${i}-X`, fmt(s.X), 'v-pubkey');
    }

    // Nonce commitments — available after Round 1
    if (s.R1 !== null) {
      setCardVal(`c${i}-R1`, fmt(s.R1), 'v-nonce');
    } else {
      setCardVal(`c${i}-R1`, '— (click Round 1 to generate)', 'v-empty');
    }
    if (s.R2 !== null) {
      setCardVal(`c${i}-R2`, fmt(s.R2), 'v-nonce');
    } else {
      setCardVal(`c${i}-R2`, '— (click Round 1 to generate)', 'v-empty');
    }

    // Partial signature — available after Round 2
    if (s.s !== null) {
      setCardVal(`c${i}-s`, fmt(s.s), 'v-sig');
    } else {
      setCardVal(`c${i}-s`, '— (click Round 2 to compute)', 'v-empty');
    }
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL — STEP 0: INITIALISE KEYS
   ═══════════════════════════════════════════════════════════ */

async function initKeys() {
  STATE.signers      = [];
  STATE.coefficients = [];
  STATE.X_tilde      = null;
  STATE.R1_agg       = null;
  STATE.R2_agg       = null;
  STATE.b            = null;
  STATE.R            = null;
  STATE.signature    = null;
  STATE.phase        = 'INIT';

  try {
    // Derive deterministic key pairs from seeds
    for (const def of SIGNER_DEFS) {
      let x = await H(def.seed);
      if (x === 0n) x = 1n;
      const X = modpow(g, x, p);
      STATE.signers.push({ name: def.name, x, X, r1: null, R1: null, r2: null, R2: null, s: null });
    }

    // MuSig2 key aggregation
    const pubkeys = STATE.signers.map(s => s.X);
    const agg = await keyAggregation(pubkeys);
    STATE.X_tilde      = agg.X_tilde;
    STATE.coefficients = agg.coefficients;

    // Update aggregate key display
    const aggEl = document.getElementById('aggKey');
    if (aggEl) aggEl.textContent = fmt(STATE.X_tilde);

    renderCards();
    updateButtons();
    updateStepRows();
    updateProgress();
    showStatus('', null);

    const sigR = document.getElementById('sigR');
    const sigS = document.getElementById('sigS');
    if (sigR) sigR.textContent = '— (not yet computed)';
    if (sigS) sigS.textContent = '— (not yet computed)';

    log(`🔑  Keys initialised (p=${p}, g=${g}, q=${q}). Aggregate key X̃ = 0x` + STATE.X_tilde.toString(16).toUpperCase(), 'info');
    for (let i = 0; i < STATE.signers.length; i++) {
      const s = STATE.signers[i];
      log(`    ${s.name.padEnd(6)}: X = ${fmt(s.X)}  ·  binding coeff a = ${fmt(STATE.coefficients[i])}`, 'info');
    }
    log('✔  Ready — click "🎲 Round 1: Generate Nonces" to begin the protocol.', 'success');

  } catch (err) {
    log('❌  Initialisation failed: ' + err.message, 'error');
    showStatus('❌ Initialisation Error', 'error', 'Could not compute keys. Please refresh the page.');
    throw err;
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL — STEP 1: ROUND 1 — NONCE GENERATION
   ═══════════════════════════════════════════════════════════ */

async function round1() {
  requirePhase('INIT', 'generate nonces');

  // Capture message before any async work
  const msg = document.getElementById('msgInput').value.trim();
  if (!msg) throw new Error('The message field is empty. Please type something to sign before continuing.');
  STATE.message = msg;

  setBusy('btn-round1', true);
  try {
    log('', 'info');
    log('═══════  🎲 ROUND 1 — NONCE GENERATION  ═══════', 'step');
    log('Each signer independently picks 2 secret random scalars and publishes their group commitments.', 'info');
    log('Formula: rᵢ ← random in [1, q)   then   Rⱼᵢ = g^rⱼᵢ mod p', 'info');
    log('', 'info');

    for (const signer of STATE.signers) {
      signer.r1 = randomScalar();
      signer.R1 = modpow(g, signer.r1, p);
      signer.r2 = randomScalar();
      signer.R2 = modpow(g, signer.r2, p);
      signer.s  = null;
      log(`    ${signer.name.padEnd(6)}: R₁ = ${fmt(signer.R1)}   R₂ = ${fmt(signer.R2)}`, 'info');
    }

    STATE.phase = 'ROUND1';
    renderCards();
    updateButtons();
    updateStepRows();
    updateProgress();
    showStatus('✔  Round 1 Complete', 'warning', 'All 4 nonce commitments broadcast. Click "✍️ Partial Sign" to continue.');
    log('', 'info');
    log('✔  Round 1 complete — all 4 signers have broadcast (R₁, R₂). No secrets revealed yet.', 'success');

  } finally {
    setBusy('btn-round1', false);
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL — STEP 2: ROUND 2 — PARTIAL SIGNING
   ═══════════════════════════════════════════════════════════ */

async function round2() {
  requirePhase('ROUND1', 'compute partial signatures');
  setBusy('btn-round2', true);

  try {
    log('', 'info');
    log('═══════  ✍️  ROUND 2 — PARTIAL SIGNING  ═══════', 'step');
    log('All nonce commitments are now known and locked. Computing binding coefficient b, then each signer adds their piece.', 'info');
    log('', 'info');

    // Aggregate nonce commitments
    STATE.R1_agg = STATE.signers.reduce((acc, s) => acc * s.R1 % p, 1n);
    STATE.R2_agg = STATE.signers.reduce((acc, s) => acc * s.R2 % p, 1n);
    log(`    R₁_agg = ∏ R₁ᵢ mod p = ${fmt(STATE.R1_agg)}`, 'info');
    log(`    R₂_agg = ∏ R₂ᵢ mod p = ${fmt(STATE.R2_agg)}`, 'info');

    // Nonce-binding coefficient
    STATE.b = await H(STATE.R1_agg, STATE.R2_agg, STATE.X_tilde, STATE.message);
    if (STATE.b === 0n) STATE.b = 1n;
    log(`    b = H(R₁_agg, R₂_agg, X̃, msg) = ${fmt(STATE.b)}  ← locks the nonces to this session`, 'info');

    // Session nonce
    STATE.R = STATE.R1_agg * modpow(STATE.R2_agg, STATE.b, p) % p;
    log(`    R = R₁_agg · R₂_agg^b mod p = ${fmt(STATE.R)}`, 'info');

    // Schnorr challenge
    let e = await H(STATE.R, STATE.X_tilde, STATE.message);
    if (e === 0n) e = 1n;
    log(`    e = H(R, X̃, "${STATE.message}") = ${fmt(e)}  ← Schnorr challenge`, 'info');
    log('', 'info');

    // Partial signatures
    for (let i = 0; i < STATE.signers.length; i++) {
      const s   = STATE.signers[i];
      const a_i = STATE.coefficients[i];
      s.s = ((s.r1 + STATE.b * s.r2 + e * a_i * s.x) % q + q) % q;
      log(`    ${s.name.padEnd(6)}: sᵢ = r₁ + b·r₂ + e·aᵢ·xᵢ mod q = ${fmt(s.s)}`, 'info');
    }

    STATE.phase = 'ROUND2';
    renderCards();
    updateButtons();
    updateStepRows();
    updateProgress();
    showStatus('✔  Round 2 Complete', 'warning', 'Partial signatures computed. Click "🔗 Aggregate Signature" to combine them.');
    log('', 'info');
    log('✔  Round 2 complete — 4 partial signatures ready to aggregate.', 'success');

  } finally {
    setBusy('btn-round2', false);
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL — STEP 3: AGGREGATE SIGNATURE
   ═══════════════════════════════════════════════════════════ */

async function aggregateSig() {
  requirePhase('ROUND2', 'aggregate signatures');
  setBusy('btn-agg', true);

  try {
    log('', 'info');
    log('═══════  🔗  SIGNATURE AGGREGATION  ═══════', 'step');
    log('Sum all partial signatures: s = Σ sᵢ mod q', 'info');
    log('', 'info');

    const s = STATE.signers.reduce((acc, signer) => (acc + signer.s) % q, 0n);
    STATE.signature = { R: STATE.R, s };

    const partialsStr = STATE.signers.map(sn => fmt(sn.s)).join(' + ');
    log(`    ${partialsStr}`, 'info');
    log(`    s (mod q) = ${fmt(s)}`, 'info');
    log('', 'info');
    log(`    Final signature σ = ( R = ${fmt(STATE.signature.R)},  s = ${fmt(STATE.signature.s)} )`, 'success');

    // Update signature display
    const sigR = document.getElementById('sigR');
    const sigS = document.getElementById('sigS');
    if (sigR) {
      sigR.textContent = fmt(STATE.signature.R);
      sigR.classList.add('has-value');
    }
    if (sigS) {
      sigS.textContent = fmt(STATE.signature.s);
      sigS.classList.add('has-value');
    }

    STATE.phase = 'AGGREGATED';
    updateButtons();
    updateStepRows();
    updateProgress();
    showStatus('🎉  Signature Ready!', 'warning', 'Click "✅ Verify Signature" to confirm it is valid, or edit the message to watch it fail.');
    log('✔  Aggregation complete. Click "✅ Verify Signature".', 'success');

  } finally {
    setBusy('btn-agg', false);
  }
}

/* ═══════════════════════════════════════════════════════════
   PROTOCOL — STEP 4: VERIFY
   ═══════════════════════════════════════════════════════════ */

async function verify() {
  if (STATE.phase !== 'AGGREGATED' && STATE.phase !== 'VERIFIED') {
    throw new Error('No signature to verify yet. Please complete all 3 steps first (Round 1 → Round 2 → Aggregate).');
  }
  if (!STATE.signature) {
    throw new Error('Signature data is missing. Please complete the protocol steps and try again.');
  }

  const msg = document.getElementById('msgInput').value;
  if (!msg.trim()) {
    showStatus('⚠️  Empty Message', 'error', 'Please type something in the message field before verifying.');
    log('⚠️  Verification skipped — message field is empty.', 'warning');
    return;
  }

  setBusy('btn-verify', true);
  try {
    log('', 'info');
    log('═══════  ✅  SIGNATURE VERIFICATION  ═══════', 'step');
    log(`Verifying for message: "${msg}"`, 'info');
    log('Math check: Does  g^s  ≡  R · X̃^e  (mod p) ?', 'info');
    log('', 'info');

    let e = await H(STATE.signature.R, STATE.X_tilde, msg);
    if (e === 0n) e = 1n;

    const lhs = modpow(g, STATE.signature.s, p);
    const rhs = STATE.signature.R * modpow(STATE.X_tilde, e, p) % p;

    log(`    Challenge e = H(R, X̃, msg)  = ${fmt(e)}`, 'info');
    log(`    LHS  g^s                     = ${fmt(lhs)}`, 'info');
    log(`    RHS  R · X̃^e                = ${fmt(rhs)}`, 'info');
    log('', 'info');

    const valid = (lhs === rhs);

    if (valid) {
      log('    ✅  MATCH — LHS equals RHS. Signature is VALID.', 'success');
      log('    All 4 signers approved this exact message. The math is consistent.', 'success');
      showStatus('✅  SIGNATURE VALID', 'success', 'All 4 signers approved this message. g^s = R·X̃^e ✓');
    } else {
      log('    ❌  MISMATCH — LHS ≠ RHS. Signature is INVALID.', 'error');
      log('    The message was changed after signing (or the signature was tampered with).', 'error');
      showStatus('❌  SIGNATURE INVALID', 'error', 'The message was changed after signing — proving cryptographic message binding!');
    }

    STATE.phase = 'VERIFIED';
    updateButtons();
    updateStepRows();
    updateProgress();

  } finally {
    setBusy('btn-verify', false);
  }
}

/* ═══════════════════════════════════════════════════════════
   SECURITY DEMO — ROGUE KEY ATTACK
   ═══════════════════════════════════════════════════════════ */

async function rogueKeyAttack() {
  setBusy('btn-attack', true);
  try {
    log('', 'info');
    log('═══════  ⚠️  ROGUE KEY ATTACK DEMO  ═══════', 'step');
    log('Scenario: Rahul acts as a malicious signer. He wants to control the aggregate key solo.', 'warning');
    log('', 'info');

    // Rahul's target: a group element for which he knows the discrete log (42)
    const T = modpow(g, 42n, p);
    log(`SETUP:  Rahul picks target T = g^42 mod p = ${fmt(T)}  (he knows the private key 42)`, 'warning');

    const X1 = STATE.signers[0].X;
    log(`        Max's honest public key X1 = ${fmt(X1)}`, 'warning');

    // Rogue key: X2 = T · X1⁻¹  so that  X1 · X2 = T
    const X2_rogue = T * modinv(X1, p) % p;
    log(`ATTACK: Rahul crafts rogue key X2 = T · X1⁻¹ mod p = ${fmt(X2_rogue)}`, 'warning');
    log('', 'info');

    /* ── Scenario 1: Naive aggregation ── */
    log('─── SCENARIO 1: Naive aggregation  (X_agg = X1 · X2 mod p) ───', 'warning');
    const naive_agg = X1 * X2_rogue % p;
    const naiveSucceeded = (naive_agg === T);
    log(`    Naive aggregate = ${fmt(naive_agg)}`, 'warning');
    log(`    Target T         = ${fmt(T)}`, 'warning');
    if (naiveSucceeded) {
      log('    ❌  NAIVE BROKEN — aggregate equals T! Rahul can sign anything as "both signers".', 'error');
    } else {
      log('    (Unexpected: naive scheme did not produce T — please check the math.)', 'info');
    }
    log('', 'info');

    /* ── Scenario 2: MuSig2 aggregation with same keys ── */
    log('─── SCENARIO 2: MuSig2 aggregation  (X̃ = X1^a1 · X2^a2 mod p) ───', 'warning');
    const agg = await keyAggregation([X1, X2_rogue]);
    log(`    Binding coeff a1 (Max's)   = ${fmt(agg.coefficients[0])}`, 'warning');
    log(`    Binding coeff a2 (Rahul's) = ${fmt(agg.coefficients[1])}`, 'warning');
    log(`    MuSig2 aggregate X̃         = ${fmt(agg.X_tilde)}`, 'warning');
    log(`    Target T                    = ${fmt(T)}`, 'warning');

    const attackFailed = (agg.X_tilde !== T);
    if (attackFailed) {
      log('    ✅  MUSIG2 SAFE — X̃ ≠ T. The rogue key technique is neutralised!', 'success');
      log('', 'info');
      log('WHY IT WORKS:', 'info');
      log('    a2 = H(L, X2_rogue) depends on L = H(all public keys), which depends on X2_rogue.', 'info');
      log('    To craft X2_rogue for the attack, Rahul needs a2. But a2 depends on X2_rogue.', 'info');
      log('    It is circular — solving it requires breaking the Discrete Logarithm Problem.', 'info');
    } else {
      log('    ❌  Unexpected: X̃ equals T. This should not happen with correct coefficients.', 'error');
    }

    log('', 'info');
    log('════════════════  SUMMARY  ════════════════', 'step');
    log(`    Naive  (X_agg = X1·X2):  ${naiveSucceeded  ? '❌  BROKEN  — Rahul controls the key!' : '✅  OK'}`, naiveSucceeded ? 'error' : 'success');
    log(`    MuSig2 (X̃  = X1^a1·X2^a2): ${attackFailed ? '✅  SAFE    — Attack defeated by binding coefficients' : '❌  BROKEN'}`, attackFailed ? 'success' : 'error');

    showStatus(
      attackFailed ? '✅  MuSig2 Defeated the Attack!' : '❌  Unexpected Result',
      attackFailed ? 'success' : 'error',
      attackFailed
        ? 'Binding coefficients make the rogue key technique mathematically infeasible.'
        : 'Check the implementation — this should not happen.'
    );

  } finally {
    setBusy('btn-attack', false);
  }
}

/* ═══════════════════════════════════════════════════════════
   RESET
   ═══════════════════════════════════════════════════════════ */

async function reset() {
  document.getElementById('log').innerHTML = '';
  document.getElementById('msgInput').value = 'MuSig2 Demo';
  STATE.message = 'MuSig2 Demo';
  showStatus('', null);

  // Clear signature values
  const sigR = document.getElementById('sigR');
  const sigS = document.getElementById('sigS');
  if (sigR) { sigR.textContent = '— (not yet computed)'; sigR.classList.remove('has-value'); }
  if (sigS) { sigS.textContent = '— (not yet computed)'; sigS.classList.remove('has-value'); }

  log('↺  Resetting — reinitialising keys…', 'info');
  await initKeys();
}

/* ═══════════════════════════════════════════════════════════
   ERROR WRAPPER & BOOT
   ═══════════════════════════════════════════════════════════ */

/** Wraps an async function with friendly error display. */
const safe = fn => async () => {
  try {
    await fn();
  } catch (err) {
    const msg = err.message || 'An unexpected error occurred.';
    log('❌  ' + msg, 'error');
    showStatus('❌  Something went wrong', 'error', msg);
    console.error('[MuSig2 Lab]', err);
  }
};

document.addEventListener('DOMContentLoaded', async () => {
  // Boot — initialise keys on page load
  await safe(initKeys)();

  // Intro loading -> interactive audience message prompt
  const overlay = document.getElementById('introOverlay');
  const loader  = document.getElementById('introLoader');
  const form    = document.getElementById('introForm');
  const introIn = document.getElementById('introMsgInput');
  if (overlay && loader && form) {
    setTimeout(() => {
      loader.style.display = 'none';
      form.classList.add('ready');
      if (introIn) introIn.focus();
    }, 850);

    document.querySelectorAll('.chip-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        if (introIn) introIn.value = btn.dataset.msg || '';
      });
    });

    const launchDemo = () => {
      const chosen = (introIn ? introIn.value.trim() : '') || 'MuSig2 Demo';
      const mainIn = document.getElementById('msgInput');
      if (mainIn) mainIn.value = chosen;
      STATE.message = chosen;
      log(`Session message set by viewer: "${chosen}"`, 'info');
      overlay.classList.add('hidden');
      setTimeout(() => { overlay.style.display = 'none'; }, 350);
    };

    const launchBtn = document.getElementById('btn-launch');
    if (launchBtn) launchBtn.addEventListener('click', launchDemo);
    if (introIn) {
      introIn.addEventListener('keydown', e => {
        if (e.key === 'Enter') launchDemo();
      });
    }
  }

  // Wire up buttons
  document.getElementById('btn-round1').addEventListener('click', safe(round1));
  document.getElementById('btn-round2').addEventListener('click', safe(round2));
  document.getElementById('btn-agg')   .addEventListener('click', safe(aggregateSig));
  document.getElementById('btn-verify').addEventListener('click', safe(verify));
  document.getElementById('btn-attack').addEventListener('click', safe(rogueKeyAttack));
  document.getElementById('btn-reset') .addEventListener('click', safe(reset));

  // Live re-verify on message change (once a signature exists)
  document.getElementById('msgInput').addEventListener('input', async e => {
    STATE.message = e.target.value;
    if (STATE.phase === 'AGGREGATED' || STATE.phase === 'VERIFIED') {
      await safe(verify)();
    }
  });
});
