# 🔐 MuSig2 Visual Lab — Project Details

![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue)
![No Dependencies](https://img.shields.io/badge/Dependencies-None-green)
![BIP 327](https://img.shields.io/badge/Standard-BIP%20327-orange)
![Educational](https://img.shields.io/badge/Purpose-Educational-purple)

---

## 📌 What Is This Project?

**MuSig2 Visual Lab** is an interactive, browser-based educational simulation of the
**MuSig2 multi-signature cryptographic protocol** (Bitcoin BIP 327). It allows four
virtual participants — **Max, Lucie, Alicia, and Rahul** — to jointly produce a single
standard Schnorr signature, with every intermediate calculation displayed step-by-step
in the browser and in a Python terminal.

The project answers two fundamental cryptographic questions in a visual, hands-on way:

1. **Can multiple people jointly sign a message without trusting any coordinator?**
   → Yes — MuSig2 achieves this in just 2 rounds of communication.

2. **Can a dishonest participant cheat and control the group key?**
   → Not with MuSig2 — binding coefficients make rogue-key attacks computationally
   infeasible without breaking the Discrete Logarithm Problem.

> ⚠️ **This is a teaching tool only.** It uses a 14-bit toy prime group (p=10007)
> so every value fits in a 4-digit number and can be verified by hand. Never use
> this code in production.

---

## 👥 Demo Group

| Role | Name | Participant In Simulation |
|---|---|---|
| Signer 1 | **Max** | 🧑‍💻 |
| Signer 2 | **Lucie** | 👩‍🔬 |
| Signer 3 | **Alicia** | 👩‍💼 |
| Signer 4 | **Rahul** | 🧑‍🔐 |

**Live Demo (Vercel):** [https://musig2visuallab.vercel.app/](https://musig2visuallab.vercel.app/)
**GitHub:** [github.com/srahul04/MuSig2-Visual-Lab](https://github.com/srahul04/MuSig2-Visual-Lab)
**Standard:** BIP 327 / IACR ePrint 2020/1261
**Subject:** Cryptography — Final Project Demo

---

## 🧰 Tech Stack

| Component | Technology | Reason |
|---|---|---|
| Python backend | Pure stdlib (`hashlib`, `secrets`, `json`) | Zero pip dependencies — runs anywhere |
| Browser frontend | Vanilla HTML + CSS + JavaScript | No React/Vue — static, works offline |
| Cryptographic math | Browser `crypto.subtle` SHA-256 + BigInt | Built-in, no library needed |
| Deployment | Static site (GitHub Pages) | No server, no CI pipeline needed |

---

## 📂 File Structure

```
MuSig2-Visual-Lab/
│
├── index.html          Browser entry point — all CSS inline, loads sim.js
├── sim.js              Full client-side MuSig2 protocol in BigInt JS
│                       (key gen, aggregation, 2 rounds, verify, attack demo)
│
├── musig2_sim.py       Pure Python implementation — 10 printed steps
│                       (keygen → key aggregation → nonces → sign → verify)
├── attack_demo.py      CLI rogue key attack: Naive BROKEN, MuSig2 SAFE
│
├── project_details.md  This file — A-Z documentation for the demo
├── README.md           Quick-start, deploy guide, protocol math overview
│
└── .gitignore          Excludes __pycache__, slides.md
```

---

## 🚀 How to Run — Quick Start

### Option A: Browser (zero install)

```bash
# Just open the HTML file in any modern browser
# Windows PowerShell:
Start-Process "index.html"

# macOS:
open index.html

# Or drag index.html into Chrome / Firefox / Edge
```

The whole protocol runs client-side. No server, no Python needed.

### Option B: Python CLI (full terminal walkthrough)

```bash
# Requires Python 3.10+, no pip packages
cd MuSig2-Visual-Lab

# Full 10-step ceremony with every calculation printed:
python musig2_sim.py

# Rogue Key Attack demo (naive vs MuSig2):
python attack_demo.py
```

### Option C: GitHub Pages (live deployment)

1. Push repository to GitHub (index.html must be in root)
2. Go to **Settings → Pages → Source: main / (root)**
3. Live URL: `https://srahul04.github.io/MuSig2-Visual-Lab/`

---

## 🔢 Protocol Walkthrough — All 10 Steps

### Group Parameters (toy group for readability)

```
p = 10007   Safe prime (2 * 5003 + 1, 14-bit — intentionally tiny)
g = 25      Generator of the prime-order subgroup (25^5003 mod 10007 == 1)
q = 5003    Prime subgroup order
H           SHA-256 → int mod q  (models a random oracle)
```

### Step 1 — Key Generation

Each signer i derives a deterministic private key x_i and computes a public key X_i:

```
x_i = H(seed_i)          # private scalar in [1, q)
X_i = g^x_i mod p        # public group element
```

### Step 2 — Key Aggregation (MuSig2 binding)

```
L   = H(sort([X_1, X_2, X_3, X_4]))     # hash of all public keys
a_i = H(L, X_i)                          # per-signer binding coefficient
X̃  = ∏ X_i^a_i mod p                   # MuSig2 aggregate key
```

The binding coefficient prevents the Rogue Key Attack (see below).

### Step 3 — Nonce Generation (Round 1)

Each signer picks two independent random nonces:

```
r1_i, r2_i  ←  random in [1, q)
R1_i = g^r1_i mod p        # nonce commitment 1
R2_i = g^r2_i mod p        # nonce commitment 2

Broadcast: (R1_i, R2_i)
```

### Step 4 — Nonce Aggregation

```
R1_agg = ∏ R1_i mod p
R2_agg = ∏ R2_i mod p
```

### Step 5 — Nonce Binding Coefficient

```
b = H(R1_agg, R2_agg, X̃, message)       # session-specific, computed after Round 1
```

### Step 6 — Session Nonce

```
R = R1_agg · R2_agg^b mod p
```

### Step 7 — Schnorr Challenge

```
e = H(R, X̃, message)
```

### Step 8 — Partial Signatures (Round 2)

Each signer computes their partial scalar:

```
s_i = (r1_i + b · r2_i + e · a_i · x_i) mod q
```

### Step 9 — Signature Aggregation

```
s = Σ s_i mod q
Final signature: σ = (R, s)
```

### Step 10 — Verification

Standard Schnorr check (identical to single-signer verification!):

```
e   = H(R, X̃, message)
LHS = g^s mod p
RHS = R · X̃^e mod p
Valid ⟺ LHS == RHS
```

**Why it works algebraically:**

```
g^s = g^(Σ s_i)
    = ∏ g^(r1_i + b·r2_i) · ∏ g^(e·a_i·x_i)
    = R1_agg · R2_agg^b · X̃^e
    = R · X̃^e   ✓
```

---

## ⚔️ The Rogue Key Attack — Explained

### What is it?

In a naive multi-signature scheme where the aggregate key is simply X_agg = X₁ · X₂,
a malicious participant can craft their public key to cancel out the honest participant's key.

### How the Attack Works (Naive Scheme)

```
Honest signer:  Max  with public key X1 = g^x1
Attacker:       Rahul wants aggregate == T  (where he knows t = log_g T)

Rogue key:  X2_rogue = T · X1⁻¹ mod p
Naive agg:  X1 · X2_rogue = X1 · T · X1⁻¹ = T    ← Rahul controls the key!
```

Rahul can now sign any message alone as "both signers" using private key t.
Max is completely locked out of his own funds.

### Why MuSig2 Defeats It

```
MuSig2 agg:  X̃ = X1^a1 · X2_rogue^a2 mod p
             a1 = H(L, X1)
             a2 = H(L, X2_rogue)   where L = H(sorted [X1, X2_rogue])

For Rahul's attack to work, he needs: X2_rogue^a2 = T · X1^(-a1)
But a2 = H(L, X2_rogue) — it depends on X2_rogue.
Choosing X2_rogue requires knowing a2.
Knowing a2 requires X2_rogue to be fixed first.

→ Circular dependency — infeasible without solving Discrete Log.
```

---

## 🔄 Browser UI — What You Are Seeing

| Section | What It Shows |
|---|---|
| **Section 1 — Signers** | 4 participant cards. Public keys appear on load. Nonces appear after Round 1. Partial signatures appear after Round 2. |
| **Section 2 — Group Key** | The combined aggregate key X̃ computed from all 4 public keys. This is the key that verifies the final signature. |
| **Section 3 — Message** | The text being signed. Edit it after verification to see the signature fail. |
| **Section 4 — Protocol Steps** | 3 sequential buttons with descriptions. Each is locked until the previous is done. Progress bar tracks completion. |
| **Section 5 — Final Signature** | Displays (R, s) after aggregation. R is a group element; s is a scalar. |
| **Status Badge** | Big green ✅ (valid) or red ❌ (invalid/tampered) after verification. |
| **Attack Demo** | Side-by-side comparison of Naive (broken) vs MuSig2 (safe) aggregation. |
| **Activity Log** | Live hex-value stream of every computation. Use this to verify the math by hand. |

---

## ✅ Acceptance Criteria Checklist

```
 ✅  python musig2_sim.py    → Ends with "✓ All checks passed"
 ✅  python attack_demo.py  → NAIVE: BROKEN  |  MUSIG2: SAFE
 ✅  Open index.html:
      ✅  Round 1 → R₁ and R₂ appear on all 4 cards (green values)
      ✅  Round 2 → partial sᵢ appears on all 4 cards (purple values)
      ✅  Aggregate → (R, s) displayed in signature panel
      ✅  Verify → 🟢 "✅ SIGNATURE VALID" green status badge
      ✅  Edit message → 🔴 "❌ SIGNATURE INVALID" red badge (live re-verify)
      ✅  Attack Demo → log shows NAIVE BROKEN and MUSIG2 SAFE
      ✅  Reset → all cards clear, protocol restarts cleanly
      ✅  Error handling → friendly messages for wrong button order
 ✅  Zero pip installs required (Python stdlib: hashlib, secrets, json only)
 ✅  Zero CDN / npm dependencies (vanilla JS, crypto.subtle built-in)
```

---

## ⚠️ Security Disclaimer

> [!CAUTION]
> **This project is for education only.**
>
> - Prime group uses **p = 10007** — a 14-bit number. Real implementations use 256-bit (secp256k1). The toy group can be broken in milliseconds.
> - Nonces in `sim.js` use `crypto.getRandomValues()` and `musig2_sim.py` uses `secrets.randbelow()`, but the tiny 14-bit group order is for education only.
> - **No constant-time operations** — vulnerable to timing side-channel attacks.
> - No serialisation hardening, no input validation beyond basic range checks.
>
> For production use, refer to the [BIP 327 reference implementation](https://github.com/bitcoin/bips/blob/master/bip-0327).

---

## ❓ Frequently Asked Questions

**Q: What is a multi-signature?**
A multi-signature scheme lets multiple independent parties jointly produce one single valid signature. No party can sign alone (in an n-of-n scheme). The final output is indistinguishable from a single-signer signature — same size, same verification algorithm.

**Q: Why can't we just add signatures together?**
Naive addition is broken by the Rogue Key Attack. A malicious signer can craft a public key that cancels out all honest keys and gives them solo control over the aggregate. MuSig2's binding coefficients fix this by creating a circular dependency an attacker cannot break.

**Q: Who created MuSig2?**
Jonas Nick, Tim Ruffing, and Yannick Seurin — published as IACR ePrint 2020/1261 (2021). Now standardised as Bitcoin BIP 327, deployed on the Bitcoin mainnet via Tapscript.

**Q: How does Round 1 prevent the concurrent session attack?**
In a 1-round scheme an attacker opens k parallel sessions simultaneously (Wagner's birthday attack) and steers nonces toward a forgery. MuSig2 uses 2 nonces per signer; a session-specific coefficient b = H(R₁_agg, R₂_agg, X̃, msg) is computed only after all nonce commitments are locked in Round 1. The attacker cannot predict b, so cannot steer nonces. Two nonces + one binding coefficient = security without a third round.

**Q: Where is MuSig2 used today?**
Bitcoin mainnet (Tapscript), Lightning Network channels, Taproot multisig wallets, hardware wallet firmware (Ledger, Trezor experiments). It is the de-facto standard for Bitcoin multi-party signing.

**Q: Is the final signature larger than a normal one?**
Exactly the same size. (R, s) = 64 bytes in BIP 340 encoding. The verifier runs one scalar multiplication and one group check — identical cost to any other Schnorr signature.

---

## 📚 References

| Resource | URL |
|---|---|
| **MuSig2 Paper (Local PDF)** — Nick, Ruffing, Seurin (2021) | [2020-1261.pdf](./2020-1261.pdf) / https://eprint.iacr.org/2020/1261 |
| **BIP 327** — MuSig2 for BIP340-compatible Multi-Signatures | https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki |
| **BIP 340** — Schnorr Signatures for secp256k1 | https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki |
| **Wagner's Attack** — Generalised Birthday Problem (2002) | https://link.springer.com/chapter/10.1007/3-540-45708-9_19 |
| **FROST** — Flexible Round-Optimised Schnorr Threshold Signatures | https://eprint.iacr.org/2020/852 |
