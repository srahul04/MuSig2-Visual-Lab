# MuSig2 Visual Lab — Talk Slide Deck
### "MuSig2 Visual Lab: Interactive Multi-Signature Protocol Simulation"
**30-minute conference / classroom talk**

---

## Slide 1: Title & Team

**[Duration: 1 min]**

- **Title:** MuSig2 Visual Lab: Interactive Multi-Signature Protocol Simulation
- **Subtitle:** Understanding MuSig2 through clickable, visual cryptography
- Participants: Maximus · Lucie Chase · Alicia · Rahul
- **Credits:**
  - MuSig2 paper by Nick, Ruffing & Seurin (2021) — ePrint 2020/1261
  - Standardised as **BIP 327** (Bitcoin Improvement Proposal)
  - This tool: pedagogical implementation only

> **Speaker Notes:** Introduce yourself and your team. Stress immediately that this is a *teaching tool*, not a production cryptographic library. The group size (p=10007) is intentionally tiny — small enough to verify every arithmetic step by hand if you want to. We will walk through the protocol interactively in the demo, but first let's make sure everyone understands *why* MuSig2 exists and what problem it solves.

---

## Slide 2: Background & Motivation

**[Duration: 2 min]**

- **What is a multi-signature scheme?**
  - Multiple independent parties jointly produce a *single* valid signature
  - No trusted coordinator; each signer participates symmetrically
- **Real-world use cases:**
  - Bitcoin vault requiring 3-of-5 executives to approve a transfer
  - Corporate treasury: CFO + CEO + Legal must all sign
  - DeFi multisig wallets (Gnosis Safe, etc.)
  - Blockchain key ceremony ceremonies for root CA keys
- **The ideal goal:**
  - Aggregate n public keys → **1 combined public key**
  - Aggregate n partial signatures → **1 combined signature**
  - Verifier sees *nothing different* from a single-signer Schnorr signature
- **Naive approach (broken!):**
  - X_agg = X₁ · X₂ · … · Xₙ  (mod p)
  - s = s₁ + s₂ + … + sₙ  (mod q)

> **Speaker Notes:** Use the Bitcoin vault analogy — imagine a physical bank vault that requires 3 of 5 executives to insert their physical key simultaneously before the door opens. Each executive's key controls a *portion* of the lock mechanism. Multi-signature cryptography is the digital equivalent, but crucially, an observer watching from outside sees only one keyhole and one key, not five. That privacy property is what makes it so powerful for blockchain applications. The naive aggregation looks obvious — just multiply keys and add scalars — and it's tempting to think it would work. It doesn't. We'll see why on the next slide.

---

## Slide 3: The Rogue Key Attack

**[Duration: 3 min]**

- **Problem:** Naive key aggregation is completely broken
- **Setup — two signers:**
  - Maximus (honest): has private key x₁, public key X₁ = g^x₁ mod p
  - Rahul (attacker): wants to control the aggregate key solo
- **Rogue Key Attack — step by step:**
  1. Maximus publishes X₁
  2. Rahul picks a target key T (for which Rahul knows the private key t)
  3. Rahul computes: **X₂ = T · X₁⁻¹ mod p**  (this is Rahul's "public key")
  4. Rahul announces X₂ as his legitimate public key
- **Naive aggregate:**
  - X_agg = X₁ · X₂ = X₁ · (T · X₁⁻¹) = **T**
- **Result:** Rahul controls the entire aggregate key!
  - Rahul can sign *any message* for "both of them" using only t
  - Maximus never approves a single transaction — he's locked out of his own vault

> **Speaker Notes:** This is pure algebra — there's no fancy cryptography here. Draw it on the board: X₁ · (T / X₁) = T. The cancellation is trivial. The scary part is that this attack requires *no computation* beyond a single modular inverse. Any first-year algebra student can execute it. Proof-of-possession (each party proves they know their private key via a ZKP) can help in some settings, but it doesn't fully solve the problem without binding the aggregate to the full set of keys. That's exactly what MuSig2 does.

---

## Slide 4: Concurrent Session Attack on 1-Round MuSig

**[Duration: 3 min]**

- **1-Round MuSig:** Each signer sends nonce Rᵢ *together* with their partial signature — one round, faster, but insecure
- **Wagner's Generalised Birthday Attack:**
  - Attacker opens **k parallel signing sessions** with an honest signer (say, Rahul)
  - In each session j, the attacker submits a crafted nonce request
  - Rahul responds with partial signatures across all k sessions
  - Attacker *carefully chooses* nonce requests so Rahul's contributions combine to cancel out
  - **Result:** Attacker assembles a valid forgery — a signature Rahul never approved
- **Complexity:** Requires k ≈ 2^(n/2) concurrent sessions
  - For n=128: only k=64 sessions needed — completely feasible!
- **MuSig1** (the predecessor) had exactly this vulnerability

> **Speaker Notes:** Wagner's attack is a generalisation of the birthday paradox — instead of colliding two hashes, you're finding a linear combination of many hashes that evaluates to zero. The key insight is that in a 1-round scheme, the attacker *sees* the message before all nonce commitments are fixed, so they can steer the nonces toward a forgery. MuSig1 tried to address this by requiring a commitment phase (commit to nonces before revealing them), making it a 3-round scheme. MuSig2's insight was: you can do it in 2 rounds if each signer provides *two* nonces and you bind them with a session-specific coefficient computed after all nonces are known. That's what we'll see next.

---

## Slide 5: MuSig2 Solution — Key Aggregation with Coefficient Binding

**[Duration: 4 min]**

- **Key insight:** Multiply each public key by a *binding coefficient* before aggregating
- **Step 1 — Commit to the full key list:**
  - L = H(X₁ ‖ X₂ ‖ … ‖ Xₙ)
  - L is a hash of *all* public keys concatenated in a canonical order
- **Step 2 — Derive per-signer binding coefficients:**
  - aᵢ = H(L, Xᵢ)   ← unique for each signer, determined by L
- **Step 3 — Compute the MuSig2 aggregated key:**
  - X̃ = ∏ Xᵢ^(aᵢ)  (mod p)
- **Why the Rogue Key Attack fails:**
  - To craft X₂ = T · (X₁^a₁)⁻¹ · X₂^(−a₂), Rahul must know a₂
  - But a₂ = H(L, X₂) — which depends on L — which depends on X₂!
  - **Circular dependency:** Rahul can't fix X₂ without knowing a₂, and can't know a₂ without fixing X₂

> **Speaker Notes:** This is the central breakthrough of MuSig2. The circular dependency is not a bug — it's the security mechanism. To mount the rogue key attack, Rahul needs to solve for X₂ in an equation that contains X₂ on both sides inside a hash function. Assuming the hash acts as a random oracle, this is computationally infeasible. Notice that this key aggregation step happens *before* any signing — it's purely a setup computation. Once X̃ is established, every subsequent Schnorr signature against X̃ benefits from this binding protection automatically.

---

## Slide 6: MuSig2 Round 1 — Two Nonces Each

**[Duration: 4 min]**

- **Each signer i generates TWO independent nonce pairs:**
  - (r₁ᵢ, R₁ᵢ) where R₁ᵢ = g^(r₁ᵢ) mod p
  - (r₂ᵢ, R₂ᵢ) where R₂ᵢ = g^(r₂ᵢ) mod p
  - r values are secret scalars; R values are published
- **Round 1 — Publish nonce commitments:** broadcast (R₁ᵢ, R₂ᵢ)
- **Aggregate both columns of nonces:**
  - R₁_agg = ∏ R₁ᵢ  (mod p)
  - R₂_agg = ∏ R₂ᵢ  (mod p)
- **Compute nonce-binding coefficient** (after seeing all commitments):
  - **b = H(R₁_agg, R₂_agg, X̃, m)**
- **Compute the final combined nonce:**
  - **R = R₁_agg · R₂_agg^b  (mod p)**

> **Speaker Notes:** Notice the critical ordering: b is computed *after* everyone has broadcast their nonce commitments. No signer can change their nonces once b is revealed (they already committed to R₁ᵢ and R₂ᵢ). The Wagner attack requires the attacker to steer nonces toward a target — but with two nonces and a session-specific binding coefficient b computed post-commitment, the attacker has no control over R once commitments are locked in. The two-nonce construction is the minimum needed to defeat the attack without adding a third round. Elegant.

---

## Slide 7: MuSig2 Round 2 — Partial Signing & Aggregation

**[Duration: 4 min]**

- **Compute the Schnorr challenge:**
  - **e = H(R, X̃, m)**  — ties the challenge to the nonce, the aggregate key, and the message
- **Each signer i computes their partial signature:**
  - **sᵢ = (r₁ᵢ + b·r₂ᵢ) + e · aᵢ · xᵢ   (mod q)**
  - r values are the signer's secret nonces; xᵢ is their secret key; aᵢ is their binding coefficient
- **Aggregate all partial signatures:**
  - **s = Σ sᵢ  (mod q)**
- **Final signature output:**  **(R, s)** — standard Schnorr format, no extra bytes
- **Verification equation:**
  - **g^s ≡ R · X̃^e  (mod p)**  — identical to single-signer Schnorr!
- **Why it verifies — algebraically:**

```
g^s = g^(Σ sᵢ)
    = ∏ g^(r₁ᵢ + b·r₂ᵢ) · ∏ g^(e·aᵢ·xᵢ)
    = R₁_agg · R₂_agg^b · X̃^e
    = R · X̃^e   ✓
```

> **Speaker Notes:** Walk through the algebra line by line — it's very satisfying to see it collapse exactly to the standard Schnorr verification equation. The key point is that because addition distributes over the group law, all the individual r and x values collapse into their aggregates. The verifier computes g^s and checks it equals R · X̃^e — a single group exponentiation check. They never see the individual sᵢ values or any hint that multiple signers were involved. This is the privacy guarantee: the multisig is completely indistinguishable from a single-signer signature.

---

## Slide 8: Security Intuition

**[Duration: 4 min]**

- **Three design choices, three attacks defeated:**

| Design Element | Attack Prevented | How |
|---|---|---|
| Binding coefficients aᵢ = H(L, Xᵢ) | **Rogue Key Attack** | Circular dependency — can't forge X₂ without knowing a₂ |
| Two nonces + binding b = H(…, m) | **Concurrent Session / Wagner Attack** | Nonces are session-specific before attacker sees them |
| Standard Schnorr output (R, s) | **Privacy / Distinguishability** | Verifier sees one key, one signature — zero overhead |

- **Formal security:**
  - Proven secure in the **Random Oracle Model (ROM)**
  - Under the **Discrete Logarithm (DL) assumption**
  - Tight reduction: breaking MuSig2 ≡ breaking Schnorr ≡ solving DL
- **Deployment:**
  - **BIP 327** is live in Bitcoin Tapscript today
  - Used by Lightning Network channels, Taproot multisigs, MuSig2-based hardware wallets

> **Speaker Notes:** We don't prove it formally here — that would take a 3-hour lecture on reductionist security. But notice the elegant modular structure: each design decision exactly prevents one specific attack. If you remove *any* single piece — no binding coefficients, only one nonce, or non-standard output — there's a known published attack. That's what it means for a protocol to be tightly designed: every element is load-bearing. This is also why you should never roll your own crypto — the gap between "looks right" and "is provably right" contains these kinds of subtle attacks.

---

## Slide 9: Live Demo Walkthrough

**[Duration: 3 min]**

- **Steps shown in MuSig2 Visual Lab:**

  1. **Page loads** → 4 participant cards appear: Maximus, Lucie Chase, Alicia, Rahul
     - Each card shows public key Xᵢ = g^xᵢ mod p derived deterministically
  2. **Round 1 — Generate Nonces** → Nonce commitments (R₁ᵢ, R₂ᵢ) appear on each card
  3. **Round 2 — Sign** → Binding coefficient b computed; each card shows sᵢ
  4. **Aggregate** → Final signature (R, s) displayed in the output panel
  5. **Verify** → ✅ **Green badge: SIGNATURE VALID**
  6. **Change message** → ❌ **Red badge: SIGNATURE INVALID** (demonstrates message binding)
  7. **Try Rogue Key Attack button** → Log panel shows:
     - `NAIVE AGGREGATION: X_agg = T  ← BROKEN (Rahul controls the key)`
     - `MUSIG2 AGGREGATION: X̃ ≠ T  ← SAFE (binding coefficients prevent attack)`

- Entire flow runs in-browser — zero dependencies, zero server required

> **Speaker Notes:** Walk through the demo live. Click each button slowly — pause after each step to let the audience read the intermediate values on the cards. If the live demo fails for network reasons (firewall, etc.), switch to `attack_demo.py` in a terminal: `python attack_demo.py`. Have a screenshot backup ready in a second browser tab showing all 7 steps completed. The rogue key demo is the most dramatic — give it a moment for the audience to see the BROKEN vs SAFE comparison side by side.

---

## Slide 10: Conclusion & References

**[Duration: 2 min]**

- **Key takeaways:**
  - MuSig2 is **Bitcoin BIP 327** — deployed in production via Tapscript today
  - Final signature is **exactly the same size** as a single Schnorr signature — zero verifier overhead
  - Security rests on two well-studied assumptions: Random Oracle + Discrete Log
  - Each design choice (binding coefficients, two nonces, Schnorr output) plugs a specific known attack
- **Beyond n-of-n: future work**
  - **FROST** (Flexible Round-Optimised Schnorr Threshold Signatures) extends to t-of-n threshold
  - E.g., any 3 of 5 signers can produce a valid aggregate signature
- **Our tool:**
  - Pedagogical only — small prime group (p=10007), no constant-time ops
  - Do **not** use this code in any production system
  - For production: use the [BIP 327 reference implementation](https://github.com/bitcoin/bips/blob/master/bip-0327)
- **References:**
  - Nick, Ruffing, Seurin — *MuSig2: Simple Two-Round Schnorr Multi-Signatures* (2021)
  - BIP 327: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki
  - BIP 340 (Schnorr): https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki

> **Speaker Notes:** Thank the audience. Leave time for questions — the FAQ covers the most common ones. Reiterate that this is teaching infrastructure, not a library. The whole point of building something visual and interactive is that cryptography papers are notoriously hard to follow — seeing the numbers change in real time makes the protocol concrete. If even one person walks away understanding *why* there are two nonces, the project succeeded.

---

---

# Frequently Asked Questions (FAQ)

---

## Q1: What exactly is a multi-signature? Why can't we just add signatures together?

**A:** A multi-signature scheme allows multiple parties to jointly produce a *single* valid signature over a message, without any party being able to sign alone (in the n-of-n case).

Simply adding signatures (or multiplying public keys) fails because of the **linearity of the group law**. A malicious party can exploit that linearity to control the aggregate key — this is the **Rogue Key Attack** (see Q2). The aggregate key becomes something only the attacker controls, locking the honest party out entirely.

MuSig2 fixes this by multiplying each public key by a **binding coefficient** aᵢ = H(L, Xᵢ) before aggregating. The coefficient is derived from a hash of the entire key list, creating a circular dependency that makes the rogue key attack computationally infeasible.

---

## Q2: What is the Rogue Key Attack? Simple example?

**A:** Imagine Maximus and Rahul want to co-sign a Bitcoin transaction. The naive rule is: aggregate key = X₁ · X₂ mod p.

- Maximus publishes his public key: **X₁ = g^x₁**
- Rahul picks a target key T (for which Rahul secretly knows t, so T = g^t)
- Rahul announces as his public key: **X₂ = T · X₁⁻¹ mod p**
- Naive aggregate: X₁ · X₂ = X₁ · T · X₁⁻¹ = **T**

The "shared" key is now T — which Rahul knows entirely! Rahul can sign *any transaction* as "both signers" using only t. Maximus has been completely locked out of his own funds.

**MuSig2's fix:** The binding coefficient a₂ = H(L, X₂) depends on L = H(X₁ ‖ X₂). To compute X₂ for the attack, Rahul needs a₂ — but a₂ depends on X₂ — which depends on a₂. The circular dependency makes it impossible to solve.

---

## Q3: Why two rounds? What's wrong with one round?

**A:** A one-round scheme lets each signer send their nonce Rᵢ at the same time as their partial signature sᵢ. This is faster but breaks security via **Wagner's generalised birthday attack**.

If an attacker opens k parallel signing sessions simultaneously with an honest signer (say, Rahul), they can craft the nonce requests in each session so that Rahul's contributions across all sessions combine to produce a forgery — a valid signature Rahul never actually approved. The number of sessions needed is only k ≈ 2^(n/2), which is feasible for practical parameters.

**MuSig2's fix:** Each signer provides **two** nonces (R₁ᵢ, R₂ᵢ). After all commitments are collected, a session-specific binding coefficient b = H(R₁_agg, R₂_agg, X̃, m) is computed. The final nonce is R = R₁_agg · R₂_agg^b. Because b is determined *after* commitments are locked in, the attacker cannot steer nonces toward a forgery. Two nonces + one binding coefficient = security without a third round.

---

## Q4: Is this your invention?

**A:** No. **MuSig2** was invented by Jonas Nick, Tim Ruffing, and Yannick Seurin, published as IACR ePrint 2020/1261 (2021). It is now standardised as **Bitcoin BIP 327**, deployed in production on the Bitcoin mainnet via Tapscript.

This project is an independent *implementation and visual explanation*: we took the paper's formulas and turned them into something interactive and viewable. All cryptographic credit belongs to the original authors. Our contribution is pedagogical infrastructure — making the protocol accessible to students and engineers who find academic papers hard to follow.

---

## Q5: What is the final signature size? Is it larger than normal Schnorr?

**A:** Exactly the same size. The final MuSig2 output is a pair **(R, s)** — a group element and a scalar — which is identical in format and size to a standard single-signer Schnorr signature (64 bytes in BIP 340's compressed encoding).

The verifier computes g^s and checks whether it equals R · X̃^e. They perform exactly one scalar multiplication and one group operation — the same as verifying any other Schnorr signature. The verifier does not know (and does not need to know) how many parties participated in generating the signature. This is the **privacy** guarantee of MuSig2: n-of-n multisig is indistinguishable from a single-party signature.
