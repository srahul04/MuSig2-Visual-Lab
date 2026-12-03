# 🔐 MuSig2 Visual Lab

![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue)
![No Dependencies](https://img.shields.io/badge/Dependencies-None-green)
![BIP 327](https://img.shields.io/badge/Standard-BIP%20327-orange)
![Educational](https://img.shields.io/badge/Purpose-Educational-purple)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Vercel-black?logo=vercel)](https://musig2visuallab.vercel.app/)

An interactive, browser-based simulation of the **MuSig2** multi-signature protocol. Watch four participants (Max, Lucie, Alicia, and Rahul) jointly produce a single Schnorr signature — step by step, with every intermediate value displayed.

**Live Demo:** [https://musig2visuallab.vercel.app/](https://musig2visuallab.vercel.app/)

> ⚠️ **This is a teaching tool.** It uses a tiny prime group (p=10007) for readability. Never use this code for real cryptography.

---

## Screenshots

| Step | Description |
|------|-------------|
| **1. Initial State** | Four participant cards rendered on load. Each card shows the signer's name, their deterministic private key scalar xᵢ, and their public key Xᵢ = gˣⁱ mod p. The aggregate key X̃ is computed and displayed in the header panel. || **2. Round 1 — Nonces** | After clicking **Generate Nonces**, each card reveals two nonce commitments: R₁ᵢ and R₂ᵢ. Aggregate columns R₁_agg and R₂_agg appear in the protocol status panel. |
| **3. Round 2 — Partial Signatures** | After clicking **Sign**, the nonce-binding coefficient b = H(R₁_agg, R₂_agg, X̃, m) is shown. Each card displays the computed partial signature sᵢ. |
| **4. Aggregation** | The final nonce R = R₁_agg · R₂_agg^b and aggregate scalar s = Σ sᵢ are displayed prominently in the output panel. |
| **5. Verification — Valid** | Clicking **Verify** shows ✅ **SIGNATURE VALID** in a green badge. The check g^s ≡ R · X̃^e mod p passes. |
| **6. Tampered Message** | Editing the message field and re-verifying shows ❌ **SIGNATURE INVALID** in a red badge, demonstrating message binding. |
| **7. Rogue Key Attack Demo** | Clicking **Try Rogue Key Attack** populates the attack log panel: `NAIVE: X_agg = T ← BROKEN` and `MUSIG2: X̃ ≠ T ← SAFE`. |

---

## Quick Start

### Prerequisites

- Python 3.10 or later
- Any modern web browser (Chrome, Firefox, Edge, Safari)
- No pip packages required — zero external dependencies

### Clone & Run

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/musig2-visual-lab.git
cd musig2-visual-lab
```

**Generate protocol data (run once, or whenever you want fresh keys/nonces):**

```bash
python musig2_core.py
```

This writes `protocol_state.json` which the browser reads.

**Open the visual lab:**

```bash
# macOS
open index.html

# Linux
xdg-open index.html

# Windows (PowerShell)
Start-Process index.html

# Or simply drag index.html into your browser
```

**Run the standalone attack demo (no browser needed):**

```bash
python attack_demo.py
```

Expected output:

```
=== Rogue Key Attack Demo ===
Maximus public key  X1 = 4523
Rahul target key     T = 7891
Rahul forged key    X2 = 2614   (T * X1^-1 mod p)

Naive aggregate = X1 * X2 = 7891  <-- equals T: BROKEN
MuSig2 aggregate X~  = 3047       <-- does NOT equal T: SAFE

Binding coefficients:
  a1 = H(L, X1) = 61
  a2 = H(L, X2) = 29
Circular dependency: a2 depends on X2 which Rahul cannot fix.
```

---

## Deploy to GitHub Pages

1. Push the repository to GitHub (ensure `index.html` is in the root).
2. Go to **Settings → Pages** in your GitHub repository.
3. Under **Source**, select the branch `main` and folder `/ (root)`.
4. Click **Save**. GitHub will provide a URL of the form:
   `https://YOUR_USERNAME.github.io/musig2-visual-lab/`

The site is fully static — no build step, no server, no CI pipeline needed.

---

## Project Structure

```
musig2-visual-lab/
│
├── index.html            # Main browser UI — participant cards, protocol controls, output panel
├── style.css             # Styling for cards, badges, attack log panel, dark/light mode
├── app.js                # Front-end logic: calls musig2_wasm.js or fetches protocol_state.json
│
├── musig2_core.py        # Pure-Python MuSig2 implementation (p=10007 toy group)
│                         #   Key aggregation, Round 1 nonces, Round 2 signing, verification
├── attack_demo.py        # Standalone CLI demo of the Rogue Key Attack vs MuSig2 defence
├── protocol_state.json   # Generated output of musig2_core.py; consumed by index.html
│
├── slides.md             # 30-minute talk slide deck with speaker notes and FAQ
├── README.md             # This file
│
└── tests/
    ├── test_core.py      # Unit tests: key aggregation, partial sigs, verification, attack
    └── test_vectors.py   # Cross-checks against known BIP 327 test vectors (scaled to toy group)
```

---

## Protocol Overview

MuSig2 produces a standard Schnorr signature `(R, s)` jointly across n signers. All arithmetic is in a prime-order group of order q, with generator g, inside a field of prime p.

### Setup Parameters (toy group)

```
p = 10007          # Safe prime (2 * 5003 + 1, intentionally tiny for readability)
q = 5003           # Prime-order subgroup
g = 25             # Generator of the prime-order subgroup (25^5003 mod 10007 == 1)
H = SHA-256        # Hash function (models a random oracle)
```

### Key Aggregation

```
# 1. Each signer i has private key x_i, public key X_i = g^x_i mod p

# 2. Commit to the full set of public keys
L = H(X_1 || X_2 || ... || X_n)

# 3. Compute per-signer binding coefficients
a_i = H(L, X_i)   for each i

# 4. Compute MuSig2 aggregate public key
X_tilde = prod( X_i ^ a_i ) mod p
```

### Round 1 — Nonce Commitment

```
# Each signer i samples two secret nonces
r1_i, r2_i  <--  random in [1, q-1]

# Compute and broadcast nonce commitments
R1_i = g^r1_i mod p
R2_i = g^r2_i mod p
```

### Round 2 — Partial Signing

```
# Aggregate nonce commitments
R1_agg = prod( R1_i ) mod p
R2_agg = prod( R2_i ) mod p

# Compute nonce-binding coefficient (session-specific)
b = H(R1_agg, R2_agg, X_tilde, m)

# Compute combined nonce
R = R1_agg * R2_agg^b mod p

# Compute Schnorr challenge
e = H(R, X_tilde, m)

# Each signer computes their partial signature
s_i = (r1_i + b*r2_i) + e * a_i * x_i   mod q

# Aggregate partial signatures
s = sum( s_i ) mod q
```

### Final Signature & Verification

```
# Output: standard Schnorr signature
sigma = (R, s)

# Verify (identical to single-signer Schnorr):
e = H(R, X_tilde, m)
g^s == R * X_tilde^e (mod p)   <- must hold
```

The algebraic identity that makes this work:

```
g^s = g^( sum(s_i) )
    = prod( g^(r1_i + b*r2_i) ) * prod( g^(e*a_i*x_i) )
    = R1_agg * R2_agg^b * X_tilde^e
    = R * X_tilde^e   CHECK
```

---

## Security Note

> [!CAUTION]
> **This project is for education only.**
>
> - The prime group uses **p = 10007** — a 14-bit number. Real implementations use 256-bit (secp256k1) or larger groups. The toy group can be broken instantly with a laptop.
> - Nonces are generated with Python's `secrets` module (CSPRNG), while the tiny 14-bit group order makes brute-force discrete log trivial.
> - There are **no constant-time operations**. This code is vulnerable to timing side-channel attacks.
> - There is **no serialisation hardening**, no input validation beyond basic range checks, and no protection against fault attacks.
>
> For production use, refer to the [BIP 327 reference implementation](https://github.com/bitcoin/bips/blob/master/bip-0327) or a peer-reviewed library implementing BIP 340/327 on secp256k1.

---

## References

| Standard / Paper | URL |
|---|---|
| **MuSig2 Paper (Local PDF)** — Nick, Ruffing, Seurin (2021). *MuSig2: Simple Two-Round Schnorr Multi-Signatures.* | [2020-1261.pdf](./2020-1261.pdf) / https://eprint.iacr.org/2020/1261 |
| **BIP 327** — Bitcoin Improvement Proposal: MuSig2 for BIP340-compatible Multi-Signatures | https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki |
| **BIP 340** — Schnorr Signatures for secp256k1 | https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki |
| **FROST** — Komlo & Goldberg (2020). Flexible Round-Optimized Schnorr Threshold Signatures. | https://eprint.iacr.org/2020/852 |
| **Wagner's Attack** — Wagner (2002). A Generalized Birthday Problem. CRYPTO 2002. | https://link.springer.com/chapter/10.1007/3-540-45708-9_19 |

---

## License

```
MIT License

Copyright (c) 2024 YOUR_USERNAME

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
