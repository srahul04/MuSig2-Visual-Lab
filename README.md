# MuSig2 Visual Lab

Interactive browser and Python simulation of the MuSig2 multi-signature protocol (Bitcoin BIP 327). Four signers (Max, Lucie, Alicia, and Rahul) jointly create a single Schnorr signature step by step.

Live Demo: https://musig2visuallab.vercel.app/

> Note: This is an educational tool using a small safe-prime subgroup (`p = 10007, q = 5003, g = 25`). Do not use it for real cryptography.

## Features

- **Interactive Browser Lab (`index.html`, `sim.js`)**: Step through Key Aggregation, Round 1 (two nonces per signer), Round 2 (partial signatures), Aggregation, and Schnorr Verification. Edit the message after signing to see verification fail.
- **Custom Parameters Lab (`custom.html`, `custom_sim.js`)**: Try your own primes `(p, q, g)` and optional private keys, with primality and subgroup checks.
- **Rogue Key Attack Demo (`attack_demo.py` & UI)**: Shows why naive key multiplication is broken and how MuSig2 key-binding coefficients stop the attack.
- **Pure Python Scripts (`musig2_sim.py`, `custom_musig2.py`)**: Zero external dependencies (Python standard library only).

## Project Files

```text
MuSig2-Visual-Lab/
|-- index.html          # Main visual simulator UI
|-- sim.js              # Browser MuSig2 logic (BigInt + Web Crypto)
|-- custom.html         # Custom prime/key simulator UI
|-- custom_sim.js       # Custom-parameter validation and signing logic
|-- musig2_sim.py       # 4-signer MuSig2 ceremony in Python
|-- attack_demo.py      # Rogue Key Attack vs MuSig2 CLI demo
|-- custom_musig2.py    # Custom (p, q, g) CLI simulator
|-- project_details.md  # Detailed project notes and FAQ
|-- 2020-1261.pdf       # Original MuSig2 research paper (reference)
`-- README.md
```

## How to Run Locally

### Browser (no setup needed)

Open `index.html` directly in Chrome, Firefox, Edge, or Safari, or visit the live site at https://musig2visuallab.vercel.app/.

### Python CLI (Python 3.10+)

```bash
git clone https://github.com/srahul04/MuSig2-Visual-Lab.git
cd MuSig2-Visual-Lab

# Run the 4-signer ceremony
python musig2_sim.py

# Run the rogue key attack demo
python attack_demo.py

# Run with custom group parameters
python custom_musig2.py --p 23 --q 11 --g 2
```

## Protocol Summary

Using safe prime `p = 10007 = 2 * 5003 + 1`, subgroup order `q = 5003`, and generator `g = 25` (`25^5003 mod 10007 = 1`):

1. **Key Aggregation**: `L = H(sorted pubkeys)`, `a_i = H(L, X_i) mod q`, `X_tilde = prod(X_i^a_i) mod p`
2. **Round 1**: Each signer picks random `r1_i, r2_i` in `[1, q)` and shares `R1_i = g^r1_i mod p`, `R2_i = g^r2_i mod p`
3. **Round 2**: `b = H(R1_agg, R2_agg, X_tilde, m) mod q`, `R = R1_agg * R2_agg^b mod p`, `e = H(R, X_tilde, m) mod q`, `s_i = (r1_i + b*r2_i + e*a_i*x_i) mod q`
4. **Aggregate & Verify**: `s = sum(s_i) mod q`, verify `g^s == R * X_tilde^e (mod p)`

## References

- MuSig2 Paper (Nick, Ruffing, Seurin, 2021): [2020-1261.pdf](./2020-1261.pdf) / https://eprint.iacr.org/2020/1261
- BIP 327 (MuSig2): https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki
- BIP 340 (Schnorr): https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
