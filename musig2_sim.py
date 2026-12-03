"""
musig2_sim.py — MuSig2 Multi-Signature Educational Simulation
Pure Python, stdlib only. Small prime group for pedagogy.
Group: p=10007, g=25, q=5003
"""

import hashlib
import secrets
import json

# ---------------------------------------------------------------------------
# Group parameters
# ---------------------------------------------------------------------------

def group_params():
    """Return (p, g, q) — small safe-prime subgroup for pedagogy (25^5003 mod 10007 == 1)."""
    return (10007, 25, 5003)

p, g, q = group_params()

# ---------------------------------------------------------------------------
# Hash function
# ---------------------------------------------------------------------------

def H(*args) -> int:
    """SHA-256 based hash returning int mod q.
    Accepts ints and strings. Concatenates all args as strings with '|'
    separator, encodes UTF-8, SHA-256, takes int mod q."""
    combined = "|".join(str(a) for a in args)
    digest = hashlib.sha256(combined.encode("utf-8")).digest()
    return int.from_bytes(digest, "big") % q

# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def keygen(seed=None):
    """Return (x, X) where x is private key, X = pow(g, x, p) is public key.
    If seed given, derive x deterministically: x = H(seed) if nonzero, else 1."""
    if seed is not None:
        x = H(seed)
        if x == 0:
            x = 1
    else:
        x = secrets.randbelow(q - 1) + 1  # x in [1, q)
    X = pow(g, x, p)
    return (x, X)

# ---------------------------------------------------------------------------
# Modular inverse
# ---------------------------------------------------------------------------

def modinv(a, m):
    """Modular inverse using pow(a, -1, m)."""
    return pow(a, -1, m)

# ---------------------------------------------------------------------------
# Key aggregation (MuSig2)
# ---------------------------------------------------------------------------

def key_aggregation(pubkeys: list) -> tuple:
    """MuSig2 key aggregation with coefficient binding.
    Returns (coefficients_list, X_tilde) where:
      - L = H(*sorted(str(k) for k in pubkeys))
      - a_i = H(L, X_i) mod q  for each signer  (but if H returns 0, use 1)
      - X_tilde = product(pow(X_i, a_i, p) for all i) mod p
    """
    L = H(*sorted(str(k) for k in pubkeys))
    coefficients = []
    for X_i in pubkeys:
        a_i = H(L, X_i)
        if a_i == 0:
            a_i = 1
        coefficients.append(a_i)
    X_tilde = 1
    for X_i, a_i in zip(pubkeys, coefficients):
        X_tilde = X_tilde * pow(X_i, a_i, p) % p
    return (coefficients, X_tilde)

# ---------------------------------------------------------------------------
# Nonce generation
# ---------------------------------------------------------------------------

def nonce_gen(seed=None):
    """Return ((r1, R1), (r2, R2)) — two nonce pairs per signer.
    r1, r2 random in [1, q) using secrets.randbelow(q-1)+1
    If seed given, derive r1 = H(seed+'_r1'), r2 = H(seed+'_r2'), ensure nonzero.
    R1 = pow(g, r1, p), R2 = pow(g, r2, p)"""
    if seed is not None:
        r1 = H(str(seed) + "_r1")
        if r1 == 0:
            r1 = 1
        r2 = H(str(seed) + "_r2")
        if r2 == 0:
            r2 = 1
    else:
        r1 = secrets.randbelow(q - 1) + 1
        r2 = secrets.randbelow(q - 1) + 1
    R1 = pow(g, r1, p)
    R2 = pow(g, r2, p)
    return ((r1, R1), (r2, R2))

# ---------------------------------------------------------------------------
# Nonce aggregation
# ---------------------------------------------------------------------------

def nonce_aggregation(all_nonces: list) -> tuple:
    """all_nonces[i] = ((r1i,R1i),(r2i,R2i))
    Returns (R1_agg, R2_agg) = (prod(R1i) mod p, prod(R2i) mod p)"""
    R1_agg = 1
    R2_agg = 1
    for (r1_i, R1_i), (r2_i, R2_i) in all_nonces:
        R1_agg = R1_agg * R1_i % p
        R2_agg = R2_agg * R2_i % p
    return (R1_agg, R2_agg)

# ---------------------------------------------------------------------------
# Nonce binding coefficient
# ---------------------------------------------------------------------------

def compute_b(R1_agg, R2_agg, X_tilde, msg: str) -> int:
    """b = H(R1_agg, R2_agg, X_tilde, msg) mod q — nonce binding coefficient.
    Ensure b != 0, use 1 if it is."""
    b = H(R1_agg, R2_agg, X_tilde, msg)
    if b == 0:
        b = 1
    return b

# ---------------------------------------------------------------------------
# Session nonce
# ---------------------------------------------------------------------------

def compute_R(R1_agg, R2_agg, b) -> int:
    """R = R1_agg * pow(R2_agg, b, p) mod p — final session nonce."""
    return R1_agg * pow(R2_agg, b, p) % p

# ---------------------------------------------------------------------------
# Schnorr challenge
# ---------------------------------------------------------------------------

def compute_challenge(R, X_tilde, msg: str) -> int:
    """e = H(R, X_tilde, msg) mod q — Schnorr challenge. Ensure nonzero."""
    e = H(R, X_tilde, msg)
    if e == 0:
        e = 1
    return e

# ---------------------------------------------------------------------------
# Partial signing
# ---------------------------------------------------------------------------

def partial_sign(x_i, a_i, r1_i, r2_i, b, e, q) -> int:
    """s_i = (r1_i + b*r2_i + e*a_i*x_i) mod q"""
    return (r1_i + b * r2_i + e * a_i * x_i) % q

# ---------------------------------------------------------------------------
# Signature aggregation
# ---------------------------------------------------------------------------

def aggregate_sig(partial_sigs: list, R) -> tuple:
    """s = sum(s_i) mod q. Returns (R, s)."""
    s = sum(partial_sigs) % q
    return (R, s)

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def schnorr_verify(R, s, X_tilde, msg: str) -> bool:
    """Verify: pow(g, s, p) == R * pow(X_tilde, e, p) mod p
    where e = compute_challenge(R, X_tilde, msg)"""
    e = compute_challenge(R, X_tilde, msg)
    lhs = pow(g, s, p)
    rhs = R * pow(X_tilde, e, p) % p
    return lhs == rhs

# ---------------------------------------------------------------------------
# Full ceremony runner (returns JSON-serializable dict)
# ---------------------------------------------------------------------------

def run_ceremony(message: str = "MuSig2 Demo") -> dict:
    """Run a full 4-signer MuSig2 ceremony. Returns all intermediate values."""
    p, g, q = group_params()
    signer_names = ["maximus", "lucie", "alicia", "rahul"]

    # Key generation
    keys = {name: keygen(seed=name) for name in signer_names}
    privkeys = [keys[n][0] for n in signer_names]
    pubkeys  = [keys[n][1] for n in signer_names]

    # Key aggregation
    coeffs, X_tilde = key_aggregation(pubkeys)

    # Nonce generation
    all_nonces = [nonce_gen(seed=name) for name in signer_names]

    # Nonce aggregation
    R1_agg, R2_agg = nonce_aggregation(all_nonces)

    # Binding coefficient
    b = compute_b(R1_agg, R2_agg, X_tilde, message)

    # Session nonce
    R = compute_R(R1_agg, R2_agg, b)

    # Challenge
    e = compute_challenge(R, X_tilde, message)

    # Partial signatures
    partial_sigs = []
    for i, name in enumerate(signer_names):
        x_i  = privkeys[i]
        a_i  = coeffs[i]
        r1_i = all_nonces[i][0][0]
        r2_i = all_nonces[i][1][0]
        s_i  = partial_sign(x_i, a_i, r1_i, r2_i, b, e, q)
        partial_sigs.append(s_i)

    # Aggregate signature
    R_final, s = aggregate_sig(partial_sigs, R)

    # Verify
    valid = schnorr_verify(R_final, s, X_tilde, message)

    result = {
        "message": message,
        "signers": signer_names,
        "privkeys": privkeys,
        "pubkeys": pubkeys,
        "coefficients": coeffs,
        "X_tilde": X_tilde,
        "R1_agg": R1_agg,
        "R2_agg": R2_agg,
        "b": b,
        "R": R_final,
        "e": e,
        "partial_sigs": partial_sigs,
        "s": s,
        "valid": valid,
        "nonces": {
            name: {
                "r1": all_nonces[i][0][0], "R1": all_nonces[i][0][1],
                "r2": all_nonces[i][1][0], "R2": all_nonces[i][1][1],
            }
            for i, name in enumerate(signer_names)
        },
    }
    return result

# ---------------------------------------------------------------------------
# Main ceremony with detailed print output
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    p, g, q = group_params()

    SEP  = "=" * 68
    STEP = "-" * 68

    print(SEP)
    print("  MuSig2 Multi-Signature Ceremony — 4 Signers")
    print(SEP)
    print(f"  Group params:  p={p}, g={g}, q={q}")
    print()

    # ── Signers ──────────────────────────────────────────────────────────────
    signer_names = ["Max", "Lucie", "Alicia", "Rahul"]
    signer_seeds = ["maximus", "lucie", "alicia", "rahul"]
    message      = "MuSig2 Demo"

    print("STEP 1 — KEY GENERATION")
    print(STEP)
    keys = {}
    for name, seed in zip(signer_names, signer_seeds):
        x, X = keygen(seed=seed)
        keys[name] = (x, X)
        print(f"  {name:8s}  private key x = {x:5d}   public key X = pow({g},{x},{p}) = {X}")

    pubkeys  = [keys[n][1] for n in signer_names]
    privkeys = [keys[n][0] for n in signer_names]
    print()

    # ── Key Aggregation ──────────────────────────────────────────────────────
    print("STEP 2 — KEY AGGREGATION (MuSig2 binding)")
    print(STEP)
    L = H(*sorted(str(k) for k in pubkeys))
    print(f"  L = H(sorted public keys) = {L}")
    coeffs, X_tilde = key_aggregation(pubkeys)
    for name, a_i in zip(signer_names, coeffs):
        print(f"  a_{name:8s} = H(L, {keys[name][1]}) = {a_i}")
    print(f"  X̃  (aggregate key) = ∏ Xᵢ^aᵢ mod p = {X_tilde}")
    print()

    # ── Nonce Generation ─────────────────────────────────────────────────────
    print("STEP 3 — NONCE GENERATION (2 nonces per signer)")
    print(STEP)
    all_nonces = []
    for name, seed in zip(signer_names, signer_seeds):
        nonces = nonce_gen(seed=seed)
        all_nonces.append(nonces)
        (r1, R1), (r2, R2) = nonces
        print(f"  {name:8s}  r1={r1:4d}  R1=g^r1 mod p={R1:5d}   r2={r2:4d}  R2=g^r2 mod p={R2:5d}")
    print()

    # ── Nonce Aggregation ────────────────────────────────────────────────────
    print("STEP 4 — NONCE AGGREGATION")
    print(STEP)
    R1_agg, R2_agg = nonce_aggregation(all_nonces)
    print(f"  R1_agg = ∏ R1ᵢ mod p = {R1_agg}")
    print(f"  R2_agg = ∏ R2ᵢ mod p = {R2_agg}")
    print()

    # ── Nonce Binding ────────────────────────────────────────────────────────
    print("STEP 5 — NONCE BINDING COEFFICIENT")
    print(STEP)
    b = compute_b(R1_agg, R2_agg, X_tilde, message)
    print(f"  b = H(R1_agg={R1_agg}, R2_agg={R2_agg}, X̃={X_tilde}, msg='{message}') = {b}")
    print()

    # ── Session Nonce ────────────────────────────────────────────────────────
    print("STEP 6 — SESSION NONCE")
    print(STEP)
    R = compute_R(R1_agg, R2_agg, b)
    print(f"  R = R1_agg * R2_agg^b mod p")
    print(f"    = {R1_agg} * pow({R2_agg},{b},{p}) mod {p} = {R}")
    print()

    # ── Challenge ────────────────────────────────────────────────────────────
    print("STEP 7 — SCHNORR CHALLENGE")
    print(STEP)
    e = compute_challenge(R, X_tilde, message)
    print(f"  e = H(R={R}, X̃={X_tilde}, msg='{message}') = {e}")
    print()

    # ── Partial Signatures ───────────────────────────────────────────────────
    print("STEP 8 — PARTIAL SIGNATURES")
    print(STEP)
    partial_sigs = []
    for i, name in enumerate(signer_names):
        x_i  = privkeys[i]
        a_i  = coeffs[i]
        r1_i = all_nonces[i][0][0]
        r2_i = all_nonces[i][1][0]
        s_i  = partial_sign(x_i, a_i, r1_i, r2_i, b, e, q)
        partial_sigs.append(s_i)
        print(f"  s_{name:8s} = (r1={r1_i} + b*r2={r2_i} + e*a*x) mod q = {s_i}")
        print(f"             formula: ({r1_i} + {b}*{r2_i} + {e}*{a_i}*{x_i}) mod {q} = {s_i}")
    print()

    # ── Aggregate Signature ──────────────────────────────────────────────────
    print("STEP 9 — SIGNATURE AGGREGATION")
    print(STEP)
    R_final, s = aggregate_sig(partial_sigs, R)
    print(f"  s = sum(sᵢ) mod q = {' + '.join(str(si) for si in partial_sigs)} mod {q} = {s}")
    print(f"  Final signature: (R={R_final}, s={s})")
    print()

    # ── Verification ─────────────────────────────────────────────────────────
    print("STEP 10 — SIGNATURE VERIFICATION")
    print(STEP)
    e_v  = compute_challenge(R_final, X_tilde, message)
    lhs  = pow(g, s, p)
    rhs  = R_final * pow(X_tilde, e_v, p) % p
    valid = schnorr_verify(R_final, s, X_tilde, message)
    print(f"  Verify: g^s mod p  ==  R * X̃^e mod p")
    print(f"          pow({g},{s},{p}) = {lhs}")
    print(f"          {R_final} * pow({X_tilde},{e_v},{p}) mod {p} = {rhs}")
    print(f"  Match: {lhs} == {rhs}  →  {'VALID ✓' if valid else 'INVALID ✗'}")
    print()

    print(SEP)
    assert valid, "Signature verification failed!"
    print("  ✓ All checks passed")
    print(SEP)
