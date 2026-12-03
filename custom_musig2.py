"""
custom_musig2.py — Custom-Parameter MuSig2 Educational Simulation
Allows testing any valid prime-order subgroup (p, q, g) and optional private keys.
Pure Python stdlib only.
"""

import argparse
import hashlib
import secrets


def is_prime(n: int) -> bool:
    """Deterministic primality check for small/medium ints, Miller-Rabin for larger."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    if n < 10_000_000:
        d = 3
        while d * d <= n:
            if n % d == 0:
                return False
            d += 2
        return True
    # Miller-Rabin
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def validate_group(p: int, q: int, g: int) -> None:
    """Validate that (p, q, g) forms a valid prime-order subgroup."""
    if not is_prime(p):
        raise ValueError(f"p={p} is not prime.")
    if not is_prime(q) or q < 3:
        raise ValueError(f"q={q} must be an odd prime (>= 3).")
    if (p - 1) % q != 0:
        raise ValueError(f"q={q} does not divide p-1={p-1}. Subgroup order must divide p-1.")
    if not (1 < g < p):
        raise ValueError(f"g={g} must satisfy 1 < g < p.")
    if pow(g, q, p) != 1:
        raise ValueError(f"g^q mod p = {pow(g, q, p)} != 1. g={g} is not in the order-q subgroup.")


def find_generator(p: int, q: int) -> int:
    """Find a valid generator g of the order-q subgroup mod p."""
    cofactor = (p - 1) // q
    for h in range(2, p):
        g = pow(h, cofactor, p)
        if g != 1:
            return g
    raise ValueError("Could not find a generator for the given (p, q).")


def H(q: int, *args) -> int:
    """SHA-256 hash returning nonzero int in [1, q)."""
    combined = "|".join(str(a) for a in args)
    digest = hashlib.sha256(combined.encode("utf-8")).digest()
    val = int.from_bytes(digest, "big") % q
    return 1 if val == 0 else val


def run_custom_ceremony(p: int, q: int, g: int, message: str = "MuSig2 Custom Demo", custom_privkeys=None) -> dict:
    """Run a 4-signer MuSig2 ceremony with custom (p, q, g) and optional private keys."""
    validate_group(p, q, g)

    signer_names = ["Max", "Lucie", "Alicia", "Rahul"]
    signer_seeds = ["maximus", "lucie", "alicia", "rahul"]

    if custom_privkeys is not None:
        if len(custom_privkeys) != 4:
            raise ValueError("Provide exactly 4 private keys.")
        privkeys = [((int(x) % q) or 1) for x in custom_privkeys]
    else:
        privkeys = [H(q, seed) for seed in signer_seeds]

    pubkeys = [pow(g, x, p) for x in privkeys]

    # Key aggregation
    L = H(q, *sorted(str(k) for k in pubkeys))
    coeffs = [H(q, L, X_i) for X_i in pubkeys]
    X_tilde = 1
    for X_i, a_i in zip(pubkeys, coeffs):
        X_tilde = (X_tilde * pow(X_i, a_i, p)) % p

    # Round 1: CSPRNG nonces via secrets
    nonces = []
    for _ in signer_names:
        r1 = secrets.randbelow(q - 1) + 1
        r2 = secrets.randbelow(q - 1) + 1
        nonces.append(((r1, pow(g, r1, p)), (r2, pow(g, r2, p))))

    R1_agg = 1
    R2_agg = 1
    for (_, R1_i), (_, R2_i) in nonces:
        R1_agg = (R1_agg * R1_i) % p
        R2_agg = (R2_agg * R2_i) % p

    # Round 2
    b = H(q, R1_agg, R2_agg, X_tilde, message)
    R = (R1_agg * pow(R2_agg, b, p)) % p
    e = H(q, R, X_tilde, message)

    partial_sigs = [
        (nonces[i][0][0] + b * nonces[i][1][0] + e * coeffs[i] * privkeys[i]) % q
        for i in range(4)
    ]
    s = sum(partial_sigs) % q

    # Verify
    lhs = pow(g, s, p)
    rhs = (R * pow(X_tilde, e, p)) % p
    valid = (lhs == rhs)

    return {
        "p": p, "q": q, "g": g,
        "message": message,
        "signers": signer_names,
        "privkeys": privkeys,
        "pubkeys": pubkeys,
        "coefficients": coeffs,
        "X_tilde": X_tilde,
        "R1_agg": R1_agg,
        "R2_agg": R2_agg,
        "b": b, "R": R, "e": e, "s": s,
        "lhs": lhs, "rhs": rhs,
        "valid": valid,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Custom-parameter MuSig2 simulator")
    parser.add_argument("--p", type=int, default=10007, help="Prime field modulus p (default: 10007)")
    parser.add_argument("--q", type=int, default=5003, help="Prime subgroup order q dividing p-1 (default: 5003)")
    parser.add_argument("--g", type=int, default=None, help="Subgroup generator g (auto-found if omitted)")
    parser.add_argument("--msg", type=str, default="MuSig2 Custom Demo", help="Message to sign")
    parser.add_argument("--keys", type=int, nargs=4, default=None, help="Optional 4 private keys x1 x2 x3 x4")
    args = parser.parse_args()

    g_val = args.g if args.g is not None else find_generator(args.p, args.q)
    res = run_custom_ceremony(args.p, args.q, g_val, message=args.msg, custom_privkeys=args.keys)

    print("=" * 68)
    print(f"  Custom MuSig2 Ceremony  (p={res['p']}, q={res['q']}, g={res['g']})")
    print("=" * 68)
    for i, name in enumerate(res["signers"]):
        print(f"  {name:8s}  x={res['privkeys'][i]}  X={res['pubkeys'][i]}  a={res['coefficients'][i]}")
    print(f"  Aggregate key X~ = {res['X_tilde']}")
    print(f"  Signature (R, s) = ({res['R']}, {res['s']})")
    print(f"  Verify: g^s mod p = {res['lhs']}  ==  R * X~^e mod p = {res['rhs']}  ->  {'VALID' if res['valid'] else 'INVALID'}")
    assert res["valid"], "Custom MuSig2 verification failed!"
    print("  All checks passed.")
