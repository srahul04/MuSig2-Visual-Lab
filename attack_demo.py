"""
attack_demo.py — Rogue Key Attack Demonstration
Shows why naive key aggregation is broken and how MuSig2 binding fixes it.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from musig2_sim import *

# ANSI color codes
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

p, g, q = group_params()

SEP  = "=" * 68
STEP = "-" * 68

print(SEP)
print(f"{BOLD}  Rogue Key Attack Demo — MuSig2 vs Naive Aggregation{RESET}")
print(SEP)
print()
print("  Two signers: Maximus (honest) and Rahul (malicious).")
print(f"  Group params: p={p}, g={g}, q={q}")
print()

# ── Setup: Maximus's honest keypair ─────────────────────────────────────────
x1, X1 = keygen(seed="maximus")
print(f"  Maximus  private key x1 = {x1},  public key X1 = {X1}")

# Rahul's attack target: he wants the aggregate to equal T
T = 1234
print(f"  Rahul's target T (he wants aggregate == T): T = {T}")
print()

# ============================================================================
print(f"{BOLD}SCENARIO 1 — Naive Key Aggregation (BROKEN){RESET}")
print(STEP)
print()
print("  Naive aggregation: X_agg = X1 * X2 mod p")
print("  Rahul crafts a rogue key: X2_rogue = T * modinv(X1, p) mod p")
print("  Then: X_agg = X1 * (T * X1^-1) = T  ← Rahul controls the key!")
print()

X2_rogue = T * modinv(X1, p) % p
print(f"  X2_rogue = {T} * modinv({X1}, {p}) mod {p} = {X2_rogue}")

X_naive = X1 * X2_rogue % p
print(f"  Naive aggregate = {X1} * {X2_rogue} mod {p} = {X_naive}")

attack_succeeded_naive = (X_naive == T)
print()
if attack_succeeded_naive:
    print(f"{RED}{BOLD}  NAIVE AGGREGATION: ATTACK SUCCEEDED — Rahul controls the aggregate key!{RESET}")
    print(f"{RED}  X_naive = {X_naive} == T = {T}  ← identical!{RESET}")
else:
    print(f"{GREEN}  NAIVE AGGREGATION: Attack did NOT succeed (unexpected).{RESET}")
print()

# ============================================================================
print(f"{BOLD}SCENARIO 2 — MuSig2 Key Aggregation (SAFE){RESET}")
print(STEP)
print()
print("  Same keys X1, X2_rogue — but now with MuSig2 coefficient binding.")
print("  L = H(sorted([X1, X2_rogue]))")
print("  a1 = H(L, X1),  a2 = H(L, X2_rogue)")
print("  X_tilde = X1^a1 * X2_rogue^a2 mod p")
print()

coeffs_musig, X_tilde = key_aggregation([X1, X2_rogue])
a1, a2 = coeffs_musig

print(f"  a1 (Maximus coefficient)  = {a1}")
print(f"  a2 (Rahul rogue coeff)    = {a2}")
print(f"  X_tilde = {X1}^{a1} * {X2_rogue}^{a2} mod {p} = {X_tilde}")
print(f"  T (Rahul's target)        = {T}")
print()

attack_succeeded_musig = (X_tilde == T)
if not attack_succeeded_musig:
    print(f"{GREEN}{BOLD}  MUSIG2 AGGREGATION: ATTACK FAILED — X_tilde != target{RESET}")
    print(f"{GREEN}  X_tilde = {X_tilde} != T = {T}  ← binding foils the rogue key!{RESET}")
else:
    print(f"{RED}{BOLD}  MUSIG2 AGGREGATION: ATTACK SUCCEEDED (unexpected)!{RESET}")
print()

# ── Why it works ─────────────────────────────────────────────────────────────
print(f"{YELLOW}WHY MUSIG2 IS SAFE:{RESET}")
print(STEP)
print(f"  Rahul would need X2_rogue^a2 == T * X1^(-a1) mod p.")
print(f"  But a1, a2 depend on BOTH public keys via H(L, Xᵢ).")
print(f"  To choose X2_rogue = T * X1^(-1), Rahul must commit X2_rogue FIRST,")
print(f"  but then a1,a2 change — making the equation unsolvable without")
print(f"  solving the Discrete Logarithm Problem in the group.")
print()

# ── Summary table ────────────────────────────────────────────────────────────
print(SEP)
print(f"{BOLD}  SUMMARY{RESET}")
print(SEP)
print(f"  {'Scheme':<30} {'Result':<20} {'Aggregate':<12} {'== T?'}")
print(f"  {'-'*30} {'-'*20} {'-'*12} {'-'*6}")
naive_eq  = f"{BOLD}{RED}YES — BROKEN{RESET}"  if attack_succeeded_naive  else f"{GREEN}No{RESET}"
musig_eq  = f"{BOLD}{GREEN}NO — SAFE{RESET}"    if not attack_succeeded_musig else f"{RED}YES{RESET}"
print(f"  {'Naive Aggregation':<30} {naive_eq:<30} {str(X_naive):<12} {'YES' if attack_succeeded_naive else 'NO'}")
print(f"  {'MuSig2 Aggregation':<30} {musig_eq:<29} {str(X_tilde):<12} {'YES' if attack_succeeded_musig else 'NO'}")
print(SEP)
print()
print(f"  Target T = {T}")
print(f"  Maximus X1 = {X1}")
print(f"  Rahul X2_rogue = {X2_rogue}")
print()
print(f"{GREEN}{BOLD}  ✓ Rogue key attack demo complete.{RESET}")
print(SEP)
