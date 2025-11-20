#!/usr/bin/env python3
"""
password_cracker.py  (Task 1 - Offline Dictionary Attack)


- Hashing (hashlib): using implementation of hashlib
  Use UTF-8 string encodings before hashing.
- Salt: numeric, exactly 5 digits, appended to the END of the password (pw + SALT).
  If a salt field exists in the shadow line, try that exact salt first.
- Leet: start simple (characters -> numbers). Apply to PARTS of the string:
  use combinations of positions so it can replace one or multiple letters.
- Caesar cipher (for user3): transform BEFORE hashing using ASCII ranges:
    * Letters: A-Z (65-90), a-z (97-122), wrap mod 26
    * Digits: 0-9 (48-57), wrap mod 10
  Leave any other characters unchanged.
- Shadow formats supported:
    user:HEX
    user:SALT:HEX            (SALT is 5-digit numeric if present)
- Output: passwords.txt with lines "userX:passwordX" (or "<NOT CRACKED>").
"""

import argparse, hashlib, itertools, re, time, sys, subprocess
from typing import Tuple, List, Dict, Optional

HEX_RE = re.compile(r'^[0-9a-fA-F]+$')
ALNUM_RE = re.compile(r'^[A-Za-z0-9]+$')

# -------------------------
# Hash & algorithm helpers 
# -------------------------

def _hx(fn):
    """Wrap a hashlib constructor into a str->hex function using UTF-8."""
    return lambda s: fn(s.encode("utf-8")).hexdigest()

"""def _hx_b2s256(s: str) -> str:
    # 32 bytes digest -> 64 hex chars (BLAKE2s-256)
    return hashlib.blake2s(s.encode("utf-8"), digest_size=32).hexdigest()"""

# Try ALL reasonable hashlib algos that produce the given hex length.

ALGOS_BY_HEXLEN: Dict[int, Dict[str, callable]] = {
    32:  { "md5":    _hx(hashlib.md5) },
    40:  { "sha1":   _hx(hashlib.sha1) },
    56:  { "sha224": _hx(hashlib.sha224) },
    64:  { "sha256":   _hx(hashlib.sha256),
           "sha3_256": _hx(hashlib.sha3_256),
           "blake2s":  _hx(hashlib.blake2s)},
    96:  { "sha384":   _hx(hashlib.sha384),
           "sha3_384": _hx(hashlib.sha3_384) },
    128: { "sha512":   _hx(hashlib.sha512),
           "sha3_512": _hx(hashlib.sha3_512),
            "blake2b":  _hx(hashlib.blake2b), },
}

def algos_for_len(L: int) -> Dict[str, callable]:
    """Return all candidate algorithms for this hex length."""
    return ALGOS_BY_HEXLEN.get(L, {})

def any_algo_hits(algos: Dict[str, callable], candidate: str, target_hex: str) -> bool:
    """Return True if ANY algo in `algos` hashes `candidate` to `target_hex`."""
    for name, fn in algos.items():
        try:
            if fn(candidate) == target_hex:
                return True
        except Exception:
            pass
    return False

# ---------------------------
# Caesar transform (pre-hash)
# ---------------------------
def caesar_char(ch: str, k: int) -> str:
    o = ord(ch)
    if 65 <= o <= 90:     # 'A'..'Z'
        return chr(65 + ((o - 65 + k) % 26))
    if 97 <= o <= 122:    # 'a'..'z'
        return chr(97 + ((o - 97 + k) % 26))
    if 48 <= o <= 57:     # '0'..'9'
        return chr(48 + ((o - 48 + k) % 10))
    return ch

def caesar_word(word: str, k: int) -> str:
    return ''.join(caesar_char(c, k) for c in word)

# -------------------------------
# Leet variants (simple & popular)
# -------------------------------
LEET = {'o': '0', 's': '5', 'e': '3', 'a': '4'}

def leet_variants(word: str, max_changes: int = 2):
    """
    Keep the same API, but implement a 'pure leet' pass:
    - yield the original word (so the loop shape stays identical),
    - then yield exactly ONE full-word leet mapping (o->0, s->5, e->3, a->4).
    """
    yield word
    mapped = ''.join(LEET.get(ch.lower(), ch) for ch in word)
    if mapped != word:
        yield mapped

# -------------------------------
# Shadow parsing
# -------------------------------
def parse_shadow_line(line: str) -> Tuple[str, str, str]:
    """
    Accept:
      user:HEX
      user:SALT:HEX     (SALT should be 5-digit numeric)
    Return (user, salt_or_empty, hexhash_clean)
    """
    parts = line.strip().split(':')
    if len(parts) == 2:
        user, hh = parts
        salt = ''
    elif len(parts) == 3:
        user, salt, hh = parts
        salt = salt.strip()
    else:
        raise ValueError(f"Bad shadow line: {line.strip()}")

    # clean hex (drop whitespace or stray characters)
    hexhash = re.sub(r'[^0-9a-fA-F]', '', hh).lower()
    return user.strip(), salt, hexhash

# -------------------------------
# Phases (Functions to run all approached)
# -------------------------------
def phase_plain(words: List[str], algos: Dict[str, callable], target: str, limit: int):
    for w in words[:limit]:
        if not (5 <= len(w) <= 12 and ALNUM_RE.fullmatch(w)):
            continue
        if any_algo_hits(algos, w, target):
            return w
    return None

def phase_caesar(words: List[str], algos: Dict[str, callable], target: str, limit: int):
    """
    For each dictionary word, try Caesar shifts 1..25 using caesar_word().
    Hash the resulting ciphertext and compare to `target` using all length-matched
    algorithms in `algos`. On success, RETURN THE BASE DICTIONARY WORD (w),
    not the shifted text—so the caller prints the dictionary word that cracked it.
    """
    for w in words[:limit]:
        # keep the assignment's filter (length 5..12 and alnum only)
        if not (5 <= len(w) <= 12 and ALNUM_RE.fullmatch(w)):
            continue
        for k in range(1, 26):  # Caesar shifts 1..25
            ct = caesar_word(w, k)              # ciphertext per ASCII rules
            if any_algo_hits(algos, ct, target):
                return w                        # return the DICTIONARY WORD
    return None

def phase_leet(words: List[str], algos: Dict[str, callable], target: str, limit: int, max_changes: int):
    for w in words[:limit]:
        if not (5 <= len(w) <= 12 and ALNUM_RE.fullmatch(w)):
            continue
        for v in leet_variants(w, max_changes=max_changes):
            if v == w:
                continue  # plain already handled earlier
            if any_algo_hits(algos, v, target):
                return w   # return the ORIGINAL dictionary word
    return None

def phase_salt(words: List[str], algos: Dict[str, callable], target: str,
               top_n: int, salt_digits: int, given_salt: str):
    """
    Salt cracking per provided logic:
      - For each word, try salts 00000..99999 (zero-padded 5 digits)
      - Hash with MD5(salted_password) using UTF-8
      - Print progress every 100 words
      - On success, RETURN THE ORIGINAL DICTIONARY WORD
    """
    import hashlib

    target_hash = target.lower()

    for i, word in enumerate(words, 1):
        for salt in range(0, 100000):  # 00000 to 99999
            salted_password = word + str(salt).zfill(5)
            hash_val = hashlib.md5(salted_password.encode("utf-8")).hexdigest()
            if hash_val == target_hash:
                return word  # return the base dictionary word
        if i % 100 == 0:
            print(f"Tested {i} words...")

    return None

def phase_analysis(user: str, target_hex: str, dict_path: str,
                   encrypted_path: str = "encrypted.txt",
                   analysis_py: str = "analysis.py") -> Optional[str]:
    """
    Last-resort: call analysis.py to (a) decode encrypted.txt -> plaintext.txt
    and (b) try substitution-encoded dictionary words against target_hex.

    Returns the ORIGINAL dictionary word on success, else None.
    """
    cmd = [
        sys.executable, analysis_py,
        "--user", user,
        "--hash", target_hex,
        "--dict", dict_path,
        "--encrypted", encrypted_path,
        "--plain-out", "plaintext.txt",
    ]
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True)
        print(f"    [analysis.py] exit={cp.returncode}")
        if cp.stdout:
            for line in cp.stdout.splitlines():
                if line.startswith("ANALYSIS_CRACKED:"):
                    return line.split(":", 1)[1].strip()
        return None
    except Exception as e:
        print(f"    [analysis.py] error: {e}")
        return None



# -------------------------------
# Main
# -------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shadow", default="shadow")
    ap.add_argument("--dict",   default="dictionary.txt")
    ap.add_argument("--out",    default="passwords.txt")
    ap.add_argument("--max-plain",   type=int, default=200000)
    ap.add_argument("--max-caesar",  type=int, default=200000)
    ap.add_argument("--max-leet",    type=int, default=60000)
    ap.add_argument("--leet-changes",type=int, default=2)
    ap.add_argument("--salt-digits", type=int, default=5)
    ap.add_argument("--salt-top-n",  type=int, default=1000)   # widen if needed
    args = ap.parse_args()

    # Load dictionary
    with open(args.dict, "r", encoding="utf-8", errors="ignore") as f:
        words = [w.strip() for w in f if w.strip()]

    # Parse shadow
    users = []
    with open(args.shadow, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                user, salt, hexhash = parse_shadow_line(line)
            except ValueError as e:
                print(f"[skip] {e}")
                continue

            if not HEX_RE.fullmatch(hexhash):
                print(f"[warn] {user}: hash is not pure hex; skipping")
                continue

            algos = algos_for_len(len(hexhash))
            if not algos:
                print(f"[warn] {user}: unknown hash length {len(hexhash)}; skipping")
                continue

            users.append((user, salt, hexhash, algos))

    results = []
    per_user_times = []

    for user, salt, target, algos in users:
        algo_names = ",".join(algos.keys())
        print(f"[+] {user}  algos=[{algo_names}]  len={len(target)}")
        t0 = time.time()

        # Phase 1: plain
        pw = phase_plain(words, algos, target, args.max_plain)
        if pw:
            dt = time.time()-t0
            print(f"    plain -> {pw}  ({dt:.2f}s)")
            results.append(f"{user}:{pw}")
            per_user_times.append((user, dt))
            continue

        # Phase 2: Caesar
        pw = phase_caesar(words, algos, target, args.max_caesar)
        if pw:
            dt = time.time()-t0
            print(f"    caesar -> {pw}  ({dt:.2f}s)")
            results.append(f"{user}:{pw}")
            per_user_times.append((user, dt))
            continue

        # Phase 3: Leet
        pw = phase_leet(words, algos, target, args.max_leet, args.leet_changes)
        if pw:
            dt = time.time()-t0
            print(f"    leet(<= {args.leet_changes}) -> {pw}  ({dt:.2f}s)")
            results.append(f"{user}:{pw}")
            per_user_times.append((user, dt))
            continue

        # Phase 4: Salt
        pw = phase_salt(words, algos, target, args.salt_top_n, args.salt_digits, salt)
        if pw:
            dt = time.time()-t0
            print(f"    salt(+{args.salt_digits}d) -> {pw}  ({dt:.2f}s)")
            results.append(f"{user}:{pw}")
            per_user_times.append((user, dt))
            continue
        # Phase 5: Substitution fallback (analysis.py)
        pw = phase_analysis(user, target, args.dict)
        if pw:
            dt = time.time() - t0
            print(f"    substitution(analysis.py) -> {pw}  ({dt:.2f}s)")
            results.append(f"{user}:{pw}")
            per_user_times.append((user, dt))
            continue
        

        dt = time.time()-t0
        print(f"    NOT CRACKED  ({dt:.2f}s)")
        results.append(f"{user}:<NOT CRACKED>")
        per_user_times.append((user, dt))

    # Write passwords.txt
    with open(args.out, "w", encoding="utf-8") as out:
        out.write("\n".join(results))

    # Also print per-user timing summary
    print("\n=== Timing (seconds) ===")
    for u, dt in per_user_times:
        print(f"{u}: {dt:.2f}")
    print(f"\n[done] wrote {args.out}")

if __name__ == "__main__":
    main()
