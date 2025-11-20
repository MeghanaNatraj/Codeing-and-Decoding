#!/usr/bin/env python3
"""
analysis.py

Use a provided substitution cipher to:
  1) Decode encrypted.txt -> plaintext.txt (cipher -> plain).
  2) Encode each dictionary word (plain -> cipher) with the *inverse* mapping.
  3) Hash each encoded word with all available hashlib algorithms whose hex
     length matches the target length (and SHAKE with proper digest size).
  4) If any matches the given target hash, print:
         ANALYSIS_CRACKED:<original_dictionary_word>
     and exit 0. Otherwise exit 2.
"""

import argparse, hashlib, string, sys

# Cipher mapping (cipher -> plain) Hardcoded
C2P = {
    'a':'t','b':'g','c':'h','d':'s','e':'o','f':'r','g':'l','h':'e',
    'i':'i','j':'n','k':'j','l':'y','m':'q','n':'b','o':'w','p':'z',
    'q':'f','r':'d','s':'a','t':'k','u':'v','v':'p','w':'c','x':'x',
    'y':'m','z':'u'
}
# Build the inverse (plain -> cipher) so we can *encode* dictionary words
P2C = {v:k for k, v in C2P.items()}

def decode_char(ch: str) -> str:
    """Cipher -> plain; preserve case; leave non-letters."""
    if ch.isalpha():
        low = ch.lower()
        if low in C2P:
            out = C2P[low]
            return out.upper() if ch.isupper() else out
    return ch

def encode_char(ch: str) -> str:
    """Plain -> cipher (for dictionary words going into the hash)."""
    if ch.isalpha():
        low = ch.lower()
        if low in P2C:
            out = P2C[low]
            return out.upper() if ch.isupper() else out
    return ch

def decode_text(s: str) -> str:
    return ''.join(decode_char(c) for c in s)

def encode_text(s: str) -> str:
    return ''.join(encode_char(c) for c in s)

def hexdigests_for_all_algos(data: bytes, target_hex_len: int):
    """
    Yield (algo_name, hex_digest) for all hashlib algorithms that produce
    the *same* hex length as target_hex_len.
    Includes SHAKE with the right digest size.
    """

    # We iterate a sorted list to be deterministic.
    for name in sorted(hashlib.algorithms_available):
        try:
            h = hashlib.new(name)
        except Exception:
            continue
        try:
            h.update(data)
            if name.startswith("shake_"):
                out = h.hexdigest(target_hex_len // 2)
            else:
                out = h.hexdigest()
            if len(out) == target_hex_len:
                yield name, out
        except Exception:
            continue

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default="", help="User label (for logs only)")
    ap.add_argument("--hash", required=True, help="Target hex hash to match")
    ap.add_argument("--dict", default="dictionary.txt")
    ap.add_argument("--encrypted", default="encrypted.txt")
    ap.add_argument("--plain-out", default="plaintext.txt")
    args = ap.parse_args()

    target = args.hash.strip().lower()
    target_len = len(target)

    # 1) Decode encrypted.txt -> plaintext.txt
    try:
        with open(args.encrypted, "r", encoding="utf-8", errors="ignore") as f:
            ct = f.read()
        pt = decode_text(ct)
        with open(args.plain_out, "w", encoding="utf-8") as out:
            out.write(pt)
        print(f"[analysis] wrote {args.plain_out} ({len(pt)} chars)")
    except FileNotFoundError:
        print(f"[analysis] WARNING: {args.encrypted} not found; continuing without plaintext output.")

    # 2) Try dictionary attack with encode(plain)->cipher, then hash
    try:
        with open(args.dict, "r", encoding="utf-8", errors="ignore") as f:
            words = [w.strip() for w in f if w.strip()]
    except FileNotFoundError:
        print(f"[analysis] ERROR: dictionary file {args.dict} not found")
        sys.exit(1)

    # Pre-compute a tiny probe to filter algorithms by output length
    # (hexdigests_for_all_algos already filters by len out == target_len).
    for idx, w in enumerate(words, 1):
        ciphered = encode_text(w)
        data = ciphered.encode("utf-8")
        for algo_name, hx in hexdigests_for_all_algos(data, target_len):
            if hx == target:
                # SUCCESS: print a single machine-parsable line
                print(f"ANALYSIS_CRACKED:{w}")
                print(f"[analysis] user={args.user} algo={algo_name} dict_word={w} encoded={ciphered}")
                sys.exit(0)

        if idx % 1000 == 0:
            print(f"[analysis] tested {idx} words...")

    # No match
    print("[analysis] no match found with substitution strategy.")
    sys.exit(2)

if __name__ == "__main__":
    main()
