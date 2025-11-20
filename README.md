CS 468 - Network Security – Homework 1
======================================

Suggested GitHub repo name: `cs468-network-security-hw1`

Overview
--------
- Python 3.5+ solutions for the first assignment in CS 468 (Network Security), focusing on offline dictionary attacks and breaking a substitution cipher.
- Task 1: crack password hashes (users 1–6) using dictionary, Caesar shift, leet variants, and salted MD5 guessing.
- Task 2: recover the substitution cipher mapping from `encrypted.txt`, decode it, and use it to crack user7.

Repository Layout
-----------------
- `password_cracker.py` — main solver for Task 1; runs multiple cracking phases and writes `passwords.txt`.
- `analysis.py` — substitution-cipher tooling for Task 2; decodes `encrypted.txt` to `plaintext.txt` and can assist cracking user7.
- `passwords.txt` — username/password pairs (user1–user7) in `user:password` format.
- `plaintext.txt` — decoded plaintext from `encrypted.txt`.
- `explanation_1.txt` — writeup for Task 1 (approach + per-user timing).
- `explanation.txt` — writeup for Task 2 (cipher-breaking approach and any resources).

Quickstart
----------
1) Task 1 — Crack hashes for users 1–6  
`python3 password_cracker.py --shadow shadow --dict dictionary.txt --out passwords.txt`

2) Task 2 — Decode substitution cipher / attempt user7 via analysis helper  
`python3 analysis.py --hash <target_hash> --dict dictionary.txt --encrypted encrypted.txt --plain-out plaintext.txt`

Notes
-----
- Password length assumption: 5–12 alphanumeric characters. Salt (if present) is 5 numeric digits appended to the password before hashing.
- `password_cracker.py` tries algorithms inferred from hash length (MD5, SHA-1, SHA-256/3-256/BLAKE2s, SHA-384, SHA-512, etc.), plus Caesar, leet, and salted MD5 passes, then optionally calls `analysis.py` for substitution cracking.
- Keep `hw1.zip` submission containing: `password_cracker.py`, `passwords.txt`, `explanation_1.txt`, `analysis.py`, `plaintext.txt`, `explanation.txt`.
