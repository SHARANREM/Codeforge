#!/usr/bin/env python3
"""
CODEFORGE ARENA — Organizer Result Evaluator & Key Manager
Offline, organizer-only evaluation utility. Keep this file and the generated
private key PEM strictly in an organizer-controlled location.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print(
        "ERROR: Missing required dependency 'cryptography'.\n"
        "Install it in your organizer Python environment before running evaluator.py:\n"
        "    pip install cryptography",
        file=sys.stderr,
    )
    sys.exit(1)


EVENT_NAME = "CODEFORGE ARENA"
SCHEMA_VERSION = "CODEFORGE-ARENA-ENC-V1"
ALGORITHM_NAME = "RSA-OAEP-256+AES-256-GCM"
GLOBAL_TIME_SECONDS = 900
BONUS_TIME_SECONDS = 80
DEFAULT_PRIVATE_KEY_FILE = "codeforge_private_key.pem"
TOKEN_MASK = 0x15A3C9E27


# Private authoritative answer key (NEVER share with participant files)
ANSWER_KEY: dict[str, dict[str, Any]] = {
    "Q01": {
        "difficulty": "Easy",
        "type": "True/False",
        "base_marks": 5.0,
        "bonus_marks": 3.0,
        "negative_marking": True,
        "negative_marks": 1.0,
        "expected_id": "B",
        "expected_text": "False",
    },
    "Q02": {
        "difficulty": "Easy",
        "type": "Predict the Output",
        "base_marks": 5.0,
        "bonus_marks": 3.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "10",
    },
    "Q03": {
        "difficulty": "Easy",
        "type": "Match the Following",
        "base_marks": 8.0,
        "bonus_marks": 3.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "marks_per_pair": 2.0,
        "expected_pairs": {
            "Stack": "LIFO",
            "Queue": "FIFO",
            "Array": "Indexed storage",
            "Hash Table": "Key-value lookup",
        },
    },
    "Q04": {
        "difficulty": "Easy",
        "type": "Select the Correct Code",
        "base_marks": 5.0,
        "bonus_marks": 3.0,
        "negative_marking": True,
        "negative_marks": 1.0,
        "expected_id": "C",
        "expected_text": "n % 2 == 0",
    },
    "Q05": {
        "difficulty": "Normal",
        "type": "Find the Bug",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "Change right = mid - 1 to right = mid.",
    },
    "Q06": {
        "difficulty": "Normal",
        "type": "Predict the Output",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "C",
        "expected_text": "6",
    },
    "Q07": {
        "difficulty": "Normal",
        "type": "Arrange Code Blocks",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_sequence": ["B1", "B2", "B4"],
        "distractor_id": "B3",
    },
    "Q08": {
        "difficulty": "Normal",
        "type": "Match the Following",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "marks_per_pair": 2.5,
        "expected_pairs": {
            "Linear Search": "O(n)",
            "Binary Search": "O(log n)",
            "Merge Sort": "O(n log n)",
            "Hash Table Lookup": "O(1) average case",
        },
        "pair_aliases": {
            "O(1) average": "O(1) average case",
        },
    },
    "Q09": {
        "difficulty": "Normal",
        "type": "Algorithm Detective",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "C",
        "expected_text": "Use a hash set to check whether the complement of each element has already appeared.",
    },
    "Q10": {
        "difficulty": "Normal",
        "type": "Find the Bug",
        "base_marks": 10.0,
        "bonus_marks": 5.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "Initializing maximum to 0 fails when every array element is negative.",
    },
    "Q11": {
        "difficulty": "Hard",
        "type": "Predict the Output",
        "base_marks": 15.0,
        "bonus_marks": 8.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "[1]\n[1, 2]\n[3]",
    },
    "Q12": {
        "difficulty": "Hard",
        "type": "Predict the Output",
        "base_marks": 15.0,
        "bonus_marks": 8.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "[[99, 2], [3, 4]]\n[[99, 2], [7, 8]]",
    },
    "Q13": {
        "difficulty": "Hard",
        "type": "Predict the Output",
        "base_marks": 15.0,
        "bonus_marks": 8.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "10 60",
    },
    "Q14": {
        "difficulty": "Hard",
        "type": "Predict the Output",
        "base_marks": 15.0,
        "bonus_marks": 8.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "10 20",
    },
    "Q15": {
        "difficulty": "Hard",
        "type": "Predict the Output",
        "base_marks": 15.0,
        "bonus_marks": 8.0,
        "negative_marking": False,
        "negative_marks": 0.0,
        "expected_id": "B",
        "expected_text": "false followed by true",
    },
}


@dataclass
class DecodedToken:
    raw_token: str
    kind: int
    q_num: int
    value_ds: int
    flags: int
    seq_mod: int


def prompt_password(prompt_text: str = "Organizer password: ") -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt_text)
    return input(prompt_text)


def generate_rsa_keypair(key_path: Path) -> rsa.RSAPrivateKey:
    print(f"\nGenerating new 2048-bit RSA key pair at: {key_path}")
    while True:
        pwd1 = prompt_password("Create organizer password (min 8 characters): ")
        if len(pwd1) < 8:
            print("Password must be at least 8 characters long.")
            continue
        pwd2 = prompt_password("Confirm organizer password: ")
        if pwd1 != pwd2:
            print("Passwords do not match. Please try again.")
            continue
        break

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encrypted_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(pwd1.encode("utf-8")),
    )

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(encrypted_pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    print(f"\nPrivate key saved securely (password-protected) to: {key_path}")
    print("IMPORTANT: Keep this private key file outside the participant directory.")
    print_public_key_for_js(private_key)
    return private_key


def print_public_key_for_js(private_key: rsa.RSAPrivateKey) -> None:
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8").strip()
    lines = pub_pem.splitlines()
    js_array = ",\n".join(f'    "{line}"' for line in lines)
    print("\n--- PUBLIC KEY PEM (Insert into RSA_PUBLIC_KEY_PEM in app.js) ---")
    print(pub_pem)
    print("\n--- JavaScript Constant Snippet for app.js ---")
    print("const RSA_PUBLIC_KEY_PEM = [\n" + js_array + '\n].join("\\n");')
    print("--------------------------------------------------------------\n")


def load_private_key(key_path: Path, max_attempts: int = 3) -> rsa.RSAPrivateKey:
    if not key_path.exists():
        raise FileNotFoundError(f"Private key file not found: {key_path}")

    pem_bytes = key_path.read_bytes()
    for attempt in range(1, max_attempts + 1):
        pwd = prompt_password("Enter organizer password to unlock private key: ")
        try:
            loaded = serialization.load_pem_private_key(
                pem_bytes,
                password=pwd.encode("utf-8"),
            )
            if not isinstance(loaded, rsa.RSAPrivateKey):
                raise ValueError("Loaded key is not an RSA private key.")
            return loaded
        except (ValueError, TypeError) as exc:
            remaining = max_attempts - attempt
            if remaining > 0:
                print(f"Invalid organizer password or corrupted key ({exc}). {remaining} attempt(s) left.")
            else:
                raise ValueError("Failed to unlock private key: invalid password or corrupted key.") from exc
    raise ValueError("Unable to unlock private key.")


def decode_event_token(token: Any) -> DecodedToken:
    if not isinstance(token, str) or not token.startswith("#") or len(token) != 11:
        raise ValueError(f"Malformed opaque event ID: {token!r}")
    digits = token[1:]
    if not digits.isdigit():
        raise ValueError(f"Non-numeric opaque event ID: {token!r}")

    obfuscated = int(digits, 10)
    if obfuscated < 0 or obfuscated >= (1 << 33):
        raise ValueError(f"Event ID out of range: {token!r}")

    packed = obfuscated ^ TOKEN_MASK
    chk = packed & 0x1F
    seq_mod = (packed >> 5) & 0x1F
    flags = (packed >> 10) & 0x07
    value_ds = (packed >> 13) & 0x3FFF
    q_num = (packed >> 27) & 0x0F
    kind = (packed >> 31) & 0x03

    v0 = value_ds & 0x1F
    v1 = (value_ds >> 5) & 0x1F
    v2 = (value_ds >> 10) & 0x0F
    expected_chk = (
        kind * 7 + q_num * 13 + v0 + v1 + v2 + flags * 3 + seq_mod * 11 + 19
    ) & 0x1F

    if chk != expected_chk:
        raise ValueError(f"Event ID integrity check failed: {token!r}")

    return DecodedToken(
        raw_token=token,
        kind=kind,
        q_num=q_num,
        value_ds=value_ds,
        flags=flags,
        seq_mod=seq_mod,
    )


def decrypt_envelope(envelope_text: str, private_key: rsa.RSAPrivateKey) -> dict[str, Any]:
    try:
        envelope = json.loads(envelope_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON input: {exc}") from exc

    if not isinstance(envelope, dict):
        raise ValueError("Encrypted result must be a JSON object.")

    if envelope.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported or missing schema: {envelope.get('schema')!r}")
    if envelope.get("alg") != ALGORITHM_NAME:
        raise ValueError(f"Unsupported encryption algorithm: {envelope.get('alg')!r}")

    for field in ("ek", "iv", "ct"):
        if not isinstance(envelope.get(field), str) or not envelope[field]:
            raise ValueError(f"Missing encrypted field '{field}'.")

    try:
        encrypted_key = base64.b64decode(envelope["ek"], validate=True)
        iv = base64.b64decode(envelope["iv"], validate=True)
        ciphertext = base64.b64decode(envelope["ct"], validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 encoding in encrypted envelope: {exc}") from exc

    if len(iv) != 12:
        raise ValueError(f"Invalid AES-GCM IV length ({len(iv)} bytes; expected 12).")
    if len(ciphertext) < 16:
        raise ValueError("Ciphertext is too short to contain an AES-GCM authentication tag.")

    try:
        raw_aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise ValueError(
            "RSA decryption failed: encrypted result does not match this private key or is corrupted."
        ) from exc

    try:
        plaintext_bytes = AESGCM(raw_aes_key).decrypt(iv, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("AES-GCM authentication failed: payload was modified or corrupted.") from exc

    try:
        payload = json.loads(plaintext_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Decrypted payload is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Decrypted payload must be a JSON object.")
    return payload


def normalize_text(value: str) -> str:
    return " ".join(value.strip().split()).rstrip(".").casefold()


def normalize_multiline(value: str) -> str:
    return "\n".join(line.rstrip() for line in value.strip().splitlines())


def evaluate_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("evt") != EVENT_NAME:
        raise ValueError(f"Unexpected event identifier: {payload.get('evt')!r}")

    team = payload.get("team")
    if not isinstance(team, str) or not team.strip():
        raise ValueError("Missing or invalid team name in payload.")
    team = team.strip()

    members = payload.get("members")
    if (
        not isinstance(members, list)
        or not (2 <= len(members) <= 4)
        or not all(isinstance(m, str) and m.strip() for m in members)
    ):
        raise ValueError("Team members must be a list of 2 to 4 non-empty strings.")
    members = [m.strip() for m in members]

    aid = payload.get("aid")
    if not isinstance(aid, str) or not aid.strip():
        raise ValueError("Missing attempt ID ('aid').")

    trace = payload.get("trace")
    if not isinstance(trace, list) or len(trace) < 2:
        raise ValueError("Missing attempt timing trace tokens.")

    warnings: list[str] = []
    decoded_trace = [decode_event_token(tok) for tok in trace]
    for tok in decoded_trace:
        if tok.kind != 3 or tok.q_num != 0:
            raise ValueError(f"Invalid attempt-level trace token: {tok.raw_token}")

    start_tokens = [t for t in decoded_trace if t.flags == 0]
    perf_end_tokens = [t for t in decoded_trace if t.flags == 1]
    wall_end_tokens = [t for t in decoded_trace if t.flags == 2]
    if len(start_tokens) != 1 or len(perf_end_tokens) != 1 or len(wall_end_tokens) != 1:
        raise ValueError("Attempt trace must contain exactly one start, monotonic end, and wall end token.")

    global_limit_ds = GLOBAL_TIME_SECONDS * 10
    total_perf_ds = perf_end_tokens[0].value_ds
    total_wall_ds = wall_end_tokens[0].value_ds

    if start_tokens[0].value_ds != 0:
        warnings.append("Attempt start marker has non-zero initial offset.")
    if total_perf_ds > global_limit_ds + 20:
        warnings.append(
            f"Recorded monotonic duration ({total_perf_ds / 10:.1f}s) exceeds global 900s window."
        )
    if abs(total_perf_ds - total_wall_ds) > 50:
        warnings.append(
            f"Monotonic timer ({total_perf_ds / 10:.1f}s) and wall clock ({total_wall_ds / 10:.1f}s) diverged by >5s."
        )

    records = payload.get("records")
    if not isinstance(records, list):
        raise ValueError("Missing 'records' list in payload.")

    seen_qids: set[str] = set()
    question_results: list[dict[str, Any]] = []

    total_base = 0.0
    total_bonus = 0.0
    total_negative = 0.0
    submitted_count = 0
    correct_count = 0

    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError("Malformed question record in payload.")
        qid = rec.get("qid")
        if not isinstance(qid, str) or qid not in ANSWER_KEY:
            raise ValueError(f"Unknown question ID in submission: {qid!r}")
        if qid in seen_qids:
            raise ValueError(f"Duplicate question ID in submission: {qid!r}")
        seen_qids.add(qid)

        key_spec = ANSWER_KEY[qid]
        q_num_expected = int(qid[1:])
        st = rec.get("st")
        if st not in ("submitted", "timeout", "unopened", "unsubmitted"):
            raise ValueError(f"Invalid status {st!r} for {qid}.")

        ev_list = rec.get("ev")
        if not isinstance(ev_list, list):
            raise ValueError(f"Missing event token list for {qid}.")

        decoded_ev = [decode_event_token(tok) for tok in ev_list]
        for tok in decoded_ev:
            if tok.q_num != q_num_expected:
                raise ValueError(f"Event token {tok.raw_token} does not belong to {qid}.")
            if tok.kind in (0, 1, 2) and tok.value_ds > global_limit_ds + 20:
                warnings.append(f"{qid}: Event offset {tok.value_ds / 10:.1f}s exceeds 900s limit.")

        open_tokens = [t for t in decoded_ev if t.kind == 0]
        revisit_tokens = [t for t in decoded_ev if t.kind == 1]
        submit_tokens = [t for t in decoded_ev if t.kind == 2]
        delta_tokens = [t for t in decoded_ev if t.kind == 3]

        elapsed_ds: int | None = None
        bonus_eligible = False
        revisited = len(revisit_tokens) > 0

        if st == "unopened":
            if decoded_ev:
                warnings.append(f"{qid}: Marked unopened but contains event tokens.")
        else:
            if len(open_tokens) != 1:
                raise ValueError(f"{qid}: Expected exactly 1 first-open token, found {len(open_tokens)}.")
            if len(submit_tokens) != 1 or len(delta_tokens) != 1:
                raise ValueError(f"{qid}: Expected exactly 1 lock token and 1 delta token.")

            t_open = open_tokens[0].value_ds
            t_sub = submit_tokens[0].value_ds
            dt_tok = delta_tokens[0]
            elapsed_ds = dt_tok.value_ds

            if t_sub < t_open:
                raise ValueError(f"{qid}: Submission offset precedes first-open offset.")
            if t_sub > total_perf_ds + 5:
                warnings.append(f"{qid}: Submission offset exceeds total attempt duration.")
            if abs((t_sub - t_open) - elapsed_ds) > 3:
                warnings.append(
                    f"{qid}: Elapsed token ({elapsed_ds / 10:.1f}s) disagrees with open/submit delta ({(t_sub - t_open) / 10:.1f}s)."
                )
            for rt in revisit_tokens:
                if rt.value_ds < t_open or rt.value_ds > t_sub:
                    warnings.append(f"{qid}: Revisit token outside open-to-submit interval.")

            flag_revisited = bool(submit_tokens[0].flags & 1)
            flag_bonus_expired = bool(submit_tokens[0].flags & 2)
            flag_timeout_lock = bool(submit_tokens[0].flags & 4)
            if flag_revisited != revisited:
                warnings.append(f"{qid}: Revisited flag mismatch with event trace.")

            bonus_limit_ds = BONUS_TIME_SECONDS * 10
            if (elapsed_ds > bonus_limit_ds) != flag_bonus_expired:
                if abs(elapsed_ds - bonus_limit_ds) > 2:
                    warnings.append(f"{qid}: Bonus-expired flag disagrees with elapsed time.")

            if st == "submitted" and not flag_timeout_lock and not flag_bonus_expired and elapsed_ds <= bonus_limit_ds:
                bonus_eligible = True

        # Evaluate response against private ANSWER_KEY
        resp = rec.get("resp")
        q_base = 0.0
        q_bonus = 0.0
        q_neg = 0.0
        outcome = "Unanswered"

        if st == "submitted":
            submitted_count += 1
            q_type = key_spec["type"]

            if q_type == "Match the Following":
                expected_pairs: dict[str, str] = key_spec["expected_pairs"]
                aliases: dict[str, str] = key_spec.get("pair_aliases", {})
                submitted_pairs = resp.get("pairs") if isinstance(resp, dict) else None
                if not isinstance(submitted_pairs, dict):
                    raise ValueError(f"{qid}: Missing 'pairs' object for matching question.")

                matched = 0
                for left_k, expected_right in expected_pairs.items():
                    if left_k in submitted_pairs:
                        sub_right = str(submitted_pairs[left_k]).strip()
                        sub_right = aliases.get(sub_right, sub_right)
                        if normalize_text(sub_right) == normalize_text(expected_right):
                            matched += 1

                q_base = round(matched * float(key_spec["marks_per_pair"]), 2)
                if matched == len(expected_pairs):
                    correct_count += 1
                    outcome = f"Correct ({matched}/{len(expected_pairs)})"
                    if bonus_eligible:
                        q_bonus = float(key_spec["bonus_marks"])
                elif matched > 0:
                    outcome = f"Partial ({matched}/{len(expected_pairs)})"
                else:
                    outcome = f"Incorrect (0/{len(expected_pairs)})"

            elif q_type == "Arrange Code Blocks":
                seq = resp.get("sequence") if isinstance(resp, dict) else None
                if not isinstance(seq, list):
                    raise ValueError(f"{qid}: Missing 'sequence' list for Arrange Code Blocks.")
                if seq == key_spec["expected_sequence"] and key_spec["distractor_id"] not in seq:
                    q_base = float(key_spec["base_marks"])
                    correct_count += 1
                    outcome = "Correct"
                    if bonus_eligible:
                        q_bonus = float(key_spec["bonus_marks"])
                else:
                    outcome = "Incorrect"

            else:
                if not isinstance(resp, dict) or not isinstance(resp.get("id"), str):
                    raise ValueError(f"{qid}: Missing selected option in response.")
                sub_id = resp["id"].strip().upper()
                sub_text = str(resp.get("text", ""))
                expected_id = str(key_spec["expected_id"]).upper()
                expected_text = key_spec.get("expected_text", "")

                if qid in ("Q11", "Q12"):
                    is_correct = (sub_id == expected_id) or (
                        normalize_multiline(sub_text) == normalize_multiline(expected_text)
                    )
                else:
                    is_correct = (
                        normalize_text(sub_text) == normalize_text(expected_text)
                        if expected_text
                        else sub_id == expected_id
                    )

                if is_correct:
                    q_base = float(key_spec["base_marks"])
                    correct_count += 1
                    outcome = "Correct"
                    if bonus_eligible:
                        q_bonus = float(key_spec["bonus_marks"])
                else:
                    outcome = "Incorrect"
                    if key_spec["negative_marking"]:
                        q_neg = float(key_spec["negative_marks"])

        q_total = q_base + q_bonus - q_neg
        total_base += q_base
        total_bonus += q_bonus
        total_negative += q_neg

        question_results.append({
            "qid": qid,
            "difficulty": key_spec["difficulty"],
            "type": key_spec["type"],
            "status": st,
            "outcome": outcome,
            "elapsed_sec": None if elapsed_ds is None else elapsed_ds / 10.0,
            "revisited": revisited,
            "bonus_eligible": bonus_eligible,
            "base": q_base,
            "bonus": q_bonus,
            "negative": q_neg,
            "total": q_total,
        })

    if seen_qids != set(ANSWER_KEY.keys()):
        missing = sorted(set(ANSWER_KEY.keys()) - seen_qids)
        raise ValueError(f"Submission is missing question records: {', '.join(missing)}")

    question_results.sort(key=lambda r: int(r["qid"][1:]))
    final_score = round(total_base + total_bonus - total_negative, 2)

    return {
        "aid": aid,
        "team": team,
        "members": members,
        "mode": payload.get("mode", "unknown"),
        "submitted_count": submitted_count,
        "correct_count": correct_count,
        "total_questions": len(ANSWER_KEY),
        "completion_seconds": total_perf_ds / 10.0,
        "wall_seconds": total_wall_ds / 10.0,
        "base_score": round(total_base, 2),
        "bonus_score": round(total_bonus, 2),
        "negative_deductions": round(total_negative, 2),
        "final_score": final_score,
        "warnings": warnings,
        "questions": question_results,
    }


def fmt_num(val: float) -> str:
    return str(int(val)) if val == int(val) else f"{val:.2f}".rstrip("0").rstrip(".")


def fmt_duration(seconds: float) -> str:
    mins = int(seconds // 60)
    rem = seconds - mins * 60
    return f"{mins:02d}m {rem:05.1f}s"


def print_evaluation_report(res: dict[str, Any]) -> None:
    print("\n" + "=" * 96)
    print(f"CODEFORGE ARENA — EVALUATION REPORT | Team: {res['team']} ({res['aid']})")
    print("=" * 96)
    print(f"Members          : {', '.join(res['members'])}")
    print(f"Completion Mode  : {res['mode']}")
    print(f"Submitted        : {res['submitted_count']} / {res['total_questions']} (Fully Correct: {res['correct_count']})")
    print(f"Completion Time  : {fmt_duration(res['completion_seconds'])} ({res['completion_seconds']:.1f}s)")
    print("-" * 96)
    header = (
        f"{'QID':<4} {'Diff':<7} {'Type':<23} {'Outcome':<17} "
        f"{'Time':>7} {'Revisit':>7} {'Base':>6} {'Bonus':>6} {'Neg':>5} {'Total':>7}"
    )
    print(header)
    print("-" * 96)
    for q in res["questions"]:
        t_str = "-" if q["elapsed_sec"] is None else f"{q['elapsed_sec']:.1f}s"
        rev_str = "Yes" if q["revisited"] else "No"
        neg_str = f"-{fmt_num(q['negative'])}" if q["negative"] > 0 else "0"
        print(
            f"{q['qid']:<4} {q['difficulty']:<7} {q['type'][:22]:<23} {q['outcome'][:16]:<17} "
            f"{t_str:>7} {rev_str:>7} {fmt_num(q['base']):>6} {fmt_num(q['bonus']):>6} "
            f"{neg_str:>5} {fmt_num(q['total']):>7}"
        )
    print("-" * 96)
    print(
        f"Base Marks: {fmt_num(res['base_score'])}   |   "
        f"Speed Bonus: +{fmt_num(res['bonus_score'])}   |   "
        f"Negative: -{fmt_num(res['negative_deductions'])}   |   "
        f"FINAL SCORE: {fmt_num(res['final_score'])} / 240"
    )
    if res["warnings"]:
        print("\nCONSISTENCY WARNINGS:")
        for w in res["warnings"]:
            print(f"  [!] {w}")
    else:
        print("\nIntegrity Check  : PASSED (All opaque timing tokens and bounds consistent)")
    print("=" * 96 + "\n")


def print_leaderboard(results: list[dict[str, Any]]) -> None:
    if not results:
        print("\nNo teams have been evaluated yet.\n")
        return

    ranked = sorted(
        results,
        key=lambda r: (
            -r["final_score"],
            r["completion_seconds"],
            -r["bonus_score"],
            r["team"].casefold(),
        ),
    )

    print("\n" + "=" * 96)
    print("CODEFORGE ARENA — OFFICIAL RANKED LEADERBOARD")
    print("=" * 96)
    print(
        f"{'Rank':<5} {'Team Name':<24} {'Attempt ID':<16} {'Solved':>7} "
        f"{'Base':>6} {'Bonus':>6} {'Neg':>5} {'Score':>7} {'Time':>11}"
    )
    print("-" * 96)
    for idx, r in enumerate(ranked, start=1):
        solved = f"{r['correct_count']}/{r['total_questions']}"
        neg_str = f"-{fmt_num(r['negative_deductions'])}" if r["negative_deductions"] > 0 else "0"
        print(
            f"{idx:<5} {r['team'][:23]:<24} {r['aid']:<16} {solved:>7} "
            f"{fmt_num(r['base_score']):>6} {fmt_num(r['bonus_score']):>6} "
            f"{neg_str:>5} {fmt_num(r['final_score']):>7} {fmt_duration(r['completion_seconds']):>11}"
        )
    print("=" * 96 + "\n")


def read_pasted_json() -> str:
    print("Paste the encrypted JSON below, then enter a blank line (or 'END') on a new line:")
    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        if not line.strip() and lines:
            break
        lines.append(line)
    return "\n".join(lines).strip()


def add_to_session(session_results: dict[str, dict[str, Any]], res: dict[str, Any]) -> None:
    aid = res["aid"]
    if aid in session_results:
        print(f"[Note] Attempt {aid} ({res['team']}) was already evaluated; updating entry.")
    session_results[aid] = res


def ensure_private_key(key_path: Path) -> rsa.RSAPrivateKey:
    if not key_path.exists():
        print(f"No private key found at '{key_path}'. Starting initial RSA key-pair setup...")
        return generate_rsa_keypair(key_path)
    return load_private_key(key_path)


def interactive_loop(initial_key_path: Path) -> None:
    key_path = initial_key_path
    try:
        private_key = ensure_private_key(key_path)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    session_results: dict[str, dict[str, Any]] = {}

    while True:
        print("CODEFORGE ARENA — Organizer Evaluator")
        print("  1. Evaluate encrypted result from JSON file")
        print("  2. Evaluate encrypted result by pasting JSON")
        print("  3. Evaluate all .json files in a folder & show leaderboard")
        print("  4. Show current session ranked leaderboard")
        print("  5. Show current Public Key PEM (for app.js)")
        print("  6. Generate a new RSA key pair")
        print("  7. Exit")

        choice = input("Select an option (1-7): ").strip()

        if choice == "1":
            file_str = input("Path to encrypted result .json file: ").strip().strip('"').strip("'")
            if not file_str:
                continue
            p = Path(file_str)
            if not p.is_file():
                print(f"File not found: {p}\n")
                continue
            try:
                payload = decrypt_envelope(p.read_text(encoding="utf-8"), private_key)
                res = evaluate_payload(payload)
                add_to_session(session_results, res)
                print_evaluation_report(res)
            except Exception as exc:
                print(f"\nEvaluation failed: {exc}\n")

        elif choice == "2":
            raw = read_pasted_json()
            if not raw:
                print("No JSON pasted.\n")
                continue
            try:
                payload = decrypt_envelope(raw, private_key)
                res = evaluate_payload(payload)
                add_to_session(session_results, res)
                print_evaluation_report(res)
            except Exception as exc:
                print(f"\nEvaluation failed: {exc}\n")

        elif choice == "3":
            dir_str = input("Folder path containing encrypted .json files: ").strip().strip('"').strip("'")
            if not dir_str:
                continue
            folder = Path(dir_str)
            if not folder.is_dir():
                print(f"Directory not found: {folder}\n")
                continue
            files = sorted(folder.glob("*.json"))
            if not files:
                print(f"No .json files found in {folder}\n")
                continue
            for f in files:
                try:
                    payload = decrypt_envelope(f.read_text(encoding="utf-8"), private_key)
                    res = evaluate_payload(payload)
                    add_to_session(session_results, res)
                    print_evaluation_report(res)
                except Exception as exc:
                    print(f"[SKIPPED] {f.name}: {exc}")
            print_leaderboard(list(session_results.values()))

        elif choice == "4":
            print_leaderboard(list(session_results.values()))

        elif choice == "5":
            print_public_key_for_js(private_key)

        elif choice == "6":
            confirm = input("Overwrite existing key and generate a new RSA pair? (yes/no): ").strip().lower()
            if confirm == "yes":
                private_key = generate_rsa_keypair(key_path)

        elif choice == "7":
            break
        else:
            print("Invalid selection. Enter a number from 1 to 7.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="CODEFORGE ARENA Organizer Evaluator")
    parser.add_argument(
        "--key",
        default=DEFAULT_PRIVATE_KEY_FILE,
        help=f"Path to organizer password-protected private key PEM (default: {DEFAULT_PRIVATE_KEY_FILE})",
    )
    parser.add_argument("--setup", action="store_true", help="Generate a new RSA key pair and print public key")
    parser.add_argument("--file", help="Evaluate a single encrypted result JSON file")
    parser.add_argument("--dir", help="Evaluate all encrypted result JSON files in a folder and print leaderboard")
    args = parser.parse_args()

    key_path = Path(args.key)

    if args.setup:
        generate_rsa_keypair(key_path)
        return

    if args.file or args.dir:
        try:
            private_key = load_private_key(key_path)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(1)

        results: dict[str, dict[str, Any]] = {}
        if args.file:
            p = Path(args.file)
            payload = decrypt_envelope(p.read_text(encoding="utf-8"), private_key)
            res = evaluate_payload(payload)
            add_to_session(results, res)
            print_evaluation_report(res)

        if args.dir:
            folder = Path(args.dir)
            for f in sorted(folder.glob("*.json")):
                try:
                    payload = decrypt_envelope(f.read_text(encoding="utf-8"), private_key)
                    res = evaluate_payload(payload)
                    add_to_session(results, res)
                    print_evaluation_report(res)
                except Exception as exc:
                    print(f"[SKIPPED] {f.name}: {exc}", file=sys.stderr)
            print_leaderboard(list(results.values()))
        return

    interactive_loop(key_path)


if __name__ == "__main__":
    main()
