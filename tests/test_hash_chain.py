"""
DGP v1.0 Compliance Test Suite — Hash Chain
Tests canonical JSON serialization, SHA-256 computation, receipt ID derivation,
chain verification, genesis block rules, and tamper detection.

Spec references:
  - Appendix A: Canonical JSON Specification
  - Appendix B: Test Vectors
  - Section 6.4: Receipt Generation (chain_hash, receipt_id derivation)
  - Section 6.5: Audit Trail (entry_hash, chain verification)

Run: python3 -m pytest tests/test_hash_chain.py -v
"""

import copy
import hashlib
import json
import pytest
from typing import Any


# ---------------------------------------------------------------------------
# Reference implementation (from Appendix A)
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    """
    Canonical JSON per DGP Appendix A:
    - Sort keys lexicographically (Unicode code point order)
    - Compact separators: "," and ":"
    - ASCII encoding: non-ASCII escaped as \\uXXXX
    - No trailing newline
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_hash(obj: Any) -> str:
    """SHA-256 of canonical JSON, UTF-8 encoded. Returns lowercase hex."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def derive_receipt_id(chain_hash: str, timestamp: str) -> str:
    """
    DGP Section 6.4, Step 4:
    receipt_id = "rcpt_" + SHA-256(chain_hash + timestamp)[:16]
    """
    raw = (chain_hash + timestamp).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return "rcpt_" + digest[:16]


# ---------------------------------------------------------------------------
# Audit chain helpers
# ---------------------------------------------------------------------------

def make_audit_entry(
    sequence_number: int,
    actor: str,
    action: str,
    resource: str,
    previous_hash: str,
    timestamp: str,
    details: dict = None,
) -> dict:
    """Build an audit entry and compute its entry_hash from canonical JSON."""
    body = {
        "sequence_number": sequence_number,
        "actor": actor,
        "action": action,
        "resource": resource,
        "previous_hash": previous_hash,
        "timestamp": timestamp,
    }
    if details:
        body["details"] = details
    entry_hash = compute_hash(body)
    return {**body, "entry_hash": entry_hash}


def verify_chain(entries: list[dict]) -> bool:
    """
    DGP Section 6.5: Chain Verification.
    - Recompute entry_hash from fields (excluding entry_hash itself)
    - Verify entry.previous_hash == prior.entry_hash
    - Genesis previous_hash MUST be "0" * 64
    Returns True if valid, raises AssertionError on any mismatch.
    """
    if not entries:
        return True

    # Genesis check
    assert entries[0]["previous_hash"] == "0" * 64, (
        f"Genesis block previous_hash must be 64 zeros, got: {entries[0]['previous_hash']}"
    )

    for i, entry in enumerate(entries):
        # Recompute hash from fields (strip entry_hash before hashing)
        hashable = {k: v for k, v in entry.items() if k != "entry_hash"}
        recomputed = compute_hash(hashable)
        assert recomputed == entry["entry_hash"], (
            f"entry_hash mismatch at index {i}: "
            f"expected {recomputed}, got {entry['entry_hash']}"
        )

        # Chain linkage: each entry's previous_hash must match the prior entry_hash
        if i > 0:
            expected_prev = entries[i - 1]["entry_hash"]
            assert entry["previous_hash"] == expected_prev, (
                f"Chain broken at index {i}: previous_hash {entry['previous_hash']} "
                f"!= prior entry_hash {expected_prev}"
            )

    return True


# ===========================================================================
# Appendix A — Canonical JSON
# ===========================================================================

class TestCanonicalJson:

    def test_appendix_b1_test_vector(self):
        """Appendix B.1: keys must be sorted lexicographically."""
        obj = {"zebra": 1, "alpha": "hello", "nested": {"b": 2, "a": 1}}
        result = canonical_json(obj)
        assert result == '{"alpha":"hello","nested":{"a":1,"b":2},"zebra":1}'

    def test_keys_sorted_lexicographically(self):
        obj = {"z": 1, "a": 2, "m": 3}
        result = canonical_json(obj)
        # 'a' < 'm' < 'z' in Unicode code point order
        assert result == '{"a":2,"m":3,"z":1}'

    def test_compact_separators_no_spaces(self):
        obj = {"key": "value", "num": 42}
        result = canonical_json(obj)
        assert " " not in result

    def test_compact_separators_colon_no_space(self):
        obj = {"x": 1}
        result = canonical_json(obj)
        assert '": "' not in result
        assert '"x":1' in result

    def test_compact_separators_comma_no_space(self):
        obj = {"a": 1, "b": 2}
        result = canonical_json(obj)
        assert '", "' not in result

    def test_no_trailing_newline(self):
        obj = {"key": "value"}
        result = canonical_json(obj)
        assert not result.endswith("\n")

    def test_ascii_encoding_non_ascii_escaped(self):
        obj = {"name": "caf\u00e9"}  # é = U+00E9
        result = canonical_json(obj)
        assert "\\u00e9" in result
        assert "é" not in result

    def test_ascii_encoding_chinese_characters(self):
        obj = {"msg": "\u4e2d\u6587"}
        result = canonical_json(obj)
        assert "\\u4e2d" in result
        assert "\\u6587" in result

    def test_empty_object(self):
        assert canonical_json({}) == "{}"

    def test_nested_objects_sorted_recursively(self):
        obj = {"outer_b": {"inner_z": 1, "inner_a": 2}, "outer_a": "x"}
        result = canonical_json(obj)
        # outer_a before outer_b; inner_a before inner_z
        parsed = json.loads(result)
        outer_keys = list(parsed.keys())
        inner_keys = list(parsed["outer_b"].keys())
        assert outer_keys == sorted(outer_keys)
        assert inner_keys == sorted(inner_keys)

    def test_arrays_preserve_order(self):
        """Arrays are NOT sorted — only object keys are sorted."""
        obj = {"items": [3, 1, 2]}
        result = canonical_json(obj)
        assert '"items":[3,1,2]' in result

    def test_boolean_values(self):
        obj = {"flag": True, "other": False}
        result = canonical_json(obj)
        assert '"flag":true' in result
        assert '"other":false' in result

    def test_null_value(self):
        obj = {"key": None}
        result = canonical_json(obj)
        assert '"key":null' in result

    def test_integer_vs_float(self):
        obj = {"int_val": 1, "float_val": 1.5}
        result = canonical_json(obj)
        assert '"float_val":1.5' in result
        assert '"int_val":1' in result

    def test_same_object_always_produces_same_output(self):
        obj = {"c": 3, "a": 1, "b": 2}
        assert canonical_json(obj) == canonical_json(obj)

    def test_key_ordering_unicode_code_points(self):
        """Keys sorted by Unicode code point, not locale."""
        obj = {"Z": 1, "a": 2}  # 'Z' (U+005A) < 'a' (U+0061)
        result = canonical_json(obj)
        parsed = json.loads(result)
        keys = list(parsed.keys())
        assert keys == sorted(keys)


# ===========================================================================
# SHA-256 computation
# ===========================================================================

class TestSHA256Computation:

    def test_hash_is_64_hex_chars(self):
        result = compute_hash({"key": "value"})
        assert len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)

    def test_hash_is_lowercase(self):
        result = compute_hash({"key": "VALUE"})
        assert result == result.lower()

    def test_known_hash_empty_object(self):
        """SHA-256 of b'{}' is a known value."""
        expected = hashlib.sha256(b"{}").hexdigest()
        assert compute_hash({}) == expected

    def test_known_hash_simple(self):
        """Verify against direct SHA-256 computation."""
        obj = {"a": 1}
        canonical = canonical_json(obj)
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert compute_hash(obj) == expected

    def test_key_order_does_not_affect_hash(self):
        """Two dicts with same keys/values but different insertion order hash identically."""
        obj1 = {"z": 1, "a": 2}
        obj2 = {"a": 2, "z": 1}
        assert compute_hash(obj1) == compute_hash(obj2)

    def test_different_values_produce_different_hashes(self):
        obj1 = {"key": "value1"}
        obj2 = {"key": "value2"}
        assert compute_hash(obj1) != compute_hash(obj2)

    def test_extra_whitespace_changes_hash(self):
        """Canonical JSON has no whitespace; adding it would change hash if used directly."""
        canonical = canonical_json({"a": 1})
        with_space = canonical.replace(":", ": ")
        h1 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        h2 = hashlib.sha256(with_space.encode("utf-8")).hexdigest()
        assert h1 != h2

    def test_utf8_encoding_used_for_hash(self):
        """Hash must use UTF-8 encoding of the canonical JSON string."""
        obj = {"key": "value"}
        canonical = canonical_json(obj)
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        wrong = hashlib.sha256(canonical.encode("utf-16")).hexdigest()
        result = compute_hash(obj)
        assert result == expected
        assert result != wrong


# ===========================================================================
# Receipt ID derivation (Section 6.4, Step 4)
# ===========================================================================

class TestReceiptIdDerivation:

    def test_receipt_id_has_rcpt_prefix(self):
        chain_hash = "a" * 64
        timestamp = "2026-03-31T12:00:00Z"
        receipt_id = derive_receipt_id(chain_hash, timestamp)
        assert receipt_id.startswith("rcpt_")

    def test_receipt_id_hex_portion_is_16_chars(self):
        chain_hash = "b" * 64
        timestamp = "2026-03-31T12:00:00Z"
        receipt_id = derive_receipt_id(chain_hash, timestamp)
        hex_part = receipt_id[5:]  # strip "rcpt_"
        assert len(hex_part) == 16

    def test_receipt_id_hex_portion_is_lowercase_hex(self):
        chain_hash = "c" * 64
        timestamp = "2026-03-31T12:00:00Z"
        receipt_id = derive_receipt_id(chain_hash, timestamp)
        hex_part = receipt_id[5:]
        assert all(c in "0123456789abcdef" for c in hex_part)

    def test_receipt_id_derivation_is_deterministic(self):
        chain_hash = "deadbeef" * 8
        timestamp = "2026-03-31T12:00:00Z"
        r1 = derive_receipt_id(chain_hash, timestamp)
        r2 = derive_receipt_id(chain_hash, timestamp)
        assert r1 == r2

    def test_receipt_id_changes_with_different_chain_hash(self):
        ts = "2026-03-31T12:00:00Z"
        r1 = derive_receipt_id("a" * 64, ts)
        r2 = derive_receipt_id("b" * 64, ts)
        assert r1 != r2

    def test_receipt_id_changes_with_different_timestamp(self):
        ch = "a" * 64
        r1 = derive_receipt_id(ch, "2026-03-31T12:00:00Z")
        r2 = derive_receipt_id(ch, "2026-03-31T12:00:01Z")
        assert r1 != r2

    def test_receipt_id_is_first_16_hex_chars_of_sha256(self):
        """Verify exact derivation: SHA-256(chain_hash + timestamp)[:16]."""
        chain_hash = "f" * 64
        timestamp = "2026-03-31T00:00:00Z"
        raw = (chain_hash + timestamp).encode("utf-8")
        full_digest = hashlib.sha256(raw).hexdigest()
        expected = "rcpt_" + full_digest[:16]
        assert derive_receipt_id(chain_hash, timestamp) == expected

    def test_genesis_prev_hash_in_receipt_id(self):
        """Genesis receipt uses prev_hash = '0' * 64 in body; receipt_id derived from chain_hash."""
        genesis_chain_hash = compute_hash({
            "action_id": "550e8400-e29b-41d4-a716-446655440000",
            "prev_hash": "0" * 64,
            "timestamp": "2026-03-31T12:00:00Z",
        })
        timestamp = "2026-03-31T12:00:00Z"
        receipt_id = derive_receipt_id(genesis_chain_hash, timestamp)
        assert receipt_id.startswith("rcpt_")
        assert len(receipt_id) == 21  # "rcpt_" (5) + 16


# ===========================================================================
# Audit chain verification (Section 6.5)
# ===========================================================================

class TestChainVerification:

    def _build_chain(self, n: int) -> list[dict]:
        """Build a valid hash chain of n entries."""
        entries = []
        prev_hash = "0" * 64
        for i in range(1, n + 1):
            ts = f"2026-03-31T12:00:{i:02d}Z"
            entry = make_audit_entry(
                sequence_number=i,
                actor="agent-001",
                action="db.write.users",
                resource="db://users",
                previous_hash=prev_hash,
                timestamp=ts,
            )
            entries.append(entry)
            prev_hash = entry["entry_hash"]
        return entries

    def test_single_genesis_entry_valid(self):
        entries = self._build_chain(1)
        assert verify_chain(entries) is True

    def test_two_entry_chain_valid(self):
        entries = self._build_chain(2)
        assert verify_chain(entries) is True

    def test_ten_entry_chain_valid(self):
        entries = self._build_chain(10)
        assert verify_chain(entries) is True

    def test_genesis_previous_hash_is_64_zeros(self):
        entries = self._build_chain(1)
        assert entries[0]["previous_hash"] == "0" * 64

    def test_chain_links_correctly(self):
        entries = self._build_chain(3)
        # Entry 2's previous_hash must equal entry 1's entry_hash
        assert entries[1]["previous_hash"] == entries[0]["entry_hash"]
        # Entry 3's previous_hash must equal entry 2's entry_hash
        assert entries[2]["previous_hash"] == entries[1]["entry_hash"]

    def test_empty_chain_valid(self):
        assert verify_chain([]) is True

    def test_genesis_with_nonzero_previous_hash_fails(self):
        entry = make_audit_entry(
            sequence_number=1,
            actor="agent-001",
            action="db.read",
            resource="db://users",
            previous_hash="a" * 64,  # wrong — should be zeros
            timestamp="2026-03-31T12:00:01Z",
        )
        with pytest.raises(AssertionError, match="64 zeros"):
            verify_chain([entry])


# ===========================================================================
# Tamper detection
# ===========================================================================

class TestTamperDetection:

    def _build_chain(self, n: int) -> list[dict]:
        entries = []
        prev_hash = "0" * 64
        for i in range(1, n + 1):
            ts = f"2026-03-31T12:00:{i:02d}Z"
            entry = make_audit_entry(
                sequence_number=i,
                actor="agent-001",
                action="db.write.users",
                resource="db://users",
                previous_hash=prev_hash,
                timestamp=ts,
            )
            entries.append(entry)
            prev_hash = entry["entry_hash"]
        return entries

    def test_modify_first_entry_body_detected(self):
        entries = self._build_chain(3)
        # Tamper: change actor in first entry without updating entry_hash
        tampered = copy.deepcopy(entries)
        tampered[0]["actor"] = "evil-agent"
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_modify_middle_entry_body_detected(self):
        entries = self._build_chain(5)
        tampered = copy.deepcopy(entries)
        tampered[2]["action"] = "db.delete.users"  # tamper action field
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_modify_last_entry_body_detected(self):
        entries = self._build_chain(3)
        tampered = copy.deepcopy(entries)
        tampered[-1]["resource"] = "db://sensitive_table"
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_modify_entry_hash_directly_detected(self):
        entries = self._build_chain(3)
        tampered = copy.deepcopy(entries)
        # Manually swap entry_hash without touching body — breaks chain linkage
        tampered[0]["entry_hash"] = "0" * 64
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_swap_entries_order_detected(self):
        entries = self._build_chain(3)
        tampered = copy.deepcopy(entries)
        # Swap entry 0 and entry 1 — previous_hash chain breaks
        tampered[0], tampered[1] = tampered[1], tampered[0]
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_delete_middle_entry_detected(self):
        entries = self._build_chain(4)
        tampered = copy.deepcopy(entries)
        del tampered[1]  # remove second entry — chain gap
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_insert_forged_entry_detected(self):
        entries = self._build_chain(3)
        tampered = copy.deepcopy(entries)
        # Insert a forged entry between index 0 and 1
        forged = make_audit_entry(
            sequence_number=99,
            actor="forger",
            action="db.delete.all",
            resource="db://everything",
            previous_hash=entries[0]["entry_hash"],
            timestamp="2026-03-31T12:00:99Z",
        )
        tampered.insert(1, forged)
        # Entry at index 2 (original index 1) previous_hash now won't match forged entry_hash
        with pytest.raises(AssertionError):
            verify_chain(tampered)

    def test_unchanged_chain_passes_after_deepcopy(self):
        entries = self._build_chain(5)
        copy_entries = copy.deepcopy(entries)
        assert verify_chain(copy_entries) is True
