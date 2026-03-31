"""
DGP v1.0 Compliance Test Suite — Receipt Generation
Tests receipt body assembly, chain_hash computation, receipt_id derivation,
HMAC-SHA256 signature generation/verification, and chain linking.

Spec references:
  - Section 3.4: Receipt object fields
  - Section 6.4: Receipt Generation (Steps 1-6)
  - Section 8.1: Cryptographic primitives

Run: python3 -m pytest tests/test_receipt_generation.py -v
"""

import base64
import hashlib
import hmac
import json
import pytest
from typing import Optional


# ---------------------------------------------------------------------------
# Canonical JSON (from Appendix A)
# ---------------------------------------------------------------------------

def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_hash(obj: dict) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Receipt generator — reference implementation under test
# ---------------------------------------------------------------------------

GENESIS_HASH = "0" * 64


class ReceiptGenerator:
    """
    Implements DGP Section 6.4 receipt generation steps 1-6.
    """

    def __init__(self, signing_key: bytes):
        self._signing_key = signing_key

    def assemble_body(
        self,
        action_id: str,
        decision_id: str,
        agent_id: str,
        action_type: str,
        resource: str,
        outcome: str,
        prev_hash: str,
        timestamp: str,
        output_hash: Optional[str] = None,
        duration_ms: Optional[int] = None,
    ) -> dict:
        """
        Step 2: Assemble receipt body.
        Only hashable fields are included (no chain_hash, receipt_id, signature yet).
        """
        body = {
            "action_id": action_id,
            "decision_id": decision_id,
            "agent_id": agent_id,
            "action_type": action_type,
            "resource": resource,
            "outcome": outcome,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
        }
        if output_hash is not None:
            body["output_hash"] = output_hash
        if duration_ms is not None:
            body["duration_ms"] = duration_ms
        return body

    def compute_chain_hash(self, body: dict) -> str:
        """Step 3: chain_hash = SHA-256(canonical_json(receipt_body))"""
        return compute_hash(body)

    def derive_receipt_id(self, chain_hash: str, timestamp: str) -> str:
        """Step 4: receipt_id = 'rcpt_' + SHA-256(chain_hash + timestamp)[:16]"""
        raw = (chain_hash + timestamp).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        return "rcpt_" + digest[:16]

    def sign(self, chain_hash: str) -> str:
        """Step 5: HMAC-SHA256(chain_hash, key), base64url encoded."""
        mac = hmac.new(self._signing_key, chain_hash.encode("utf-8"), hashlib.sha256)
        return base64.urlsafe_b64encode(mac.digest()).decode("ascii")

    def verify_signature(self, chain_hash: str, signature: str) -> bool:
        """Constant-time HMAC verification."""
        expected_sig = self.sign(chain_hash)
        return hmac.compare_digest(expected_sig, signature)

    def generate(
        self,
        action_id: str,
        decision_id: str,
        agent_id: str,
        action_type: str,
        resource: str,
        outcome: str,
        timestamp: str,
        prev_hash: str = GENESIS_HASH,
        output_hash: Optional[str] = None,
        duration_ms: Optional[int] = None,
    ) -> dict:
        """
        Full Section 6.4 pipeline, steps 1-6.
        Returns a complete DGP.ExecutionReceipt dict.
        """
        # Step 1: prev_hash already passed in (caller retrieves from chain)
        # Step 2: assemble body
        body = self.assemble_body(
            action_id=action_id,
            decision_id=decision_id,
            agent_id=agent_id,
            action_type=action_type,
            resource=resource,
            outcome=outcome,
            prev_hash=prev_hash,
            timestamp=timestamp,
            output_hash=output_hash,
            duration_ms=duration_ms,
        )
        # Step 3: chain_hash
        chain_hash = self.compute_chain_hash(body)
        # Step 4: receipt_id
        receipt_id = self.derive_receipt_id(chain_hash, timestamp)
        # Step 5: signature
        signature = self.sign(chain_hash)

        # Step 6: return full receipt
        return {
            "dgp_version": "1.0",
            "receipt_id": receipt_id,
            "action_id": action_id,
            "decision_id": decision_id,
            "agent_id": agent_id,
            "action_type": action_type,
            "resource": resource,
            "outcome": outcome,
            "chain_hash": chain_hash,
            "prev_hash": prev_hash,
            "signature": signature,
            "signature_algorithm": "hmac-sha256",
            "timestamp": timestamp,
            **({"output_hash": output_hash} if output_hash else {}),
            **({"duration_ms": duration_ms} if duration_ms is not None else {}),
        }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

TEST_KEY = b"test-signing-key-32-bytes-long!!"


@pytest.fixture
def gen() -> ReceiptGenerator:
    return ReceiptGenerator(signing_key=TEST_KEY)


BASE_PARAMS = {
    "action_id": "550e8400-e29b-41d4-a716-446655440000",
    "decision_id": "660e8400-e29b-41d4-a716-446655440001",
    "agent_id": "agent-001",
    "action_type": "db.write.users",
    "resource": "db://users",
    "outcome": "success",
    "timestamp": "2026-03-31T12:00:00Z",
}


# ===========================================================================
# Receipt body assembly (Section 6.4, Step 2)
# ===========================================================================

class TestReceiptBodyAssembly:

    def test_body_contains_all_required_fields(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        required = {"action_id", "decision_id", "agent_id", "action_type",
                    "resource", "outcome", "prev_hash", "timestamp"}
        assert required.issubset(body.keys())

    def test_body_action_id_matches(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert body["action_id"] == BASE_PARAMS["action_id"]

    def test_body_decision_id_matches(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert body["decision_id"] == BASE_PARAMS["decision_id"]

    def test_body_agent_id_matches(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert body["agent_id"] == BASE_PARAMS["agent_id"]

    def test_body_prev_hash_genesis(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert body["prev_hash"] == "0" * 64

    def test_body_with_output_hash(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH, output_hash="f" * 64)
        assert body["output_hash"] == "f" * 64

    def test_body_with_duration_ms(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH, duration_ms=125)
        assert body["duration_ms"] == 125

    def test_body_without_optional_fields_excludes_them(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert "output_hash" not in body
        assert "duration_ms" not in body

    def test_body_does_not_contain_chain_hash(self, gen):
        """chain_hash is computed FROM the body — it must not be in the body itself."""
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert "chain_hash" not in body

    def test_body_does_not_contain_receipt_id(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert "receipt_id" not in body

    def test_body_does_not_contain_signature(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert "signature" not in body


# ===========================================================================
# chain_hash computation (Section 6.4, Step 3)
# ===========================================================================

class TestChainHashComputation:

    def test_chain_hash_is_64_hex_chars(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        ch = gen.compute_chain_hash(body)
        assert len(ch) == 64
        assert all(c in "0123456789abcdef" for c in ch)

    def test_chain_hash_is_deterministic(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert gen.compute_chain_hash(body) == gen.compute_chain_hash(body)

    def test_chain_hash_changes_with_different_outcome(self, gen):
        body_success = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        params_fail = {**BASE_PARAMS, "outcome": "failure"}
        body_fail = gen.assemble_body(**params_fail, prev_hash=GENESIS_HASH)
        assert gen.compute_chain_hash(body_success) != gen.compute_chain_hash(body_fail)

    def test_chain_hash_changes_with_different_prev_hash(self, gen):
        body1 = gen.assemble_body(**BASE_PARAMS, prev_hash="0" * 64)
        body2 = gen.assemble_body(**BASE_PARAMS, prev_hash="a" * 64)
        assert gen.compute_chain_hash(body1) != gen.compute_chain_hash(body2)

    def test_chain_hash_uses_canonical_json(self, gen):
        """chain_hash must be SHA-256 of canonical JSON, not arbitrary serialization."""
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        canonical = canonical_json(body)
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert gen.compute_chain_hash(body) == expected

    def test_chain_hash_is_sha256_not_md5(self, gen):
        body = gen.assemble_body(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        ch = gen.compute_chain_hash(body)
        # SHA-256 produces 64 hex chars; MD5 would produce 32
        assert len(ch) == 64


# ===========================================================================
# receipt_id derivation (Section 6.4, Step 4)
# ===========================================================================

class TestReceiptIdDerivationInGenerator:

    def test_receipt_id_format(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert receipt["receipt_id"].startswith("rcpt_")
        assert len(receipt["receipt_id"]) == 21

    def test_receipt_id_matches_spec_derivation(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        chain_hash = receipt["chain_hash"]
        timestamp = receipt["timestamp"]
        raw = (chain_hash + timestamp).encode("utf-8")
        expected = "rcpt_" + hashlib.sha256(raw).hexdigest()[:16]
        assert receipt["receipt_id"] == expected

    def test_receipt_id_is_deterministic(self, gen):
        r1 = gen.generate(**BASE_PARAMS)
        r2 = gen.generate(**BASE_PARAMS)
        assert r1["receipt_id"] == r2["receipt_id"]

    def test_receipt_id_changes_with_different_timestamp(self, gen):
        p1 = {**BASE_PARAMS, "timestamp": "2026-03-31T12:00:00Z"}
        p2 = {**BASE_PARAMS, "timestamp": "2026-03-31T12:00:01Z"}
        r1 = gen.generate(**p1)
        r2 = gen.generate(**p2)
        assert r1["receipt_id"] != r2["receipt_id"]

    def test_receipt_id_changes_with_different_action(self, gen):
        p1 = {**BASE_PARAMS, "action_id": "550e8400-e29b-41d4-a716-446655440000"}
        p2 = {**BASE_PARAMS, "action_id": "550e8400-e29b-41d4-a716-446655440099"}
        r1 = gen.generate(**p1)
        r2 = gen.generate(**p2)
        assert r1["receipt_id"] != r2["receipt_id"]


# ===========================================================================
# Signature generation and verification (Section 6.4, Step 5)
# ===========================================================================

class TestSignatureGeneration:

    def test_signature_is_base64url_encoded(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        sig = receipt["signature"]
        # base64url uses A-Z, a-z, 0-9, -, _  (no +, /)
        assert "+" not in sig
        assert "/" not in sig
        # Must be decodable
        decoded = base64.urlsafe_b64decode(sig + "==")
        assert len(decoded) == 32  # HMAC-SHA256 = 32 bytes

    def test_signature_is_hmac_sha256(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        chain_hash = receipt["chain_hash"]
        expected_mac = hmac.new(TEST_KEY, chain_hash.encode("utf-8"), hashlib.sha256)
        expected_sig = base64.urlsafe_b64encode(expected_mac.digest()).decode("ascii")
        assert receipt["signature"] == expected_sig

    def test_signature_algorithm_field_is_hmac_sha256(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert receipt["signature_algorithm"] == "hmac-sha256"

    def test_signature_changes_with_different_key(self):
        gen1 = ReceiptGenerator(signing_key=b"key-one-32-bytes-padding-xxxxxxx")
        gen2 = ReceiptGenerator(signing_key=b"key-two-32-bytes-padding-xxxxxxx")
        r1 = gen1.generate(**BASE_PARAMS)
        r2 = gen2.generate(**BASE_PARAMS)
        assert r1["signature"] != r2["signature"]

    def test_signature_changes_with_different_chain_hash(self, gen):
        p1 = {**BASE_PARAMS, "outcome": "success"}
        p2 = {**BASE_PARAMS, "outcome": "failure"}
        r1 = gen.generate(**p1)
        r2 = gen.generate(**p2)
        assert r1["signature"] != r2["signature"]

    def test_signature_is_deterministic(self, gen):
        sig1 = gen.sign("a" * 64)
        sig2 = gen.sign("a" * 64)
        assert sig1 == sig2


class TestSignatureVerification:

    def test_valid_signature_verifies(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert gen.verify_signature(receipt["chain_hash"], receipt["signature"]) is True

    def test_tampered_chain_hash_fails_verification(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        tampered_hash = "f" * 64
        assert gen.verify_signature(tampered_hash, receipt["signature"]) is False

    def test_tampered_signature_fails_verification(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        tampered_sig = base64.urlsafe_b64encode(b"\x00" * 32).decode("ascii")
        assert gen.verify_signature(receipt["chain_hash"], tampered_sig) is False

    def test_wrong_key_fails_verification(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        wrong_key_gen = ReceiptGenerator(signing_key=b"wrong-key-32-bytes-padding-xxxxx")
        assert wrong_key_gen.verify_signature(receipt["chain_hash"], receipt["signature"]) is False

    def test_empty_signature_fails_verification(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert gen.verify_signature(receipt["chain_hash"], "") is False


# ===========================================================================
# Chain linking — prev_hash (Section 6.4, Steps 1 & 2)
# ===========================================================================

class TestChainLinking:

    def test_genesis_receipt_prev_hash_is_64_zeros(self, gen):
        receipt = gen.generate(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        assert receipt["prev_hash"] == "0" * 64

    def test_second_receipt_prev_hash_is_first_chain_hash(self, gen):
        r1 = gen.generate(**BASE_PARAMS)
        params2 = {
            **BASE_PARAMS,
            "action_id": "550e8400-e29b-41d4-a716-446655440099",
            "timestamp": "2026-03-31T12:00:01Z",
            "prev_hash": r1["chain_hash"],
        }
        r2 = gen.generate(**params2)
        assert r2["prev_hash"] == r1["chain_hash"]

    def test_three_receipt_chain_links_correctly(self, gen):
        r1 = gen.generate(**BASE_PARAMS)

        params2 = {
            **BASE_PARAMS,
            "action_id": "550e8400-e29b-41d4-a716-446655440001",
            "timestamp": "2026-03-31T12:00:01Z",
            "prev_hash": r1["chain_hash"],
        }
        r2 = gen.generate(**params2)

        params3 = {
            **BASE_PARAMS,
            "action_id": "550e8400-e29b-41d4-a716-446655440002",
            "timestamp": "2026-03-31T12:00:02Z",
            "prev_hash": r2["chain_hash"],
        }
        r3 = gen.generate(**params3)

        assert r2["prev_hash"] == r1["chain_hash"]
        assert r3["prev_hash"] == r2["chain_hash"]

    def test_chain_hash_not_equal_to_prev_hash(self, gen):
        """chain_hash is a hash of THIS receipt's body; prev_hash is from the PRIOR receipt."""
        r1 = gen.generate(**BASE_PARAMS)
        assert r1["chain_hash"] != r1["prev_hash"]

    def test_different_prev_hash_produces_different_chain_hash(self, gen):
        r_genesis = gen.generate(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        r_nongenesis = gen.generate(**BASE_PARAMS, prev_hash="a" * 64)
        assert r_genesis["chain_hash"] != r_nongenesis["chain_hash"]

    def test_receipt_id_stable_across_chain_position(self, gen):
        """
        receipt_id is derived from chain_hash + timestamp.
        The same action at the same timestamp in a different chain position produces
        a different receipt_id because prev_hash changes chain_hash.
        """
        r_pos1 = gen.generate(**BASE_PARAMS, prev_hash=GENESIS_HASH)
        r_pos2 = gen.generate(**BASE_PARAMS, prev_hash="a" * 64)
        assert r_pos1["receipt_id"] != r_pos2["receipt_id"]


# ===========================================================================
# Full receipt object structure
# ===========================================================================

class TestReceiptStructure:

    def test_full_receipt_has_dgp_version(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert receipt["dgp_version"] == "1.0"

    def test_full_receipt_has_all_required_fields(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        required = {
            "dgp_version", "receipt_id", "action_id", "decision_id",
            "agent_id", "action_type", "resource", "outcome",
            "chain_hash", "prev_hash", "signature", "timestamp",
        }
        assert required.issubset(receipt.keys())

    def test_outcome_success(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert receipt["outcome"] == "success"

    def test_outcome_failure(self, gen):
        receipt = gen.generate(**{**BASE_PARAMS, "outcome": "failure"})
        assert receipt["outcome"] == "failure"

    def test_outcome_partial(self, gen):
        receipt = gen.generate(**{**BASE_PARAMS, "outcome": "partial"})
        assert receipt["outcome"] == "partial"

    def test_optional_output_hash_present_when_provided(self, gen):
        receipt = gen.generate(**BASE_PARAMS, output_hash="e" * 64)
        assert receipt["output_hash"] == "e" * 64

    def test_optional_duration_ms_present_when_provided(self, gen):
        receipt = gen.generate(**BASE_PARAMS, duration_ms=42)
        assert receipt["duration_ms"] == 42

    def test_chain_hash_is_64_hex_chars(self, gen):
        receipt = gen.generate(**BASE_PARAMS)
        assert len(receipt["chain_hash"]) == 64
        assert all(c in "0123456789abcdef" for c in receipt["chain_hash"])

    def test_receipt_is_fully_self_consistent(self, gen):
        """
        Verify the complete internal consistency of a generated receipt:
        - chain_hash = SHA-256(canonical_json(body))
        - receipt_id = rcpt_ + SHA-256(chain_hash + timestamp)[:16]
        - signature = HMAC-SHA256(chain_hash, key)
        """
        receipt = gen.generate(**BASE_PARAMS, output_hash="d" * 64, duration_ms=100)

        # Reconstruct the body (fields that feed chain_hash)
        body = gen.assemble_body(
            action_id=receipt["action_id"],
            decision_id=receipt["decision_id"],
            agent_id=receipt["agent_id"],
            action_type=receipt["action_type"],
            resource=receipt["resource"],
            outcome=receipt["outcome"],
            prev_hash=receipt["prev_hash"],
            timestamp=receipt["timestamp"],
            output_hash=receipt["output_hash"],
            duration_ms=receipt["duration_ms"],
        )

        # chain_hash
        expected_chain_hash = compute_hash(body)
        assert receipt["chain_hash"] == expected_chain_hash

        # receipt_id
        raw = (expected_chain_hash + receipt["timestamp"]).encode("utf-8")
        expected_receipt_id = "rcpt_" + hashlib.sha256(raw).hexdigest()[:16]
        assert receipt["receipt_id"] == expected_receipt_id

        # signature
        assert gen.verify_signature(receipt["chain_hash"], receipt["signature"]) is True
