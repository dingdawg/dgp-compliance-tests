"""
DGP v1.0 Compliance Test Suite — Schema Validation
Tests all four JSON schemas: ActionRequest, PolicyDecision, ExecutionReceipt, AuditEntry.

Run: python3 -m pytest tests/test_schema_validation.py -v
"""

import json
import os
import pytest
from jsonschema import validate, ValidationError, Draft202012Validator, FormatChecker

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SCHEMA_DIR = os.path.join(os.path.dirname(__file__), "..", "schemas")


def load_schema(name: str) -> dict:
    path = os.path.join(SCHEMA_DIR, name)
    with open(path) as f:
        return json.load(f)


def assert_valid(schema: dict, instance: dict) -> None:
    validate(instance=instance, schema=schema, cls=Draft202012Validator, format_checker=FormatChecker())


def assert_invalid(schema: dict, instance: dict) -> None:
    with pytest.raises(ValidationError):
        validate(instance=instance, schema=schema, cls=Draft202012Validator, format_checker=FormatChecker())


# ---------------------------------------------------------------------------
# Fixtures — load schemas once
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def action_request_schema():
    return load_schema("ActionRequest.schema.json")


@pytest.fixture(scope="module")
def policy_decision_schema():
    return load_schema("PolicyDecision.schema.json")


@pytest.fixture(scope="module")
def execution_receipt_schema():
    return load_schema("ExecutionReceipt.schema.json")


@pytest.fixture(scope="module")
def audit_entry_schema():
    return load_schema("AuditEntry.schema.json")


# ---------------------------------------------------------------------------
# Minimal valid objects (baselines)
# ---------------------------------------------------------------------------

VALID_ACTION_REQUEST = {
    "dgp_version": "1.0",
    "action_id": "550e8400-e29b-41d4-a716-446655440000",
    "action_type": "db.write.users",
    "agent_id": "agent-001",
    "resource": "postgres://db/users",
    "timestamp": "2026-03-31T12:00:00Z",
}

VALID_POLICY_DECISION = {
    "dgp_version": "1.0",
    "decision_id": "660e8400-e29b-41d4-a716-446655440001",
    "action_id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "APPROVED",
    "risk_score": 0.2,
    "timestamp": "2026-03-31T12:00:01Z",
    "expires_at": "2026-03-31T12:01:01Z",
}

VALID_EXECUTION_RECEIPT = {
    "dgp_version": "1.0",
    "receipt_id": "rcpt_a1b2c3d4e5f6a7b8",
    "action_id": "550e8400-e29b-41d4-a716-446655440000",
    "decision_id": "660e8400-e29b-41d4-a716-446655440001",
    "agent_id": "agent-001",
    "action_type": "db.write.users",
    "resource": "postgres://db/users",
    "outcome": "success",
    "chain_hash": "a" * 64,
    "prev_hash": "0" * 64,
    "signature": "c2lnbmF0dXJl",
    "timestamp": "2026-03-31T12:00:02Z",
}

VALID_AUDIT_ENTRY = {
    "dgp_version": "1.0",
    "sequence_number": 1,
    "entry_id": "770e8400-e29b-41d4-a716-446655440002",
    "receipt_id": "rcpt_a1b2c3d4e5f6a7b8",
    "actor": "agent-001",
    "action": "db.write.users",
    "resource": "postgres://db/users",
    "previous_hash": "0" * 64,
    "entry_hash": "b" * 64,
    "timestamp": "2026-03-31T12:00:03Z",
}


# ===========================================================================
# ActionRequest
# ===========================================================================

class TestActionRequestValid:
    def test_minimal_valid(self, action_request_schema):
        assert_valid(action_request_schema, VALID_ACTION_REQUEST)

    def test_with_optional_parameters(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "parameters": {"table": "users", "row_id": 42}}
        assert_valid(action_request_schema, doc)

    def test_with_optional_context(self, action_request_schema):
        doc = {
            **VALID_ACTION_REQUEST,
            "context": {
                "session_id": "sess-abc",
                "user_id": "usr-001",
                "environment": "production",
                "tenant_id": "tenant-x",
            },
        }
        assert_valid(action_request_schema, doc)

    def test_with_budget(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "budget": {"max_spend": "$1.50", "currency": "USD"}}
        assert_valid(action_request_schema, doc)

    def test_action_type_simple(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "action_type": "read"}
        assert_valid(action_request_schema, doc)

    def test_action_type_deep_dotnotation(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "action_type": "db.write.users.bulk"}
        assert_valid(action_request_schema, doc)


class TestActionRequestMissingRequired:
    @pytest.mark.parametrize("field", [
        "dgp_version", "action_id", "action_type", "agent_id", "resource", "timestamp"
    ])
    def test_missing_required_field(self, action_request_schema, field):
        doc = {k: v for k, v in VALID_ACTION_REQUEST.items() if k != field}
        assert_invalid(action_request_schema, doc)


class TestActionRequestInvalidTypes:
    def test_action_id_not_uuid(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "action_id": "not-a-uuid"}
        assert_invalid(action_request_schema, doc)

    def test_timestamp_not_datetime(self, action_request_schema):
        """Note: JSON Schema 2020-12 treats 'format' as annotation only.
        Implementations SHOULD validate date-time format but the schema
        alone does not enforce it. This test verifies type (string) instead."""
        doc = {**VALID_ACTION_REQUEST, "timestamp": 12345}
        assert_invalid(action_request_schema, doc)

    def test_agent_id_empty_string(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "agent_id": ""}
        assert_invalid(action_request_schema, doc)

    def test_resource_empty_string(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "resource": ""}
        assert_invalid(action_request_schema, doc)

    def test_parameters_not_object(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "parameters": ["list", "not", "object"]}
        assert_invalid(action_request_schema, doc)


class TestActionRequestAdditionalProperties:
    def test_extra_top_level_field_rejected(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "undocumented_field": "value"}
        assert_invalid(action_request_schema, doc)

    def test_extra_field_with_valid_required(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "injected": True, "another": 42}
        assert_invalid(action_request_schema, doc)


class TestActionRequestDgpVersion:
    def test_version_10_accepted(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "dgp_version": "1.0"}
        assert_valid(action_request_schema, doc)

    def test_version_20_rejected(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "dgp_version": "2.0"}
        assert_invalid(action_request_schema, doc)

    def test_version_11_rejected(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "dgp_version": "1.1"}
        assert_invalid(action_request_schema, doc)

    def test_version_empty_rejected(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "dgp_version": ""}
        assert_invalid(action_request_schema, doc)

    def test_version_integer_rejected(self, action_request_schema):
        doc = {**VALID_ACTION_REQUEST, "dgp_version": 1}
        assert_invalid(action_request_schema, doc)


class TestActionRequestActionTypePattern:
    @pytest.mark.parametrize("valid_type", [
        "read",
        "db.write",
        "db.write.users",
        "fs.delete.tmp",
        "api.call.external.v2",
        "a",
        "db123.write",
    ])
    def test_valid_action_type(self, action_request_schema, valid_type):
        doc = {**VALID_ACTION_REQUEST, "action_type": valid_type}
        assert_valid(action_request_schema, doc)

    @pytest.mark.parametrize("invalid_type", [
        "",
        "DB.WRITE",
        "db write",
        "db-write",
        "1db.write",
        ".db.write",
    ])
    def test_invalid_action_type(self, action_request_schema, invalid_type):
        doc = {**VALID_ACTION_REQUEST, "action_type": invalid_type}
        assert_invalid(action_request_schema, doc)


# ===========================================================================
# PolicyDecision
# ===========================================================================

class TestPolicyDecisionValid:
    def test_minimal_valid(self, policy_decision_schema):
        assert_valid(policy_decision_schema, VALID_POLICY_DECISION)

    def test_with_matched_policies(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "matched_policies": ["policy-allow-db-reads"]}
        assert_valid(policy_decision_schema, doc)

    def test_with_violations(self, policy_decision_schema):
        doc = {
            **VALID_POLICY_DECISION,
            "violations": [
                {"policy_id": "pol-001", "severity": "high", "message": "Exceeded row limit"}
            ],
        }
        assert_valid(policy_decision_schema, doc)

    def test_status_flagged(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "status": "FLAGGED", "requires_human_review": True}
        assert_valid(policy_decision_schema, doc)

    def test_status_blocked(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "status": "BLOCKED"}
        assert_valid(policy_decision_schema, doc)

    def test_risk_score_zero(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "risk_score": 0.0}
        assert_valid(policy_decision_schema, doc)

    def test_risk_score_one(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "risk_score": 1.0}
        assert_valid(policy_decision_schema, doc)

    def test_with_spend_authorized(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "budget_authorized": True, "spend_authorized": "$2.50"}
        assert_valid(policy_decision_schema, doc)


class TestPolicyDecisionMissingRequired:
    @pytest.mark.parametrize("field", [
        "dgp_version", "decision_id", "action_id", "status", "risk_score", "timestamp", "expires_at"
    ])
    def test_missing_required_field(self, policy_decision_schema, field):
        doc = {k: v for k, v in VALID_POLICY_DECISION.items() if k != field}
        assert_invalid(policy_decision_schema, doc)


class TestPolicyDecisionInvalidTypes:
    def test_invalid_status_enum(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "status": "ALLOWED"}
        assert_invalid(policy_decision_schema, doc)

    def test_risk_score_above_one(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "risk_score": 1.1}
        assert_invalid(policy_decision_schema, doc)

    def test_risk_score_below_zero(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "risk_score": -0.1}
        assert_invalid(policy_decision_schema, doc)

    def test_risk_score_string(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "risk_score": "0.5"}
        assert_invalid(policy_decision_schema, doc)

    def test_decision_id_not_uuid(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "decision_id": "not-a-uuid"}
        assert_invalid(policy_decision_schema, doc)

    def test_violation_missing_severity(self, policy_decision_schema):
        doc = {
            **VALID_POLICY_DECISION,
            "violations": [{"policy_id": "pol-001", "message": "Bad"}],
        }
        assert_invalid(policy_decision_schema, doc)

    def test_violation_invalid_severity(self, policy_decision_schema):
        doc = {
            **VALID_POLICY_DECISION,
            "violations": [
                {"policy_id": "pol-001", "severity": "catastrophic", "message": "Bad"}
            ],
        }
        assert_invalid(policy_decision_schema, doc)


class TestPolicyDecisionAdditionalProperties:
    def test_extra_field_rejected(self, policy_decision_schema):
        doc = {**VALID_POLICY_DECISION, "custom_field": "sneaky"}
        assert_invalid(policy_decision_schema, doc)


# ===========================================================================
# ExecutionReceipt
# ===========================================================================

class TestExecutionReceiptValid:
    def test_minimal_valid(self, execution_receipt_schema):
        assert_valid(execution_receipt_schema, VALID_EXECUTION_RECEIPT)

    def test_outcome_failure(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "outcome": "failure"}
        assert_valid(execution_receipt_schema, doc)

    def test_outcome_partial(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "outcome": "partial"}
        assert_valid(execution_receipt_schema, doc)

    def test_with_output_hash(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "output_hash": "f" * 64}
        assert_valid(execution_receipt_schema, doc)

    def test_with_duration_ms(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "duration_ms": 125}
        assert_valid(execution_receipt_schema, doc)

    def test_with_signature_algorithm(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "signature_algorithm": "hmac-sha256"}
        assert_valid(execution_receipt_schema, doc)

    def test_ecdsa_signature_algorithm(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "signature_algorithm": "ecdsa-p256"}
        assert_valid(execution_receipt_schema, doc)

    def test_genesis_prev_hash(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "prev_hash": "0" * 64}
        assert_valid(execution_receipt_schema, doc)


class TestExecutionReceiptReceiptIdPattern:
    @pytest.mark.parametrize("valid_id", [
        "rcpt_a1b2c3d4e5f6a7b8",
        "rcpt_0000000000000000",
        "rcpt_ffffffffffffffff",
        "rcpt_abcdef0123456789",
    ])
    def test_valid_receipt_id(self, execution_receipt_schema, valid_id):
        doc = {**VALID_EXECUTION_RECEIPT, "receipt_id": valid_id}
        assert_valid(execution_receipt_schema, doc)

    @pytest.mark.parametrize("invalid_id", [
        "rcpt_A1B2C3D4E5F6A7B8",   # uppercase not allowed
        "rcpt_a1b2c3d4e5f6a7",      # only 15 hex chars
        "rcpt_a1b2c3d4e5f6a7b8c9",  # 18 hex chars
        "RCPT_a1b2c3d4e5f6a7b8",    # wrong prefix case
        "a1b2c3d4e5f6a7b8",         # missing prefix
        "rcpt_ghijklmnopqrstuv",    # non-hex chars
        "",
    ])
    def test_invalid_receipt_id(self, execution_receipt_schema, invalid_id):
        doc = {**VALID_EXECUTION_RECEIPT, "receipt_id": invalid_id}
        assert_invalid(execution_receipt_schema, doc)


class TestExecutionReceiptHashFields:
    def test_chain_hash_64_lowercase_hex(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "chain_hash": "deadbeef" * 8}
        assert_valid(execution_receipt_schema, doc)

    def test_chain_hash_uppercase_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "chain_hash": "A" * 64}
        assert_invalid(execution_receipt_schema, doc)

    def test_chain_hash_63_chars_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "chain_hash": "a" * 63}
        assert_invalid(execution_receipt_schema, doc)

    def test_chain_hash_65_chars_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "chain_hash": "a" * 65}
        assert_invalid(execution_receipt_schema, doc)

    def test_prev_hash_64_hex(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "prev_hash": "c" * 64}
        assert_valid(execution_receipt_schema, doc)

    def test_prev_hash_wrong_length_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "prev_hash": "0" * 32}
        assert_invalid(execution_receipt_schema, doc)

    def test_output_hash_64_hex(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "output_hash": "e" * 64}
        assert_valid(execution_receipt_schema, doc)

    def test_output_hash_bad_length_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "output_hash": "e" * 60}
        assert_invalid(execution_receipt_schema, doc)

    def test_output_hash_uppercase_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "output_hash": "E" * 64}
        assert_invalid(execution_receipt_schema, doc)


class TestExecutionReceiptMissingRequired:
    @pytest.mark.parametrize("field", [
        "dgp_version", "receipt_id", "action_id", "decision_id", "agent_id",
        "action_type", "resource", "outcome", "chain_hash", "prev_hash",
        "signature", "timestamp",
    ])
    def test_missing_required_field(self, execution_receipt_schema, field):
        doc = {k: v for k, v in VALID_EXECUTION_RECEIPT.items() if k != field}
        assert_invalid(execution_receipt_schema, doc)


class TestExecutionReceiptAdditionalProperties:
    def test_extra_field_rejected(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "injected": "payload"}
        assert_invalid(execution_receipt_schema, doc)

    def test_invalid_outcome_enum(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "outcome": "complete"}
        assert_invalid(execution_receipt_schema, doc)

    def test_invalid_signature_algorithm(self, execution_receipt_schema):
        doc = {**VALID_EXECUTION_RECEIPT, "signature_algorithm": "rsa-2048"}
        assert_invalid(execution_receipt_schema, doc)


# ===========================================================================
# AuditEntry
# ===========================================================================

class TestAuditEntryValid:
    def test_minimal_valid(self, audit_entry_schema):
        assert_valid(audit_entry_schema, VALID_AUDIT_ENTRY)

    def test_with_details(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "details": {"rows_affected": 1, "table": "users"}}
        assert_valid(audit_entry_schema, doc)

    def test_sequence_number_one(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "sequence_number": 1}
        assert_valid(audit_entry_schema, doc)

    def test_sequence_number_large(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "sequence_number": 999999}
        assert_valid(audit_entry_schema, doc)

    def test_genesis_previous_hash(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "previous_hash": "0" * 64}
        assert_valid(audit_entry_schema, doc)


class TestAuditEntryMissingRequired:
    @pytest.mark.parametrize("field", [
        "dgp_version", "sequence_number", "entry_id", "receipt_id",
        "actor", "action", "resource", "previous_hash", "entry_hash", "timestamp",
    ])
    def test_missing_required_field(self, audit_entry_schema, field):
        doc = {k: v for k, v in VALID_AUDIT_ENTRY.items() if k != field}
        assert_invalid(audit_entry_schema, doc)


class TestAuditEntryInvalidTypes:
    def test_sequence_number_zero_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "sequence_number": 0}
        assert_invalid(audit_entry_schema, doc)

    def test_sequence_number_negative_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "sequence_number": -1}
        assert_invalid(audit_entry_schema, doc)

    def test_sequence_number_float_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "sequence_number": 1.5}
        assert_invalid(audit_entry_schema, doc)

    def test_entry_id_not_uuid(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "entry_id": "not-a-uuid"}
        assert_invalid(audit_entry_schema, doc)

    def test_receipt_id_bad_pattern(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "receipt_id": "bad-receipt-id"}
        assert_invalid(audit_entry_schema, doc)

    def test_actor_empty_string(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "actor": ""}
        assert_invalid(audit_entry_schema, doc)

    def test_action_empty_string(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "action": ""}
        assert_invalid(audit_entry_schema, doc)

    def test_previous_hash_wrong_length(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "previous_hash": "0" * 32}
        assert_invalid(audit_entry_schema, doc)

    def test_entry_hash_uppercase_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "entry_hash": "B" * 64}
        assert_invalid(audit_entry_schema, doc)

    def test_details_not_object(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "details": "not-an-object"}
        assert_invalid(audit_entry_schema, doc)


class TestAuditEntryAdditionalProperties:
    def test_extra_field_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "unknown_field": "value"}
        assert_invalid(audit_entry_schema, doc)


class TestAuditEntryDgpVersion:
    def test_version_10_accepted(self, audit_entry_schema):
        assert_valid(audit_entry_schema, VALID_AUDIT_ENTRY)

    def test_version_wrong_rejected(self, audit_entry_schema):
        doc = {**VALID_AUDIT_ENTRY, "dgp_version": "2.0"}
        assert_invalid(audit_entry_schema, doc)
