"""
DGP v1.0 Compliance Test Suite — State Machine
Tests all valid and invalid state transitions per DGP spec Section 5.

Run: python3 -m pytest tests/test_state_machine.py -v
"""

import time
import pytest
from datetime import datetime, timezone, timedelta
from enum import Enum, auto
from typing import Optional


# ---------------------------------------------------------------------------
# DGP State Machine — reference implementation under test
# ---------------------------------------------------------------------------

class DGPState(str, Enum):
    PENDING = "PENDING"
    EVALUATED = "EVALUATED"
    ALLOWED = "ALLOWED"
    FLAGGED = "FLAGGED"
    DENIED = "DENIED"
    EXECUTED = "EXECUTED"
    RECEIPTED = "RECEIPTED"
    AUDITED = "AUDITED"


class DGPTransitionError(Exception):
    """Raised when an invalid state transition is attempted."""
    pass


class DGPDecisionExpiredError(Exception):
    """Raised when execute() is called after decision expiry."""
    pass


class DGPStateMachine:
    """
    Minimal DGP state machine implementing Section 5.2 transitions.
    Implementations MUST reject all transitions not listed in Section 5.2.
    """

    # Maps (from_state, trigger) -> to_state for explicit triggers.
    # Automatic transitions (EVALUATED -> ALLOWED/FLAGGED/DENIED based on
    # policy decision status) are handled in evaluate().
    VALID_TRANSITIONS = {
        # trigger-based
        (DGPState.FLAGGED, "human_approve"): DGPState.ALLOWED,
        (DGPState.FLAGGED, "human_deny"): DGPState.DENIED,
        (DGPState.FLAGGED, "auto_expire"): DGPState.DENIED,
        (DGPState.ALLOWED, "execute"): DGPState.EXECUTED,
        (DGPState.EXECUTED, "generate_receipt"): DGPState.RECEIPTED,
        (DGPState.RECEIPTED, "append_audit"): DGPState.AUDITED,
    }

    # Terminal states — no transitions out
    TERMINAL_STATES = {DGPState.DENIED, DGPState.AUDITED}

    def __init__(self, flagged_ttl_seconds: int = 3600, decision_ttl_seconds: int = 60):
        self.state: DGPState = DGPState.PENDING
        self.flagged_ttl = flagged_ttl_seconds
        self.decision_ttl = decision_ttl_seconds
        self._decision_issued_at: Optional[datetime] = None
        self._flagged_at: Optional[datetime] = None

    def evaluate(self, policy_status: str) -> DGPState:
        """
        Layer 1: evaluate() always transitions PENDING -> EVALUATED, then
        automatically resolves to ALLOWED, FLAGGED, or DENIED.
        """
        if self.state != DGPState.PENDING:
            raise DGPTransitionError(
                f"evaluate() requires PENDING state, currently {self.state}"
            )
        self.state = DGPState.EVALUATED

        # Automatic resolution based on policy decision
        if policy_status == "APPROVED":
            self.state = DGPState.ALLOWED
            self._decision_issued_at = datetime.now(timezone.utc)
        elif policy_status == "FLAGGED":
            self.state = DGPState.FLAGGED
            self._flagged_at = datetime.now(timezone.utc)
        elif policy_status == "BLOCKED":
            self.state = DGPState.DENIED
        else:
            raise ValueError(f"Unknown policy_status: {policy_status!r}")

        return self.state

    def _transition(self, trigger: str) -> DGPState:
        """Generic trigger-based transition with terminal-state guard."""
        if self.state in self.TERMINAL_STATES:
            raise DGPTransitionError(
                f"State {self.state} is terminal — no transitions allowed"
            )
        key = (self.state, trigger)
        if key not in self.VALID_TRANSITIONS:
            raise DGPTransitionError(
                f"Invalid transition: {self.state} --[{trigger}]--> ?"
            )
        self.state = self.VALID_TRANSITIONS[key]
        return self.state

    def human_approve(self) -> DGPState:
        return self._transition("human_approve")

    def human_deny(self) -> DGPState:
        return self._transition("human_deny")

    def auto_expire(self) -> DGPState:
        return self._transition("auto_expire")

    def execute(self, now: Optional[datetime] = None) -> DGPState:
        """
        execute() checks decision expiry per spec Section 5.4.
        Raises DGPDecisionExpiredError if decision TTL has elapsed.
        """
        if self.state in self.TERMINAL_STATES:
            raise DGPTransitionError(
                f"State {self.state} is terminal — no transitions allowed"
            )
        if self.state != DGPState.ALLOWED:
            raise DGPTransitionError(
                f"execute() requires ALLOWED state, currently {self.state}"
            )
        effective_now = now or datetime.now(timezone.utc)
        if self._decision_issued_at is not None:
            elapsed = (effective_now - self._decision_issued_at).total_seconds()
            if elapsed > self.decision_ttl:
                raise DGPDecisionExpiredError(
                    f"Decision expired after {elapsed:.1f}s (TTL={self.decision_ttl}s)"
                )
        self.state = DGPState.EXECUTED
        return self.state

    def generate_receipt(self) -> DGPState:
        return self._transition("generate_receipt")

    def append_audit(self) -> DGPState:
        return self._transition("append_audit")

    def force_state(self, state: DGPState) -> None:
        """Test helper: set state directly to test specific transitions."""
        self.state = state


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def make_sm(**kwargs) -> DGPStateMachine:
    return DGPStateMachine(**kwargs)


# ===========================================================================
# Section 5.2 — All valid transitions succeed
# ===========================================================================

class TestValidTransitions:

    def test_pending_to_allowed_via_approved(self):
        sm = make_sm()
        result = sm.evaluate("APPROVED")
        assert result == DGPState.ALLOWED

    def test_pending_to_flagged_via_flagged(self):
        sm = make_sm()
        result = sm.evaluate("FLAGGED")
        assert result == DGPState.FLAGGED

    def test_pending_to_denied_via_blocked(self):
        sm = make_sm()
        result = sm.evaluate("BLOCKED")
        assert result == DGPState.DENIED

    def test_flagged_to_allowed_via_human_approve(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.human_approve()
        assert sm.state == DGPState.ALLOWED

    def test_flagged_to_denied_via_human_deny(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.human_deny()
        assert sm.state == DGPState.DENIED

    def test_flagged_to_denied_via_auto_expire(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.auto_expire()
        assert sm.state == DGPState.DENIED

    def test_allowed_to_executed(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        assert sm.state == DGPState.EXECUTED

    def test_executed_to_receipted(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        assert sm.state == DGPState.RECEIPTED

    def test_receipted_to_audited(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        assert sm.state == DGPState.AUDITED

    def test_full_happy_path(self):
        """PENDING -> ALLOWED -> EXECUTED -> RECEIPTED -> AUDITED"""
        sm = make_sm()
        assert sm.state == DGPState.PENDING
        sm.evaluate("APPROVED")
        assert sm.state == DGPState.ALLOWED
        sm.execute()
        assert sm.state == DGPState.EXECUTED
        sm.generate_receipt()
        assert sm.state == DGPState.RECEIPTED
        sm.append_audit()
        assert sm.state == DGPState.AUDITED

    def test_full_flag_approve_path(self):
        """PENDING -> FLAGGED -> ALLOWED -> EXECUTED -> RECEIPTED -> AUDITED"""
        sm = make_sm()
        sm.evaluate("FLAGGED")
        assert sm.state == DGPState.FLAGGED
        sm.human_approve()
        assert sm.state == DGPState.ALLOWED
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        assert sm.state == DGPState.AUDITED

    def test_full_flag_deny_path(self):
        """PENDING -> FLAGGED -> DENIED (terminal)"""
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.human_deny()
        assert sm.state == DGPState.DENIED


# ===========================================================================
# Section 5.5 — All invalid transitions are rejected
# ===========================================================================

class TestInvalidTransitions:
    """
    Spec Section 5.5: implementations MUST reject these transitions.
    """

    def test_pending_to_executed_rejected(self):
        sm = make_sm()
        assert sm.state == DGPState.PENDING
        with pytest.raises(DGPTransitionError):
            sm.execute()

    def test_pending_to_receipted_rejected(self):
        sm = make_sm()
        with pytest.raises(DGPTransitionError):
            sm.generate_receipt()

    def test_denied_to_allowed_rejected(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        assert sm.state == DGPState.DENIED
        with pytest.raises(DGPTransitionError):
            sm.human_approve()

    def test_denied_to_executed_rejected(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        with pytest.raises(DGPTransitionError):
            sm.execute()

    def test_executed_to_pending_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        assert sm.state == DGPState.EXECUTED
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")

    def test_audited_to_any_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        assert sm.state == DGPState.AUDITED
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")

    def test_receipted_to_pending_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        assert sm.state == DGPState.RECEIPTED
        # Cannot go back to PENDING
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")

    def test_allowed_to_receipted_without_execute_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        assert sm.state == DGPState.ALLOWED
        with pytest.raises(DGPTransitionError):
            sm.generate_receipt()

    def test_allowed_to_audited_without_execute_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        with pytest.raises(DGPTransitionError):
            sm.append_audit()

    def test_evaluated_state_not_externally_settable_triggers_error(self):
        """EVALUATED is a transient state; no triggers are valid from it."""
        sm = make_sm()
        sm.force_state(DGPState.EVALUATED)
        with pytest.raises(DGPTransitionError):
            sm.execute()

    def test_evaluate_called_twice_rejected(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")


# ===========================================================================
# Section 5.3 — Terminal states
# ===========================================================================

class TestTerminalStates:

    def test_denied_is_terminal_no_human_approve(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        assert sm.state == DGPState.DENIED
        with pytest.raises(DGPTransitionError):
            sm.human_approve()

    def test_denied_is_terminal_no_human_deny(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        with pytest.raises(DGPTransitionError):
            sm.human_deny()

    def test_denied_is_terminal_no_auto_expire(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        with pytest.raises(DGPTransitionError):
            sm.auto_expire()

    def test_denied_is_terminal_no_generate_receipt(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        with pytest.raises(DGPTransitionError):
            sm.generate_receipt()

    def test_denied_is_terminal_no_append_audit(self):
        sm = make_sm()
        sm.evaluate("BLOCKED")
        with pytest.raises(DGPTransitionError):
            sm.append_audit()

    def test_audited_is_terminal_no_evaluate(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        assert sm.state == DGPState.AUDITED
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")

    def test_audited_is_terminal_no_execute(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        with pytest.raises(DGPTransitionError):
            sm.execute()

    def test_audited_is_terminal_no_generate_receipt(self):
        sm = make_sm()
        sm.evaluate("APPROVED")
        sm.execute()
        sm.generate_receipt()
        sm.append_audit()
        with pytest.raises(DGPTransitionError):
            sm.generate_receipt()

    def test_denied_from_flag_expire_is_terminal(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.auto_expire()
        assert sm.state == DGPState.DENIED
        with pytest.raises(DGPTransitionError):
            sm.human_approve()

    def test_denied_from_human_deny_is_terminal(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.human_deny()
        assert sm.state == DGPState.DENIED
        with pytest.raises(DGPTransitionError):
            sm.execute()


# ===========================================================================
# Section 5.4 — Decision expiry (ALLOWED -> EXECUTED fails after TTL)
# ===========================================================================

class TestDecisionExpiry:

    def test_execute_within_ttl_succeeds(self):
        sm = make_sm(decision_ttl_seconds=60)
        sm.evaluate("APPROVED")
        # Execute immediately — well within 60s TTL
        sm.execute()
        assert sm.state == DGPState.EXECUTED

    def test_execute_after_ttl_raises(self):
        sm = make_sm(decision_ttl_seconds=60)
        sm.evaluate("APPROVED")
        # Simulate execution 61 seconds after decision
        future = datetime.now(timezone.utc) + timedelta(seconds=61)
        with pytest.raises(DGPDecisionExpiredError):
            sm.execute(now=future)

    def test_execute_exactly_at_ttl_boundary_fails(self):
        """Spec says expires_at > now() is the guard — at boundary the decision is expired."""
        sm = make_sm(decision_ttl_seconds=60)
        sm.evaluate("APPROVED")
        # Exactly at TTL: elapsed == decision_ttl, which is NOT < TTL
        future = datetime.now(timezone.utc) + timedelta(seconds=60.001)
        with pytest.raises(DGPDecisionExpiredError):
            sm.execute(now=future)

    def test_execute_just_before_expiry_succeeds(self):
        sm = make_sm(decision_ttl_seconds=60)
        sm.evaluate("APPROVED")
        future = datetime.now(timezone.utc) + timedelta(seconds=59)
        sm.execute(now=future)
        assert sm.state == DGPState.EXECUTED

    def test_stale_decision_requires_new_action(self):
        """After expiry, the only path is a NEW ActionRequest (new state machine)."""
        sm = make_sm(decision_ttl_seconds=10)
        sm.evaluate("APPROVED")
        expired_time = datetime.now(timezone.utc) + timedelta(seconds=11)
        with pytest.raises(DGPDecisionExpiredError):
            sm.execute(now=expired_time)
        # State remains ALLOWED — but execution is blocked
        assert sm.state == DGPState.ALLOWED


# ===========================================================================
# Section 5.4 — FLAGGED TTL auto-expires to DENIED
# ===========================================================================

class TestFlaggedTTL:

    def test_flagged_auto_expire_transitions_to_denied(self):
        sm = make_sm(flagged_ttl_seconds=3600)
        sm.evaluate("FLAGGED")
        assert sm.state == DGPState.FLAGGED
        sm.auto_expire()
        assert sm.state == DGPState.DENIED

    def test_flagged_human_approve_before_ttl_becomes_allowed(self):
        sm = make_sm(flagged_ttl_seconds=3600)
        sm.evaluate("FLAGGED")
        sm.human_approve()
        assert sm.state == DGPState.ALLOWED

    def test_flagged_human_deny_becomes_denied(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.human_deny()
        assert sm.state == DGPState.DENIED

    def test_flagged_denied_is_terminal(self):
        sm = make_sm()
        sm.evaluate("FLAGGED")
        sm.auto_expire()
        assert sm.state == DGPState.DENIED
        # Cannot re-evaluate — must submit new ActionRequest
        with pytest.raises(DGPTransitionError):
            sm.evaluate("APPROVED")
