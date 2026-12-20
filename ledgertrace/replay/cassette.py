"""Immutable content-addressed record-and-replay cassette engine for $0 deterministic CI & debugging."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from ledgertrace.agents.state import (
    AuditPlan,
    AuditState,
    CriticAssessment,
    NodeName,
    utc_now_iso,
)
from ledgertrace.guardrails.policies import PiiRedactor
from ledgertrace.schemas import AuditVerificationReport, PythonSandboxResult, SqlSandboxResult


def canonical_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over any JSON-serializable payload."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class CassetteEntry(BaseModel):
    """One recorded LLM or tool interaction inside a trace cassette."""

    seq: int
    kind: Literal["llm", "tool"]
    node: NodeName
    operation: str
    input_hash: str
    input_payload: dict[str, Any] = Field(default_factory=dict)
    output_payload: dict[str, Any] = Field(default_factory=dict)
    recorded_at_utc: str = Field(default_factory=utc_now_iso)


class TraceCassette(BaseModel):
    """Immutable, content-addressed trace cassette for bit-for-bit offline replay."""

    schema_version: str = "1.0"
    run_id: str
    ein: str
    objective: str
    provider_name: str
    final_status: str = "PENDING"
    final_error: str | None = None
    final_report_sha256: str | None = None
    hitl_decision: dict[str, Any] | None = None
    entries: list[CassetteEntry] = Field(default_factory=list)
    cassette_sha256: str = ""
    created_at_utc: str = Field(default_factory=utc_now_iso)

    def compute_digest(self) -> str:
        body = {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "ein": self.ein,
            "objective": self.objective,
            "provider_name": self.provider_name,
            "final_status": self.final_status,
            "final_error": self.final_error,
            "final_report_sha256": self.final_report_sha256,
            "hitl_decision": self.hitl_decision,
            "entries": [
                {
                    "seq": e.seq,
                    "kind": e.kind,
                    "node": e.node,
                    "operation": e.operation,
                    "input_hash": e.input_hash,
                    "input_payload": e.input_payload,
                    "output_payload": e.output_payload,
                }
                for e in self.entries
            ],
        }
        return canonical_sha256(body)

    def verify_integrity(self) -> None:
        expected = self.compute_digest()
        if self.cassette_sha256 != expected:
            raise ValueError(
                f"Cassette integrity check failed: expected {expected}, found {self.cassette_sha256}."
            )

    @staticmethod
    def validate_save_path(path: Path, *, overwrite: bool = False) -> Path:
        target = Path(path)
        if os.name == "posix" and target.is_symlink():
            raise ValueError(f"Cassette path cannot be a symlink: {target}")
        if target.exists() and not overwrite:
            raise FileExistsError(
                f"Immutable cassette already exists at '{target}'. Refusing to overwrite."
            )
        return target

    def save(self, path: Path, *, overwrite: bool = False) -> Path:
        target = self.validate_save_path(path, overwrite=overwrite)
        target.parent.mkdir(parents=True, exist_ok=True)
        self.cassette_sha256 = self.compute_digest()
        content = self.model_dump_json(indent=2).encode("utf-8")
        if os.name == "posix":
            flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            flags |= os.O_TRUNC if overwrite else os.O_EXCL
            fd = os.open(str(target), flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    written = fh.write(content)
                    if written != len(content):
                        raise OSError(
                            f"Short write saving cassette: wrote {written}/{len(content)} bytes."
                        )
                    fh.flush()
                    os.fsync(fh.fileno())
            except Exception:
                target.unlink(missing_ok=True)
                raise
            os.chmod(target, 0o600)
        else:
            target.write_bytes(content)
        return target

    @classmethod
    def load(cls, path: Path) -> TraceCassette:
        target = Path(path)
        cassette = cls.model_validate_json(target.read_text(encoding="utf-8"))
        cassette.verify_integrity()
        return cassette


class CassetteRecorder:
    """Captures LLM and tool interactions (PII-redacted) into an immutable TraceCassette."""

    def __init__(
        self,
        *,
        redactor: PiiRedactor | None = None,
        initial_entries: list[CassetteEntry] | None = None,
    ) -> None:
        self.redactor = redactor or PiiRedactor()
        self.entries: list[CassetteEntry] = list(initial_entries) if initial_entries else []

    def record(
        self,
        *,
        kind: Literal["llm", "tool"],
        node: NodeName,
        operation: str,
        input_payload: dict[str, Any],
        output_payload: dict[str, Any],
    ) -> CassetteEntry:
        clean_in, _ = self.redactor.redact_value(input_payload)
        clean_out, _ = self.redactor.redact_value(output_payload)
        entry = CassetteEntry(
            seq=len(self.entries),
            kind=kind,
            node=node,
            operation=operation,
            input_hash=canonical_sha256(clean_in),
            input_payload=clean_in,
            output_payload=clean_out,
        )
        self.entries.append(entry)
        return entry

    def finalize(self, state: AuditState, *, provider_name: str) -> TraceCassette:
        redacted_report: str | None = None
        if state.final_report is not None:
            redacted_report, _ = self.redactor.redact_text(state.final_report)
        redacted_objective, _ = self.redactor.redact_text(state.objective)
        report_hash = (
            hashlib.sha256(redacted_report.encode("utf-8")).hexdigest()
            if redacted_report is not None
            else None
        )
        redacted_error: str | None = None
        if state.error is not None:
            redacted_error, _ = self.redactor.redact_text(state.error)
        recorded_hitl: dict[str, Any] | None = None
        if state.hitl_decision is not None:
            recorded_hitl, _ = self.redactor.redact_value(state.hitl_decision.model_dump())
        cassette = TraceCassette(
            run_id=state.run_id,
            ein=state.ein,
            objective=redacted_objective,
            provider_name=provider_name,
            final_status=state.status,
            final_error=redacted_error,
            final_report_sha256=report_hash,
            hitl_decision=recorded_hitl,
            entries=list(self.entries),
        )
        cassette.cassette_sha256 = cassette.compute_digest()
        return cassette


class ReplayMismatchError(RuntimeError):
    """Raised when live replay inputs diverge from the recorded cassette."""


class CassetteReplayer:
    """Replays recorded LLM and tool responses strictly by sequence and SHA-256 input hash."""

    def __init__(self, cassette: TraceCassette, *, redactor: PiiRedactor | None = None) -> None:
        cassette.verify_integrity()
        self.cassette = cassette
        self.redactor = redactor or PiiRedactor()
        self._cursor = 0

    @property
    def provider_name(self) -> str:
        return f"replay:{self.cassette.provider_name}"

    @property
    def remaining_entries(self) -> int:
        return len(self.cassette.entries) - self._cursor

    def consume(
        self,
        *,
        kind: Literal["llm", "tool"],
        node: NodeName,
        operation: str,
        input_payload: dict[str, Any],
    ) -> dict[str, Any]:
        if self._cursor >= len(self.cassette.entries):
            raise ReplayMismatchError(
                f"Cassette exhausted at cursor {self._cursor} while expecting "
                f"{kind}:{node}:{operation}."
            )
        entry = self.cassette.entries[self._cursor]
        clean_in, _ = self.redactor.redact_value(input_payload)
        actual_hash = canonical_sha256(clean_in)

        if (
            entry.kind != kind
            or entry.node != node
            or entry.operation != operation
            or entry.input_hash != actual_hash
        ):
            raise ReplayMismatchError(
                f"Replay divergence at seq={entry.seq}: expected "
                f"{entry.kind}:{entry.node}:{entry.operation} ({entry.input_hash[:12]}), "
                f"got {kind}:{node}:{operation} ({actual_hash[:12]})."
            )

        self._cursor += 1
        return entry.output_payload

    # AuditLLMProvider protocol methods backed by the cassette
    def plan_audit(self, *, ein: str, objective: str) -> AuditPlan:
        out = self.consume(
            kind="llm",
            node="planner",
            operation="plan_audit",
            input_payload={"ein": ein, "objective": objective},
        )
        return AuditPlan.model_validate(out)

    def critique_audit(self, state: AuditState) -> CriticAssessment:
        out = self.consume(
            kind="llm",
            node="critic",
            operation="critique_audit",
            input_payload={
                "ein": state.ein,
                "python_result": state.python_result.result if state.python_result else None,
                "verification_failed_checks": (
                    state.verification_report.failed_checks if state.verification_report else None
                ),
            },
        )
        return CriticAssessment.model_validate(out)

    def synthesize_report(self, state: AuditState) -> str:
        out = self.consume(
            kind="llm",
            node="reporter",
            operation="synthesize_report",
            input_payload={
                "ein": state.ein,
                "objective": state.objective,
                "hitl_decision": (
                    state.hitl_decision.decision if state.hitl_decision is not None else None
                ),
            },
        )
        return str(out["report"])

    # Tool replay helpers
    def replay_sql(self, *, query_index: int, sql: str) -> SqlSandboxResult:
        out = self.consume(
            kind="tool",
            node="sql_analyst",
            operation="sql_sandbox",
            input_payload={"query_index": query_index, "sql": sql},
        )
        return SqlSandboxResult.model_validate(out)

    def replay_python(self, *, code: str, context: dict[str, Any]) -> PythonSandboxResult:
        out = self.consume(
            kind="tool",
            node="python_analyst",
            operation="python_sandbox",
            input_payload={"code": code, "context": context},
        )
        return PythonSandboxResult.model_validate(out)

    def replay_verifier(self, *, ein: str) -> AuditVerificationReport:
        out = self.consume(
            kind="tool",
            node="verifier",
            operation="deterministic_tax_verifier",
            input_payload={"ein": ein},
        )
        if "__error__" in out:
            raise ValueError(str(out["__error__"]))
        return AuditVerificationReport.model_validate(out)


def verify_replay_equivalence(
    cassette: TraceCassette,
    replayed_state: AuditState,
    replayer: CassetteReplayer,
) -> dict[str, Any]:
    """Verify bit-for-bit replay equivalence against the original recorded cassette."""
    replayed_report_hash = (
        hashlib.sha256(replayed_state.final_report.encode("utf-8")).hexdigest()
        if replayed_state.final_report is not None
        else None
    )
    status_match = replayed_state.status == cassette.final_status
    report_match = replayed_report_hash == cassette.final_report_sha256
    no_replay_mismatch = not (replayed_state.error or "").startswith("ReplayMismatchError:")
    error_match = replayed_state.error == cassette.final_error and no_replay_mismatch
    all_consumed = replayer.remaining_entries == 0
    return {
        "exact_match": status_match and report_match and error_match and all_consumed,
        "status_match": status_match,
        "report_match": report_match,
        "error_match": error_match,
        "all_entries_consumed": all_consumed,
        "recorded_status": cassette.final_status,
        "replayed_status": replayed_state.status,
        "recorded_error": cassette.final_error,
        "replayed_error": replayed_state.error,
        "recorded_entries": len(cassette.entries),
        "remaining_entries": replayer.remaining_entries,
        "cassette_sha256": cassette.cassette_sha256,
    }
