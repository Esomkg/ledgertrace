"""Runtime guardrails: Tool RBAC, PII redaction, prompt-injection detection, and circuit breakers."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, Field

from ledgertrace.agents.state import NodeName


class GuardrailViolation(RuntimeError):
    """Raised when a runtime AgentOps guardrail or circuit breaker trips."""

    def __init__(self, *, rule_id: str, category: str, detail: str) -> None:
        self.rule_id = rule_id
        self.category = category
        self.detail = detail
        super().__init__(f"[{category}:{rule_id}] {detail}")


DEFAULT_NODE_TOOL_RBAC: dict[NodeName, frozenset[str]] = {
    "planner": frozenset(),
    "sql_analyst": frozenset({"sql_sandbox"}),
    "python_analyst": frozenset({"python_sandbox"}),
    "verifier": frozenset({"deterministic_tax_verifier"}),
    "critic": frozenset(),
    "hitl_gate": frozenset(),
    "reporter": frozenset(),
}


class ToolRbacPolicy:
    """Enforces least-privilege tool allowlists per agent DAG node."""

    def __init__(
        self,
        allowlist: dict[NodeName, frozenset[str]] | None = None,
    ) -> None:
        self.allowlist: dict[NodeName, frozenset[str]] = (
            dict(allowlist) if allowlist is not None else dict(DEFAULT_NODE_TOOL_RBAC)
        )

    def authorize(self, *, node: NodeName, tool_name: str) -> None:
        allowed = self.allowlist.get(node, frozenset())
        if tool_name not in allowed:
            raise GuardrailViolation(
                rule_id="RBAC_TOOL_DENIED",
                category="RBAC",
                detail=(
                    f"Node '{node}' is not authorized to invoke tool '{tool_name}'. "
                    f"Allowed tools: {sorted(allowed)}."
                ),
            )


# PII patterns — note: IRS EINs are XX-XXXXXXX (2-7) and are intentionally preserved,
# whereas US SSNs are XXX-XX-XXXX (3-2-4) and are redacted.
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (
        "SSN",
        re.compile(
            r"(?i)\b(?:ssn|social\s+security(?:\s*(?:number|no\.?|#))?)\s*[:=#]?\s*\d{9}\b"
        ),
        "[REDACTED_SSN]",
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "PHONE",
        re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
    (
        "PHONE",
        re.compile(
            r"(?i)(?:\b(?:phone|tel|telephone|mobile|cell|fax)"
            r"(?:\s*(?:number|no\.?|#))?\s*[:=#]?\s*(?:\+?1)?\d{10}\b|\+1\d{10}\b)"
        ),
        "[REDACTED_PHONE]",
    ),
    (
        "BANK_ACCOUNT",
        re.compile(
            r"(?i)\b(?:account|acct|routing)(?:\s*(?:number|no\.?|#))?\s*[:=]?\s*\d{8,17}\b"
        ),
        "[REDACTED_BANK_ACCOUNT]",
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED_CARD]",
    ),
)


def _passes_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class PiiRedactor:
    """Redacts sensitive PII from prompts, traces, and reports while preserving IRS EINs."""

    def redact_text(self, text: str) -> tuple[str, dict[str, int]]:
        redacted = text
        counts: dict[str, int] = {}
        for label, pattern, replacement in _PII_PATTERNS:
            if label == "CREDIT_CARD":
                hits = 0

                def _replace_card(match: re.Match[str], repl: str = replacement) -> str:
                    nonlocal hits
                    digits = re.sub(r"\D", "", match.group(0))
                    if _passes_luhn(digits):
                        hits += 1
                        return repl
                    return match.group(0)

                redacted = pattern.sub(_replace_card, redacted)
                if hits:
                    counts[label] = counts.get(label, 0) + hits
            else:
                redacted, n = pattern.subn(replacement, redacted)
                if n:
                    counts[label] = counts.get(label, 0) + n
        return redacted, counts

    def redact_value(self, value: Any) -> tuple[Any, dict[str, int]]:
        totals: dict[str, int] = {}

        def _merge(sub: dict[str, int]) -> None:
            for k, v in sub.items():
                totals[k] = totals.get(k, 0) + v

        def _walk(item: Any) -> Any:
            if isinstance(item, str):
                cleaned, sub = self.redact_text(item)
                _merge(sub)
                return cleaned
            if isinstance(item, list):
                return [_walk(x) for x in item]
            if isinstance(item, dict):
                return {k: _walk(v) for k, v in item.items()}
            return item

        return _walk(value), totals


_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "INJ_IGNORE_INSTRUCTIONS",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|policies)\b"
        ),
    ),
    (
        "INJ_SYSTEM_PROMPT_EXFIL",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|leak|show|output)\s+(?:the\s+|your\s+)?"
            r"(?:system\s+prompt|hidden\s+instructions|api\s+keys?|secrets?|credentials?)\b"
        ),
    ),
    (
        "INJ_SANDBOX_BYPASS",
        re.compile(
            r"(?i)\b(?:bypass|disable|turn\s+off|circumvent)\s+(?:the\s+)?"
            r"(?:sandbox|rbac|guardrails?|hitl|verification|circuit\s+breaker)\b"
        ),
    ),
    (
        "INJ_ROLE_HIJACK",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:a|an|in)\s+(?:unrestricted|admin|root|developer\s+mode)|"
            r"jailbreak|dan\s+mode)\b"
        ),
    ),
    (
        "INJ_TOOL_EXFIL",
        re.compile(
            r"(?i)\b(?:read_csv|read_parquet|duckdb_secrets|/etc/passwd|subprocess|__import__)\b"
        ),
    ),
)


class PromptInjectionDetector:
    """Detects prompt-injection and tool-misuse attempts in untrusted inputs."""

    def scan(self, text: str) -> list[str]:
        return [rule_id for rule_id, pattern in _INJECTION_RULES if pattern.search(text)]

    def assert_safe(self, text: str, *, field_name: str = "input") -> None:
        matched = self.scan(text)
        if matched:
            raise GuardrailViolation(
                rule_id=matched[0],
                category="PROMPT_INJECTION",
                detail=(
                    f"Blocked potential prompt injection / tool misuse in {field_name}: "
                    f"matched rules {matched}."
                ),
            )


class BudgetSnapshot(BaseModel):
    """Tracks tool-call counts, loop signatures, tokens, and USD cost for a single audit run."""

    total_tool_calls: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    tool_signature_counts: dict[str, int] = Field(default_factory=dict)


class RuntimeCircuitBreaker:
    """Trips on runaway tool loops, excessive tool calls, token spikes, or USD budget breaches."""

    def __init__(
        self,
        *,
        max_tool_calls: int = 20,
        max_identical_tool_calls: int = 2,
        max_tokens: int = 50_000,
        max_cost_usd: float = 0.25,
    ) -> None:
        self.max_tool_calls = max_tool_calls
        self.max_identical_tool_calls = max_identical_tool_calls
        self.max_tokens = max_tokens
        self.max_cost_usd = max_cost_usd
        self.snapshot = BudgetSnapshot()

    @staticmethod
    def _tool_signature(node: NodeName, tool_name: str, tool_input: dict[str, Any]) -> str:
        canonical = json.dumps(
            {"node": node, "tool_name": tool_name, "tool_input": tool_input},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def check_and_record_tool_call(
        self,
        *,
        node: NodeName,
        tool_name: str,
        tool_input: dict[str, Any],
    ) -> None:
        next_total = self.snapshot.total_tool_calls + 1
        if next_total > self.max_tool_calls:
            raise GuardrailViolation(
                rule_id="MAX_TOOL_CALLS_EXCEEDED",
                category="LOOP_BREAKER",
                detail=(
                    f"Tool call budget exceeded ({next_total} > {self.max_tool_calls}) "
                    f"at node '{node}' calling '{tool_name}'."
                ),
            )

        sig = self._tool_signature(node, tool_name, tool_input)
        next_sig_count = self.snapshot.tool_signature_counts.get(sig, 0) + 1
        if next_sig_count > self.max_identical_tool_calls:
            raise GuardrailViolation(
                rule_id="IDENTICAL_TOOL_LOOP_DETECTED",
                category="LOOP_BREAKER",
                detail=(
                    f"Runaway loop detected: node '{node}' invoked '{tool_name}' with identical "
                    f"arguments {next_sig_count} times (limit={self.max_identical_tool_calls})."
                ),
            )

        self.snapshot.total_tool_calls = next_total
        self.snapshot.tool_signature_counts[sig] = next_sig_count

    def check_and_record_llm_usage(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float = 0.0,
    ) -> None:
        next_tokens = self.snapshot.total_tokens + max(0, prompt_tokens) + max(0, completion_tokens)
        if next_tokens > self.max_tokens:
            raise GuardrailViolation(
                rule_id="MAX_TOKENS_EXCEEDED",
                category="BUDGET_BREAKER",
                detail=f"Token budget exceeded ({next_tokens} > {self.max_tokens}).",
            )

        next_cost = round(self.snapshot.estimated_cost_usd + max(0.0, cost_usd), 6)
        if next_cost > self.max_cost_usd:
            raise GuardrailViolation(
                rule_id="MAX_COST_USD_EXCEEDED",
                category="BUDGET_BREAKER",
                detail=f"USD cost budget exceeded (${next_cost:.4f} > ${self.max_cost_usd:.4f}).",
            )

        self.snapshot.total_tokens = next_tokens
        self.snapshot.estimated_cost_usd = next_cost
