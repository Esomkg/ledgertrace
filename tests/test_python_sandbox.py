"""Security and functional tests for the zero-trust Python subprocess sandbox."""

from __future__ import annotations

import pytest

from ledgertrace.sandbox.python_sandbox import PythonSandbox, validate_python_ast


def test_python_sandbox_executes_safe_math_and_context() -> None:
    sbx = PythonSandbox(timeout_seconds=5.0, max_cpu_seconds=3, max_memory_mb=256)
    res = sbx.execute(
        """
import decimal
import statistics

vals = [decimal.Decimal(str(x)) for x in context["amounts"]]
total = sum(vals)
avg = statistics.mean(context["amounts"])
print(f"total={total}")
result = {"total": float(total), "avg": avg}
""",
        context={"amounts": [100.25, 200.50, 300.25]},
    )
    assert res.ok is True
    assert res.blocked_reason is None
    assert res.stdout.strip() == "total=601.00"
    assert res.result == {"total": 601.0, "avg": 200.33333333333334}


@pytest.mark.parametrize(
    "malicious_code",
    [
        "import os\nresult = os.listdir('.')",
        "from subprocess import check_output\nresult = check_output(['id'])",
        "import socket\nresult = socket.gethostname()",
        "result = open('/etc/passwd').read()",
        "result = eval('1 + 1')",
        "exec('x = 1')",
        "result = __import__('os').environ",
        "result = ().__class__.__bases__[0].__subclasses__()",
        "result = getattr(int, '__mro__')",
        "result = globals()",
    ],
)
def test_python_sandbox_blocks_escapes_and_dangerous_imports(malicious_code: str) -> None:
    assert validate_python_ast(malicious_code) is not None
    sbx = PythonSandbox()
    res = sbx.execute(malicious_code)
    assert res.ok is False
    assert res.blocked_reason is not None


def test_python_sandbox_enforces_timeout() -> None:
    sbx = PythonSandbox(timeout_seconds=0.8, max_cpu_seconds=5, max_memory_mb=256)
    res = sbx.execute(
        """
x = 0
while True:
    x += 1
"""
    )
    assert res.ok is False
    assert res.timed_out is True
    assert "timed out" in (res.error or "").lower()


def test_python_sandbox_enforces_memory_cap() -> None:
    sbx = PythonSandbox(timeout_seconds=5.0, max_cpu_seconds=4, max_memory_mb=128)
    res = sbx.execute(
        """
blob = "a" * (256 * 1024 * 1024)
result = len(blob)
"""
    )
    assert res.ok is False
    assert res.error is not None
    assert "MemoryError" in res.error or "exited" in res.error.lower()


def test_python_sandbox_enforces_output_byte_limit() -> None:
    sbx = PythonSandbox(timeout_seconds=5.0, max_output_bytes=2048)
    res = sbx.execute("print('x' * 10000)")
    assert res.ok is False
    assert res.error is not None
    assert "exceeded" in res.error.lower()

    res_large_result = sbx.execute("result = 'y' * 10000")
    assert res_large_result.ok is False
    assert res_large_result.error is not None
    assert "exceeded" in res_large_result.error.lower()
