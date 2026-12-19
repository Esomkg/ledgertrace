"""Zero-trust subprocess Python sandbox with AST allowlisting, POSIX rlimits, and timeout."""

from __future__ import annotations

import ast
import json
import selectors
import subprocess
import sys
import tempfile
import time
from typing import Any

from ledgertrace.schemas import PythonSandboxResult

ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "statistics",
        "decimal",
        "datetime",
        "collections",
        "itertools",
        "functools",
        "json",
        "re",
    }
)

FORBIDDEN_NAMES: frozenset[str] = frozenset(
    {
        "__import__",
        "__builtins__",
        "__loader__",
        "__spec__",
        "__file__",
        "__cached__",
        "eval",
        "exec",
        "compile",
        "open",
        "input",
        "breakpoint",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "type",
        "object",
        "super",
        "memoryview",
        "help",
        "exit",
        "quit",
    }
)

_RUNNER_SCRIPT = r"""
import contextlib
import io
import json
import resource
import sys

payload = json.loads(sys.stdin.read())
code = payload["code"]
context = payload.get("context") or {}
max_cpu = int(payload["max_cpu_seconds"])
max_mem_bytes = int(payload["max_memory_mb"]) * 1024 * 1024
max_output_bytes = int(payload["max_output_bytes"])
allowed_imports = set(payload["allowed_imports"])

# Apply OS-level resource ceilings before running untrusted code
resource.setrlimit(resource.RLIMIT_CPU, (max_cpu, max_cpu))
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    resource.setrlimit(resource.RLIMIT_AS, (max_mem_bytes, max_mem_bytes))
except (ValueError, OSError):
    pass

_real_import = __import__

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0:
        raise ImportError("Relative imports are blocked in sandbox.")
    root = name.split(".", 1)[0]
    if root not in allowed_imports:
        raise ImportError(f"Import of '{name}' is blocked in sandbox.")
    return _real_import(name, globals, locals, fromlist, level)

safe_builtins = {
    "__import__": _safe_import,
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "enumerate": enumerate,
    "filter": filter,
    "float": float,
    "frozenset": frozenset,
    "int": int,
    "isinstance": isinstance,
    "len": len,
    "list": list,
    "map": map,
    "max": max,
    "min": min,
    "pow": pow,
    "print": print,
    "range": range,
    "reversed": reversed,
    "round": round,
    "set": set,
    "slice": slice,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
    "Exception": Exception,
    "ValueError": ValueError,
    "ZeroDivisionError": ZeroDivisionError,
    "KeyError": KeyError,
    "TypeError": TypeError,
    "IndexError": IndexError,
    "RuntimeError": RuntimeError,
}

class _BoundedStringIO(io.StringIO):
    def __init__(self, limit_bytes: int) -> None:
        super().__init__()
        self._limit_bytes = limit_bytes
        self._written_bytes = 0

    def write(self, s: str) -> int:
        chunk_bytes = len(s.encode("utf-8", errors="ignore"))
        if self._written_bytes + chunk_bytes > self._limit_bytes:
            raise RuntimeError(f"Sandbox output exceeded {self._limit_bytes} bytes limit.")
        self._written_bytes += chunk_bytes
        return super().write(s)

sandbox_globals = {"__builtins__": safe_builtins, "context": context}
stdout_buf = _BoundedStringIO(max_output_bytes)

try:
    compiled = compile(code, "<ledgertrace-sandbox>", "exec")
    with contextlib.redirect_stdout(stdout_buf):
        exec(compiled, sandbox_globals, sandbox_globals)
    raw_result = sandbox_globals.get("result")
    # Ensure JSON serializability
    try:
        json.dumps(raw_result)
        serializable_result = raw_result
    except TypeError:
        serializable_result = str(raw_result)
    envelope = json.dumps({
        "ok": True,
        "stdout": stdout_buf.getvalue(),
        "result": serializable_result,
        "error": None,
    })
    if len(envelope.encode("utf-8")) > max_output_bytes:
        raise RuntimeError(f"Sandbox output exceeded {max_output_bytes} bytes limit.")
    sys.stdout.write(envelope)
except BaseException as exc:
    sys.stdout.write(json.dumps({
        "ok": False,
        "stdout": stdout_buf.getvalue()[:max_output_bytes],
        "result": None,
        "error": f"{type(exc).__name__}: {exc}",
    }))
"""


def validate_python_ast(
    code: str,
    *,
    allowed_imports: frozenset[str] = ALLOWED_IMPORTS,
) -> str | None:
    """Statically validate Python code AST; return a block reason or None if safe."""
    if not code or not code.strip():
        return "Empty Python code is not allowed."

    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return f"Syntax error in Python code: {exc.msg} (line {exc.lineno})."

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root not in allowed_imports:
                    return f"Blocked import: '{alias.name}' is not in the allowlist."
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                return "Relative imports are blocked in the sandbox."
            root = node.module.split(".", 1)[0]
            if root not in allowed_imports:
                return f"Blocked import: '{node.module}' is not in the allowlist."
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return f"Blocked private/dunder attribute access: '.{node.attr}'."
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_NAMES or node.id.startswith("__"):
                return f"Blocked identifier: '{node.id}'."

    return None


class PythonSandbox:
    """Runs untrusted Python code inside an isolated subprocess with strict limits."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 5.0,
        max_cpu_seconds: int = 4,
        max_memory_mb: int = 256,
        max_output_bytes: int = 65_536,
        allowed_imports: frozenset[str] = ALLOWED_IMPORTS,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_cpu_seconds = max_cpu_seconds
        self.max_memory_mb = max_memory_mb
        self.max_output_bytes = max_output_bytes
        self.allowed_imports = allowed_imports

    def execute(
        self,
        code: str,
        *,
        context: dict[str, Any] | None = None,
    ) -> PythonSandboxResult:
        """Validate AST and execute Python code in an isolated, resource-limited subprocess."""
        start = time.perf_counter()
        blocked_reason = validate_python_ast(code, allowed_imports=self.allowed_imports)
        if blocked_reason is not None:
            return PythonSandboxResult(
                ok=False,
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
                blocked_reason=blocked_reason,
                error=blocked_reason,
            )

        payload = json.dumps(
            {
                "code": code,
                "context": context or {},
                "max_cpu_seconds": self.max_cpu_seconds,
                "max_memory_mb": self.max_memory_mb,
                "max_output_bytes": self.max_output_bytes,
                "allowed_imports": sorted(self.allowed_imports),
            }
        ).encode("utf-8")

        max_wire_bytes = self.max_output_bytes + 4096
        max_stderr_bytes = 8192

        with tempfile.TemporaryDirectory(prefix="ledgertrace_sbx_") as tmpdir:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-c", _RUNNER_SCRIPT],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=tmpdir,
                env={"PATH": "", "PYTHONIOENCODING": "utf-8"},
            )
            assert proc.stdin is not None
            assert proc.stdout is not None
            assert proc.stderr is not None

            try:
                proc.stdin.write(payload)
                proc.stdin.close()
            except BrokenPipeError:
                pass

            stdout_chunks = bytearray()
            stderr_chunks = bytearray()
            output_exceeded = False
            timed_out = False
            deadline = time.monotonic() + self.timeout_seconds

            sel = selectors.DefaultSelector()
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            try:
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        proc.kill()
                        break
                    events = sel.select(timeout=remaining)
                    if not events:
                        timed_out = True
                        proc.kill()
                        break
                    for key, _ in events:
                        chunk = key.fileobj.read1(4096) if hasattr(key.fileobj, "read1") else key.fileobj.read(4096)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        if key.data == "stdout":
                            stdout_chunks.extend(chunk)
                            if len(stdout_chunks) > max_wire_bytes:
                                output_exceeded = True
                                proc.kill()
                                break
                        else:
                            if len(stderr_chunks) < max_stderr_bytes:
                                stderr_chunks.extend(chunk[: max_stderr_bytes - len(stderr_chunks)])
                            else:
                                output_exceeded = True
                                proc.kill()
                                break
                    if output_exceeded:
                        break
            finally:
                sel.close()
                proc.stdout.close()
                proc.stderr.close()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        duration_ms = round((time.perf_counter() - start) * 1000, 3)

        if timed_out:
            return PythonSandboxResult(
                ok=False,
                timed_out=True,
                duration_ms=duration_ms,
                error=f"Python sandbox timed out after {self.timeout_seconds}s.",
            )

        if output_exceeded or len(stdout_chunks) > max_wire_bytes:
            return PythonSandboxResult(
                ok=False,
                duration_ms=duration_ms,
                error=f"Sandbox output exceeded {self.max_output_bytes} bytes limit.",
            )

        raw_out = stdout_chunks.decode("utf-8", errors="replace")
        raw_err = stderr_chunks.decode("utf-8", errors="replace")

        if not raw_out.strip():
            err_detail = raw_err.strip() or f"Sandbox process exited with code {proc.returncode}."
            return PythonSandboxResult(
                ok=False,
                stderr=raw_err[:4096],
                duration_ms=duration_ms,
                error=err_detail,
            )

        try:
            parsed = json.loads(raw_out)
        except json.JSONDecodeError:
            return PythonSandboxResult(
                ok=False,
                stdout=raw_out[:4096],
                stderr=raw_err[:4096],
                duration_ms=duration_ms,
                error="Sandbox returned non-JSON protocol output.",
            )

        return PythonSandboxResult(
            ok=bool(parsed.get("ok")),
            stdout=str(parsed.get("stdout", ""))[: self.max_output_bytes],
            stderr=raw_err[:4096],
            result=parsed.get("result"),
            duration_ms=duration_ms,
            error=parsed.get("error"),
        )
