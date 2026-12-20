"""Runtime configuration for LedgerTrace."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class LedgerTraceSettings(BaseSettings):
    """Environment-driven settings for LedgerTrace."""

    model_config = SettingsConfigDict(
        env_prefix="LEDGERTRACE_",
        env_file=".env",
        extra="ignore",
    )

    data_dir: Path = Field(
        default=Path(".ledgertrace"),
        description="Local directory for DuckDB ledger files, traces, and artifacts.",
    )
    ledger_db_path: Path | None = Field(
        default=None,
        description="Explicit path to the DuckDB filings database (defaults to <data_dir>/filings.duckdb).",
    )
    checkpoint_db_path: Path | None = Field(
        default=None,
        description="Explicit path to the SQLite checkpoint database (defaults to <data_dir>/checkpoints.db).",
    )
    trace_dir: Path | None = Field(
        default=None,
        description="Directory for OpenTelemetry JSONL spans and CloudWatch EMF metrics (defaults to <data_dir>/traces).",
    )
    environment: str = Field(
        default="dev",
        description="Deployment environment tag for OpenTelemetry resources and CloudWatch EMF dimensions.",
    )
    checkpoint_backend: Literal["sqlite", "dynamodb"] = Field(
        default="sqlite",
        description="Checkpoint persistence backend: local SQLite or AWS DynamoDB.",
    )
    dynamodb_table_name: str | None = Field(
        default=None,
        description="DynamoDB table name when checkpoint_backend='dynamodb'.",
    )
    trace_s3_bucket: str | None = Field(
        default=None,
        description="Optional S3 bucket for archiving OpenTelemetry traces and replay cassettes.",
    )
    aws_region: str = Field(
        default="eu-north-1",
        description="AWS region for DynamoDB and S3 clients.",
    )
    api_key: str | None = Field(
        default=None,
        description="Optional API key required via X-API-Key header on protected HTTP endpoints.",
    )
    sql_max_rows: int = Field(default=500, ge=1, le=10_000)
    sql_timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)

    python_timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)
    python_max_cpu_seconds: int = Field(default=4, ge=1, le=30)
    python_max_memory_mb: int = Field(default=256, ge=64, le=2048)
    python_max_output_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)

    def resolved_db_path(self) -> Path:
        if self.ledger_db_path is not None:
            return self.ledger_db_path
        return self.data_dir / "filings.duckdb"

    def resolved_checkpoint_path(self) -> Path:
        if self.checkpoint_db_path is not None:
            return self.checkpoint_db_path
        return self.data_dir / "checkpoints.db"

    def resolved_trace_dir(self) -> Path:
        if self.trace_dir is not None:
            return self.trace_dir
        return self.data_dir / "traces"
