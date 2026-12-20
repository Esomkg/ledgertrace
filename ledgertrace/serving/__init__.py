"""FastAPI and AWS Lambda serving layer for LedgerTrace."""

from ledgertrace.serving.app import app, create_app

__all__ = ["app", "create_app"]
