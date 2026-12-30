"""Backwards-compatible import shim for PDFReportGenerator."""

from app.services.report_service import PDFReportGenerator

__all__ = ['PDFReportGenerator']
