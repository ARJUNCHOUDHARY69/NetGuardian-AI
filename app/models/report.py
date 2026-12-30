from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Report(db.Model):
    __tablename__ = 'reports'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    filepath = db.Column(db.String(500), nullable=False)
    report_format = db.Column(db.String(20), default='pdf', nullable=False)  # pdf, html, json, csv, sarif
    sha256_checksum = db.Column(db.String(64), nullable=True)
    file_size_bytes = db.Column(db.Integer, default=0)
    generated_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'filename': self.filename,
            'report_format': self.report_format,
            'sha256_checksum': self.sha256_checksum,
            'file_size_bytes': self.file_size_bytes,
            'generated_at': self.generated_at.isoformat() if self.generated_at else None,
        }

    def __repr__(self) -> str:
        return f'<Report {self.filename} ({self.report_format})>'
