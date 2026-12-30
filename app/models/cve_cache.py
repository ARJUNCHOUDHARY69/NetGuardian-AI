from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CVECache(db.Model):
    __tablename__ = 'cve_cache'

    id = db.Column(db.Integer, primary_key=True)
    query_key = db.Column(db.String(160), unique=True, nullable=False, index=True)
    source = db.Column(db.String(40), default='local')  # local, nvd, circl
    payload_json = db.Column(db.Text, nullable=False)
    fetched_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
