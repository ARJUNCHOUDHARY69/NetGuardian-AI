from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AnomalyEvent(db.Model):
    __tablename__ = 'anomaly_events'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=True, index=True)

    event_type = db.Column(db.String(40), nullable=False, index=True)
    # NEW_DEVICE, ARP_SPOOF, EVIL_TWIN, PORT_DRIFT, ML_OUTLIER, LATENCY_SPIKE, MAC_RANDOMIZED, WEAK_WIFI
    severity = db.Column(db.String(20), nullable=False, index=True)  # Critical, High, Medium, Low
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    source_ip = db.Column(db.String(45), nullable=True)
    source_mac = db.Column(db.String(48), nullable=True)
    score = db.Column(db.Float, default=0.0)  # 0.0 to 1.0 anomaly intensity
    evidence_json = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)

    acknowledged = db.Column(db.Boolean, default=False, index=True)
    acknowledged_at = db.Column(db.DateTime(timezone=True), nullable=True)
    is_simulation = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'event_type': self.event_type,
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'source_ip': self.source_ip,
            'source_mac': self.source_mac,
            'score': round(self.score or 0.0, 3),
            'remediation': self.remediation,
            'acknowledged': self.acknowledged,
            'is_simulation': self.is_simulation,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f'<AnomalyEvent [{self.severity}] {self.event_type}: {self.title}>'
