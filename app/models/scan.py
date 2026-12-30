from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(db.Model):
    __tablename__ = 'scans'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    target_subnet = db.Column(db.String(100), nullable=False)
    scan_type = db.Column(db.String(60), default='Comprehensive Audit')
    scan_depth = db.Column(db.String(25), default='comprehensive')
    engine_used = db.Column(db.String(40), default='Async Socket + ARP')
    status = db.Column(db.String(20), default='Pending', index=True)  # Pending, Running, Completed, Cancelled, Failed
    progress_pct = db.Column(db.Integer, default=0)
    current_phase = db.Column(db.String(120), default='Queued')
    error_message = db.Column(db.Text, nullable=True)

    total_hosts = db.Column(db.Integer, default=0)
    open_ports_count = db.Column(db.Integer, default=0)
    findings_count = db.Column(db.Integer, default=0)
    critical_count = db.Column(db.Integer, default=0)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)
    kev_count = db.Column(db.Integer, default=0)
    anomalies_count = db.Column(db.Integer, default=0)

    overall_risk_score = db.Column(db.Integer, default=0)  # 0 (safe) to 100 (critical)
    health_score = db.Column(db.Integer, default=100)      # 100 (healthy) to 0 (critical)
    security_grade = db.Column(db.String(4), default='A')  # A+, A, B, C, D, F
    is_simulation = db.Column(db.Boolean, default=False, nullable=False)
    summary_json = db.Column(db.Text, nullable=True)

    started_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    devices = db.relationship('Device', backref='scan', lazy='joined', cascade='all, delete-orphan')
    reports = db.relationship('Report', backref='scan', lazy='dynamic', cascade='all, delete-orphan')

    @property
    def duration_seconds(self) -> float | None:
        if not self.started_at or not self.completed_at:
            return None
        s = self.started_at if self.started_at.tzinfo else self.started_at.replace(tzinfo=timezone.utc)
        c = self.completed_at if self.completed_at.tzinfo else self.completed_at.replace(tzinfo=timezone.utc)
        return round(max(0.0, (c - s).total_seconds()), 2)

    def to_summary_dict(self) -> dict:
        return {
            'id': self.id,
            'target_subnet': self.target_subnet,
            'scan_type': self.scan_type,
            'scan_depth': self.scan_depth,
            'engine_used': self.engine_used,
            'status': self.status,
            'progress_pct': self.progress_pct,
            'current_phase': self.current_phase,
            'total_hosts': self.total_hosts,
            'open_ports_count': self.open_ports_count,
            'findings_count': self.findings_count,
            'critical_count': self.critical_count,
            'high_count': self.high_count,
            'medium_count': self.medium_count,
            'low_count': self.low_count,
            'kev_count': self.kev_count,
            'anomalies_count': self.anomalies_count,
            'overall_risk_score': self.overall_risk_score,
            'health_score': self.health_score,
            'security_grade': self.security_grade,
            'is_simulation': self.is_simulation,
            'duration_seconds': self.duration_seconds,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
        }

    def __repr__(self) -> str:
        return f'<Scan #{self.id} {self.target_subnet} [{self.status}]>'
