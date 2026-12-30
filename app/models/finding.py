from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Finding(db.Model):
    __tablename__ = 'findings'

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('devices.id'), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, index=True)  # Critical, High, Medium, Low
    category = db.Column(db.String(50), default='Network Exposure')
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=False)
    remediation_cmd = db.Column(db.Text, nullable=True)

    cve_reference = db.Column(db.String(100), nullable=True, index=True)
    cvss_score = db.Column(db.Float, default=0.0)
    epss_score = db.Column(db.Float, default=0.0)  # 0.0 to 1.0 exploitation probability
    is_kev = db.Column(db.Boolean, default=False)  # CISA Known Exploited Vulnerability
    priority_score = db.Column(db.Float, default=0.0)

    mitre_id = db.Column(db.String(40), nullable=True)     # e.g., T1021.001
    nist_control = db.Column(db.String(40), nullable=True) # e.g., PR.AC-3 / PR.DS-2
    cis_control = db.Column(db.String(40), nullable=True)  # e.g., CIS v8 4.8

    status = db.Column(db.String(25), default='Open', index=True)  # Open, In Progress, Remediated, Accepted Risk
    fingerprint = db.Column(db.String(128), nullable=True, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'device_id': self.device_id,
            'device_ip': self.device.ip_address if self.device else None,
            'severity': self.severity,
            'category': self.category,
            'title': self.title,
            'description': self.description,
            'evidence': self.evidence,
            'remediation': self.remediation,
            'remediation_cmd': self.remediation_cmd,
            'cve_reference': self.cve_reference,
            'cvss_score': self.cvss_score,
            'epss_score': self.epss_score,
            'is_kev': self.is_kev,
            'priority_score': self.priority_score,
            'mitre_id': self.mitre_id,
            'nist_control': self.nist_control,
            'cis_control': self.cis_control,
            'status': self.status,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f'<Finding [{self.severity}] {self.title}>'
