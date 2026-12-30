from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AssetBaseline(db.Model):
    """Trusted network device and authorized Wi-Fi AP BSSID inventory for drift detection."""

    __tablename__ = 'asset_baselines'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    asset_kind = db.Column(db.String(20), default='host', nullable=False)  # 'host' or 'ap'
    identifier = db.Column(db.String(64), nullable=False, index=True)     # MAC/BSSID or IP fallback
    ip_address = db.Column(db.String(45), nullable=True)
    label = db.Column(db.String(160), nullable=True)                      # Hostname or SSID
    vendor = db.Column(db.String(160), nullable=True)
    expected_ports_json = db.Column(db.Text, nullable=True)               # JSON list of ints
    trust_state = db.Column(db.String(20), default='Trusted')             # Trusted, Monitored, Blocked
    notes = db.Column(db.Text, nullable=True)
    first_seen = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        db.UniqueConstraint('user_id', 'asset_kind', 'identifier', name='uq_baseline_user_kind_id'),
    )

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'asset_kind': self.asset_kind,
            'identifier': self.identifier,
            'ip_address': self.ip_address,
            'label': self.label,
            'vendor': self.vendor,
            'trust_state': self.trust_state,
            'notes': self.notes,
            'first_seen': self.first_seen.isoformat() if self.first_seen else None,
            'last_seen': self.last_seen.isoformat() if self.last_seen else None,
        }
