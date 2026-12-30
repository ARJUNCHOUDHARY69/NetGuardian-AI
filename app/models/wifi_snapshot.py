from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class WifiSnapshot(db.Model):
    __tablename__ = 'wifi_snapshots'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)

    adapter_name = db.Column(db.String(120), default='Wi-Fi')
    adapter_description = db.Column(db.String(200), default='Unknown Adapter')
    connected = db.Column(db.Boolean, default=False)
    ssid = db.Column(db.String(128), nullable=True)
    bssid = db.Column(db.String(48), nullable=True)
    band = db.Column(db.String(20), nullable=True)       # 2.4 GHz, 5 GHz, 6 GHz
    channel = db.Column(db.Integer, nullable=True)
    radio_type = db.Column(db.String(40), nullable=True) # 802.11ax, 802.11ac, etc.
    authentication = db.Column(db.String(80), nullable=True)
    cipher = db.Column(db.String(40), nullable=True)
    signal_pct = db.Column(db.Integer, nullable=True)
    rssi_dbm = db.Column(db.Integer, nullable=True)
    rx_rate_mbps = db.Column(db.Float, nullable=True)
    tx_rate_mbps = db.Column(db.Float, nullable=True)

    health_score = db.Column(db.Integer, default=0)
    rf_score = db.Column(db.Integer, default=0)
    security_score = db.Column(db.Integer, default=0)
    congestion_score = db.Column(db.Integer, default=0)
    ux_score = db.Column(db.Integer, default=0)
    recommended_channel_24 = db.Column(db.Integer, nullable=True)
    recommended_channel_5 = db.Column(db.Integer, nullable=True)
    visible_ap_count = db.Column(db.Integer, default=0)
    issues_count = db.Column(db.Integer, default=0)

    # Extended Wi-Fi Security Audit metadata
    grade = db.Column(db.String(4), default='B')
    audit_controls_passed = db.Column(db.Integer, default=0)
    audit_controls_total = db.Column(db.Integer, default=10)
    profiles_audited = db.Column(db.Integer, default=0)
    profiles_flagged = db.Column(db.Integer, default=0)

    is_simulation = db.Column(db.Boolean, default=False, nullable=False)
    networks_json = db.Column(db.Text, nullable=True)
    diagnostics_json = db.Column(db.Text, nullable=True)
    latency_json = db.Column(db.Text, nullable=True)
    audit_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'adapter_name': self.adapter_name,
            'adapter_description': self.adapter_description,
            'connected': self.connected,
            'ssid': self.ssid,
            'bssid': self.bssid,
            'band': self.band,
            'channel': self.channel,
            'radio_type': self.radio_type,
            'authentication': self.authentication,
            'cipher': self.cipher,
            'signal_pct': self.signal_pct,
            'rssi_dbm': self.rssi_dbm,
            'rx_rate_mbps': self.rx_rate_mbps,
            'tx_rate_mbps': self.tx_rate_mbps,
            'health_score': self.health_score,
            'rf_score': self.rf_score,
            'security_score': self.security_score,
            'congestion_score': self.congestion_score,
            'ux_score': self.ux_score,
            'recommended_channel_24': self.recommended_channel_24,
            'recommended_channel_5': self.recommended_channel_5,
            'visible_ap_count': self.visible_ap_count,
            'issues_count': self.issues_count,
            'is_simulation': self.is_simulation,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f'<WifiSnapshot #{self.id} {self.ssid or "Disconnected"} score={self.health_score}>'
