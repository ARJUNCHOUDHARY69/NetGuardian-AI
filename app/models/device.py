from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Device(db.Model):
    __tablename__ = 'devices'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    hostname = db.Column(db.String(255), nullable=True)
    mac_address = db.Column(db.String(48), nullable=True, index=True)
    vendor = db.Column(db.String(255), nullable=True)
    device_type = db.Column(db.String(120), default='General Network Host')
    os_guess = db.Column(db.String(120), nullable=True)
    status = db.Column(db.String(20), default='online')
    discovery_method = db.Column(db.String(60), default='TCP/ARP')
    is_gateway = db.Column(db.Boolean, default=False)
    is_randomized_mac = db.Column(db.Boolean, default=False)
    trust_state = db.Column(db.String(20), default='Unknown')  # Trusted, Unknown, Flagged, Rogue
    vlan_zone = db.Column(db.String(40), default='LAN')
    rtt_ms = db.Column(db.Float, nullable=True)

    risk_score = db.Column(db.Integer, default=0)        # 0-100 device risk
    centrality_score = db.Column(db.Float, default=0.0)  # NetworkX blast-radius score
    anomaly_score = db.Column(db.Float, default=0.0)     # Isolation Forest score (0-1)
    is_anomalous = db.Column(db.Boolean, default=False)
    last_seen = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    ports = db.relationship('Port', backref='device', lazy='joined', cascade='all, delete-orphan')
    findings = db.relationship('Finding', backref='device', lazy='joined', cascade='all, delete-orphan')

    def to_dict(self, include_relations: bool = False) -> dict:
        data = {
            'id': self.id,
            'scan_id': self.scan_id,
            'ip_address': self.ip_address,
            'hostname': self.hostname or 'Unknown',
            'mac_address': self.mac_address or 'N/A',
            'vendor': self.vendor or 'Unknown Vendor',
            'device_type': self.device_type,
            'os_guess': self.os_guess or 'Unknown OS',
            'status': self.status,
            'discovery_method': self.discovery_method,
            'is_gateway': self.is_gateway,
            'is_randomized_mac': self.is_randomized_mac,
            'trust_state': self.trust_state,
            'vlan_zone': self.vlan_zone,
            'rtt_ms': self.rtt_ms,
            'risk_score': self.risk_score,
            'centrality_score': round(self.centrality_score or 0.0, 3),
            'anomaly_score': round(self.anomaly_score or 0.0, 3),
            'is_anomalous': self.is_anomalous,
            'port_count': len(self.ports),
            'finding_count': len(self.findings),
        }
        if include_relations:
            data['ports'] = [p.to_dict() for p in self.ports]
            data['findings'] = [f.to_dict() for f in self.findings]
        return data

    def __repr__(self) -> str:
        return f'<Device {self.ip_address} ({self.hostname or "Unknown"})>'
