from datetime import datetime
from app import db

class Device(db.Model):
    __tablename__ = 'devices'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)  # IPv4/IPv6
    hostname = db.Column(db.String(255), nullable=True)
    mac_address = db.Column(db.String(48), nullable=True)
    vendor = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(20), default='online')  # online / offline
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    ports = db.relationship('Port', backref='device', lazy='joined', cascade='all, delete-orphan')
    findings = db.relationship('Finding', backref='device', lazy='joined', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Device {self.ip_address} ({self.hostname or "Unknown"})>'
