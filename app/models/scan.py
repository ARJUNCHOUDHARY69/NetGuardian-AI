from datetime import datetime
from app import db

class Scan(db.Model):
    __tablename__ = 'scans'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    target_subnet = db.Column(db.String(100), nullable=False)
    scan_type = db.Column(db.String(50), default='Host Discovery & Service Audit')
    status = db.Column(db.String(20), default='Pending')  # Pending, Running, Completed, Failed
    total_hosts = db.Column(db.Integer, default=0)
    open_ports_count = db.Column(db.Integer, default=0)
    overall_risk_score = db.Column(db.Integer, default=0)  # 0 to 100 score
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)

    # Relationships
    devices = db.relationship('Device', backref='scan', lazy='joined', cascade='all, delete-orphan')
    reports = db.relationship('Report', backref='scan', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Scan {self.id} Subnet={self.target_subnet} Status={self.status}>'
