from app.extensions import db


class Port(db.Model):
    __tablename__ = 'ports'

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('devices.id'), nullable=False, index=True)
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), default='tcp')
    service_name = db.Column(db.String(100), default='unknown')
    service_version = db.Column(db.String(255), default='')
    banner = db.Column(db.Text, nullable=True)
    state = db.Column(db.String(20), default='open')
    is_encrypted = db.Column(db.Boolean, default=False)
    tls_json = db.Column(db.Text, nullable=True)
    http_headers_json = db.Column(db.Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'port_number': self.port_number,
            'protocol': self.protocol,
            'service_name': self.service_name,
            'service_version': self.service_version,
            'banner': self.banner,
            'state': self.state,
            'is_encrypted': self.is_encrypted,
        }

    def __repr__(self) -> str:
        return f'<Port {self.port_number}/{self.protocol} {self.service_name}>'
