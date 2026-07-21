from app import db

class Port(db.Model):
    __tablename__ = 'ports'

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('devices.id'), nullable=False)
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), default='tcp')
    service_name = db.Column(db.String(100), default='unknown')
    service_version = db.Column(db.String(255), default='')
    state = db.Column(db.String(20), default='open')

    def __repr__(self):
        return f'<Port {self.port_number}/{self.protocol} Service={self.service_name}>'
