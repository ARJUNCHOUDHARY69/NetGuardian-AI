from app import db

class Finding(db.Model):
    __tablename__ = 'findings'

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('devices.id'), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # Critical, High, Medium, Low
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    remediation = db.Column(db.Text, nullable=False)
    cve_reference = db.Column(db.String(100), nullable=True)

    def __repr__(self):
        return f'<Finding [{self.severity}] {self.title}>'
