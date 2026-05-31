"""Database models using Flask-SQLAlchemy."""

from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()


class IOCRecord(db.Model):
    __tablename__ = 'ioc_records'

    id           = db.Column(db.Integer, primary_key=True)
    value        = db.Column(db.String(512), nullable=False, index=True)
    ioc_type     = db.Column(db.String(32), nullable=False)
    risk_score   = db.Column(db.Float, default=0.0)
    risk_level   = db.Column(db.String(32), default='Unknown')
    vt_data      = db.Column(db.Text, default='{}')
    abuse_data   = db.Column(db.Text, default='{}')
    otx_data     = db.Column(db.Text, default='{}')
    urlhaus_data = db.Column(db.Text, default='{}')
    dns_data     = db.Column(db.Text, default='{}')
    rdap_data    = db.Column(db.Text, default='{}')
    cve_data     = db.Column(db.Text, default='{}')
    mitre_data   = db.Column(db.Text, default='{}')
    yara_sigma   = db.Column(db.Text, default='{}')
    tags         = db.Column(db.String(512), default='')
    summary      = db.Column(db.Text, default='')
    created_at   = db.Column(db.DateTime, default=datetime.utcnow)

    def tag_list(self):
        return [t for t in self.tags.split(',') if t]

    def level_color(self):
        colors = {
            'Malicious':  'danger',
            'Suspicious': 'warning',
            'Clean':      'success',
            'Unknown':    'secondary',
        }
        return colors.get(self.risk_level, 'secondary')

    def level_icon(self):
        icons = {
            'Malicious':  '🔴',
            'Suspicious': '🟠',
            'Clean':      '🟢',
            'Unknown':    '⚪',
        }
        return icons.get(self.risk_level, '⚪')

    def to_dict(self):
        return {
            'id':         self.id,
            'value':      self.value,
            'type':       self.ioc_type,
            'score':      self.risk_score,
            'level':      self.risk_level,
            'tags':       self.tag_list(),
            'summary':    self.summary,
            'created_at': self.created_at.isoformat(),
        }


class Settings(db.Model):
    __tablename__ = 'settings'

    key   = db.Column(db.String(128), primary_key=True)
    value = db.Column(db.Text, default='')

    @classmethod
    def get(cls, key, default=''):
        row = cls.query.get(key)
        return row.value if row else default

    @classmethod
    def set(cls, key, value):
        row = cls.query.get(key)
        if row:
            row.value = value
        else:
            db.session.add(cls(key=key, value=value))
        db.session.commit()

    @classmethod
    def get_all(cls):
        return {r.key: r.value for r in cls.query.all()}

    @classmethod
    def init_defaults(cls):
        defaults = {
            'vt_api_key':   '',
            'abuse_api_key': '',
            'otx_api_key':  '',
            'cache_hours':  '24',
        }
        for k, v in defaults.items():
            if not cls.query.get(k):
                db.session.add(cls(key=k, value=v))
        db.session.commit()
