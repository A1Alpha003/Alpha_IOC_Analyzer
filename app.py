"""
Automated IOC Threat Intelligence Analyzer
CY334 L — Cyber Threat Intelligence Lab
Authors: Anas Zeeshan (231250) & Faisal Ali (231320)
"""

import os
import sys
import webbrowser
import threading
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, send_file
from datetime import datetime
import json

# ── Path fix for PyInstaller ──────────────────────────────────────────────────
if getattr(sys, 'frozen', False):
    BASE_DIR = sys._MEIPASS
    INSTANCE_DIR = os.path.join(os.path.dirname(sys.executable), 'instance')
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')

os.makedirs(INSTANCE_DIR, exist_ok=True)

from modules.database import db, IOCRecord, Settings
from modules.ioc_processor import IOCProcessor
from modules.enrichment import EnrichmentEngine
from modules.scoring import ScoringEngine
from modules.reports import ReportGenerator

# ── Flask App ─────────────────────────────────────────────────────────────────
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static'),
)
app.secret_key = 'ioc-analyzer-secret-2025'
app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{os.path.join(INSTANCE_DIR, 'ioc_analyzer.db')}"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

processor  = IOCProcessor()
enricher   = EnrichmentEngine()
scorer     = ScoringEngine()
reporter   = ReportGenerator(INSTANCE_DIR)

# ── Create tables & Schema backfill ───────────────────────────────────────────
with app.app_context():
    db.create_all()
    # Schema migration: safely add any missing columns to existing DB files
    try:
        from sqlalchemy import text
        engine = db.engine
        with engine.connect() as conn:
            result = conn.execute(text("PRAGMA table_info(ioc_records)"))
            existing_columns = [row[1] for row in result.fetchall()]
            # SQLite ALTER TABLE only supports bare column types (no complex DEFAULT)
            new_cols = ['dns_data', 'rdap_data', 'cve_data', 'mitre_data', 'yara_sigma']
            for col in new_cols:
                if col not in existing_columns:
                    conn.execute(text(f"ALTER TABLE ioc_records ADD COLUMN {col} TEXT"))
            conn.commit()
    except Exception as e:
        print(f"[Schema migration] {e}")

    Settings.init_defaults()

# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    stats = _get_stats()
    recent = IOCRecord.query.order_by(IOCRecord.created_at.desc()).limit(5).all()
    return render_template('index.html', stats=stats, recent=recent)


@app.route('/lookup', methods=['GET', 'POST'])
def lookup():
    if request.method == 'POST':
        ioc_value = request.form.get('ioc', '').strip()
        if not ioc_value:
            flash('Please enter an IOC value.', 'warning')
            return redirect(url_for('lookup'))
        return redirect(url_for('analyze_single', ioc=ioc_value))
    return render_template('lookup.html')


@app.route('/analyze')
def analyze_single():
    ioc_value = request.args.get('ioc', '').strip()
    if not ioc_value:
        return redirect(url_for('lookup'))

    # Check cache
    existing = IOCRecord.query.filter_by(value=ioc_value).order_by(
        IOCRecord.created_at.desc()).first()

    settings = Settings.get_all()
    cache_hours = int(settings.get('cache_hours', 24))
    use_cache = False

    if existing:
        age_hours = (datetime.utcnow() - existing.created_at).total_seconds() / 3600
        if age_hours < cache_hours:
            use_cache = True

    if use_cache:
        record = existing
        cached = True
    else:
        # Fresh analysis
        ioc_type = processor.detect_type(ioc_value)
        if ioc_type == 'unknown':
            flash(f'Could not determine IOC type for: {ioc_value}', 'danger')
            return redirect(url_for('lookup'))

        raw_data    = enricher.enrich(ioc_value, ioc_type, settings)
        score_data  = scorer.score(ioc_type, raw_data)

        # Build signature text
        rule_data = {
            'yara': score_data.get('yara', ''),
            'sigma': score_data.get('sigma', '')
        }

        record = IOCRecord(
            value        = ioc_value,
            ioc_type     = ioc_type,
            risk_score   = score_data['score'],
            risk_level   = score_data['level'],
            vt_data      = json.dumps(raw_data.get('virustotal', {})),
            abuse_data   = json.dumps(raw_data.get('abuseipdb', {})),
            otx_data     = json.dumps(raw_data.get('otx', {})),
            urlhaus_data = json.dumps(raw_data.get('urlhaus', {})),
            dns_data     = json.dumps(raw_data.get('dns', {})),
            rdap_data    = json.dumps(raw_data.get('rdap', {})),
            cve_data     = json.dumps(raw_data.get('cve', {})),
            mitre_data   = json.dumps(score_data.get('mitre', [])),
            yara_sigma   = json.dumps(rule_data),
            tags         = ','.join(score_data.get('tags', [])),
            summary      = score_data.get('summary', ''),
        )
        db.session.add(record)
        db.session.commit()
        cached = False

    return render_template('result.html', record=record, cached=cached,
                           vt=json.loads(record.vt_data or '{}'),
                           abuse=json.loads(record.abuse_data or '{}'),
                           otx=json.loads(record.otx_data or '{}'),
                           urlhaus=json.loads(record.urlhaus_data or '{}'),
                           dns=json.loads(record.dns_data or '{}'),
                           rdap=json.loads(record.rdap_data or '{}'),
                           cve=json.loads(record.cve_data or '{}'),
                           mitre=json.loads(record.mitre_data or '[]'),
                           yara_sigma=json.loads(record.yara_sigma or '{"yara":"","sigma":""}'))


@app.route('/bulk', methods=['GET', 'POST'])
def bulk():
    results = []
    if request.method == 'POST':
        raw_text = request.form.get('ioc_list', '')
        ioc_list = [x.strip() for x in raw_text.replace(',', '\n').splitlines() if x.strip()]
        settings = Settings.get_all()

        for ioc_value in ioc_list[:50]:  # cap at 50
            ioc_type = processor.detect_type(ioc_value)
            if ioc_type == 'unknown':
                results.append({'value': ioc_value, 'type': 'unknown',
                                 'score': 0, 'level': 'Unknown', 'error': True})
                continue
            
            raw_data   = enricher.enrich(ioc_value, ioc_type, settings)
            score_data = scorer.score(ioc_type, raw_data)

            rule_data = {
                'yara': score_data.get('yara', ''),
                'sigma': score_data.get('sigma', '')
            }

            record = IOCRecord(
                value        = ioc_value,
                ioc_type     = ioc_type,
                risk_score   = score_data['score'],
                risk_level   = score_data['level'],
                vt_data      = json.dumps(raw_data.get('virustotal', {})),
                abuse_data   = json.dumps(raw_data.get('abuseipdb', {})),
                otx_data     = json.dumps(raw_data.get('otx', {})),
                urlhaus_data = json.dumps(raw_data.get('urlhaus', {})),
                dns_data     = json.dumps(raw_data.get('dns', {})),
                rdap_data    = json.dumps(raw_data.get('rdap', {})),
                cve_data     = json.dumps(raw_data.get('cve', {})),
                mitre_data   = json.dumps(score_data.get('mitre', [])),
                yara_sigma   = json.dumps(rule_data),
                tags         = ','.join(score_data.get('tags', [])),
                summary      = score_data.get('summary', ''),
            )
            db.session.add(record)
            results.append({
                'value':  ioc_value,
                'type':   ioc_type,
                'score':  score_data['score'],
                'level':  score_data['level'],
                'id':     None,
                'error':  False,
            })
        db.session.commit()
        # backfill IDs
        for r in results:
            if not r['error']:
                rec = IOCRecord.query.filter_by(value=r['value']).order_by(
                    IOCRecord.created_at.desc()).first()
                r['id'] = rec.id if rec else None

    return render_template('bulk.html', results=results)


@app.route('/defang', methods=['GET', 'POST'])
def defang_workspace():
    input_text = ""
    output_text = ""
    extracted_iocs = []
    action_type = ""

    if request.method == 'POST':
        input_text = request.form.get('input_text', '').strip()
        action_type = request.form.get('action', '')

        if action_type == 'defang':
            output_text = processor.defang(input_text)
        elif action_type == 'refang':
            output_text = processor.refang(input_text)
        elif action_type == 'extract':
            extracted_iocs = processor.extract_iocs(input_text)
            output_text = input_text

    return render_template('defang.html',
                           input_text=input_text,
                           output_text=output_text,
                           extracted_iocs=extracted_iocs,
                           action=action_type)


@app.route('/history')
def history():
    page     = request.args.get('page', 1, type=int)
    per_page = 20
    ioc_type = request.args.get('type', '')
    level    = request.args.get('level', '')
    search   = request.args.get('q', '')

    query = IOCRecord.query
    if ioc_type:
        query = query.filter_by(ioc_type=ioc_type)
    if level:
        query = query.filter_by(risk_level=level)
    if search:
        query = query.filter(IOCRecord.value.ilike(f'%{search}%'))

    pagination = query.order_by(IOCRecord.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False)

    return render_template('history.html', pagination=pagination,
                           ioc_type=ioc_type, level=level, search=search)


@app.route('/dashboard')
def dashboard():
    stats      = _get_stats()
    type_dist  = _get_type_distribution()
    level_dist = _get_level_distribution()
    timeline   = _get_timeline()
    top_risky  = IOCRecord.query.order_by(IOCRecord.risk_score.desc()).limit(10).all()
    return render_template('dashboard.html', stats=stats,
                           type_dist=json.dumps(type_dist),
                           level_dist=json.dumps(level_dist),
                           timeline=json.dumps(timeline),
                           top_risky=top_risky)


@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if request.method == 'POST':
        keys = ['vt_api_key', 'abuse_api_key', 'otx_api_key', 'cache_hours']
        for k in keys:
            v = request.form.get(k, '').strip()
            Settings.set(k, v)
        flash('Settings saved successfully!', 'success')
        return redirect(url_for('settings'))

    current = Settings.get_all()
    return render_template('settings.html', settings=current)


@app.route('/export/csv')
def export_csv():
    path = reporter.export_csv(IOCRecord.query.all())
    return send_file(path, as_attachment=True, download_name='ioc_report.csv')


@app.route('/export/json')
def export_json():
    path = reporter.export_json(IOCRecord.query.all())
    return send_file(path, as_attachment=True, download_name='ioc_report.json')


@app.route('/export/stix/<int:record_id>')
def export_stix(record_id):
    record = IOCRecord.query.get_or_404(record_id)
    path = reporter.export_stix_json(record)
    sanitized_val = "".join([c if c.isalnum() else "_" for c in record.value[:20]])
    return send_file(path, as_attachment=True, download_name=f'ioc_stix_{sanitized_val}.json')


@app.route('/api/ioc/<int:record_id>', methods=['DELETE'])
def delete_ioc(record_id):
    record = IOCRecord.query.get_or_404(record_id)
    db.session.delete(record)
    db.session.commit()
    return jsonify({'status': 'deleted'})


@app.route('/api/stats')
def api_stats():
    return jsonify(_get_stats())


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_stats():
    total    = IOCRecord.query.count()
    malicious = IOCRecord.query.filter_by(risk_level='Malicious').count()
    suspicious = IOCRecord.query.filter_by(risk_level='Suspicious').count()
    clean    = IOCRecord.query.filter_by(risk_level='Clean').count()
    return dict(total=total, malicious=malicious, suspicious=suspicious, clean=clean)


def _get_type_distribution():
    from sqlalchemy import func
    rows = db.session.query(IOCRecord.ioc_type, func.count(IOCRecord.id)).group_by(
        IOCRecord.ioc_type).all()
    return [{'type': r[0], 'count': r[1]} for r in rows]


def _get_level_distribution():
    from sqlalchemy import func
    rows = db.session.query(IOCRecord.risk_level, func.count(IOCRecord.id)).group_by(
        IOCRecord.risk_level).all()
    return [{'level': r[0], 'count': r[1]} for r in rows]


def _get_timeline():
    from sqlalchemy import func
    day = func.date(IOCRecord.created_at)
    rows = db.session.query(day, func.count(IOCRecord.id)).group_by(
        day
    ).order_by(day).limit(30).all()
    return [{'date': str(r[0]), 'count': r[1]} for r in rows]


# ── Entry point ───────────────────────────────────────────────────────────────

def open_browser():
    webbrowser.open('http://127.0.0.1:5000')


if __name__ == '__main__':
    threading.Timer(1.2, open_browser).start()
    app.run(debug=False, port=5000)
