"""Report export — CSV and JSON."""

import csv
import json
import os
from datetime import datetime


class ReportGenerator:

    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def _timestamp(self):
        return datetime.utcnow().strftime('%Y%m%d_%H%M%S')

    def export_csv(self, records) -> str:
        path = os.path.join(self.output_dir, f'ioc_report_{self._timestamp()}.csv')
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['ID', 'Value', 'Type', 'Risk Score',
                             'Risk Level', 'Tags', 'Summary', 'Date'])
            for r in records:
                writer.writerow([
                    r.id, r.value, r.ioc_type,
                    r.risk_score, r.risk_level,
                    r.tags, r.summary,
                    r.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                ])
        return path

    def export_json(self, records) -> str:
        path = os.path.join(self.output_dir, f'ioc_report_{self._timestamp()}.json')
        data = [r.to_dict() for r in records]
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        return path

    def export_stix_json(self, record) -> str:
        from modules.stix_generator import STIX21Generator
        generator = STIX21Generator()
        sanitized_val = "".join([c if c.isalnum() else "_" for c in record.value[:20]])
        path = os.path.join(self.output_dir, f'ioc_stix_{sanitized_val}_{self._timestamp()}.json')
        data = generator.generate_bundle(record)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        return path
