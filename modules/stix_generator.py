"""STIX 2.1 Programmatic Threat Intelligence Bundle Generator."""

import uuid
from datetime import datetime


class STIX21Generator:
    """Generates standard-compliant STIX 2.1 JSON representation of IOCs."""

    def _get_timestamp(self, dt=None):
        if not dt:
            dt = datetime.utcnow()
        return dt.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'

    def _map_pattern(self, ioc_type: str, value: str) -> str:
        """Map IOC type to STIX 2.1 cyber observable pattern."""
        t = ioc_type.lower()
        if t == 'ip':
            # Check if IPv6 or IPv4
            if ':' in value:
                return f"[ipv6-addr:value = '{value}']"
            return f"[ipv4-addr:value = '{value}']"
        elif t == 'domain':
            return f"[domain-name:value = '{value}']"
        elif t == 'url':
            # Escape single quotes in URLs
            val_esc = value.replace("'", "\\'")
            return f"[url:value = '{val_esc}']"
        elif t == 'hash_md5':
            return f"[file:hashes.'MD5' = '{value}']"
        elif t == 'hash_sha1':
            return f"[file:hashes.'SHA-1' = '{value}']"
        elif t == 'hash_sha256':
            return f"[file:hashes.'SHA-256' = '{value}']"
        elif t == 'email':
            return f"[email-addr:value = '{value}']"
        elif t == 'cve':
            return f"[vulnerability:name = '{value}']"
        return f"[file:name = '{value}']"  # fallback

    def generate_bundle(self, record) -> dict:
        """Generate a complete STIX 2.1 Bundle containing Indicator and attributed nodes."""
        created_time = self._get_timestamp(record.created_at)
        
        # 1. Base Indicator Object
        indicator_id = f"indicator--{uuid.uuid4()}"
        pattern = self._map_pattern(record.ioc_type, record.value)
        
        ind_types = ["malicious-activity"]
        if record.risk_level == "Suspicious":
            ind_types = ["anomalous-activity"]
        elif record.risk_level == "Clean":
            ind_types = ["benign"]

        indicator_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": created_time,
            "modified": created_time,
            "name": f"IOC: {record.value[:60]}",
            "description": record.summary or f"Enriched IOC record from Cyber Threat Intelligence Lab.",
            "indicator_types": ind_types,
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": created_time
        }

        objects = [indicator_obj]

        # 2. Extract potential malware families or threat actors from tags
        tags = record.tag_list()
        malware_name = None
        for tag in tags:
            # Check for common attributed malware or actors in tags
            t_low = tag.lower()
            if any(x in t_low for x in ('apt', 'lazarus', 'fancy', 'cozy', 'threat', 'spider', 'bear', 'panda', 'mustang')):
                # Threat Actor Object
                actor_id = f"threat-actor--{uuid.uuid4()}"
                actor_obj = {
                    "type": "threat-actor",
                    "spec_version": "2.1",
                    "id": actor_id,
                    "created": created_time,
                    "modified": created_time,
                    "name": tag.upper(),
                    "threat_actor_types": ["cyber-attacker"],
                    "description": f"Threat Actor associated with IOC indicator '{record.value}' in intelligence pulse."
                }
                objects.append(actor_obj)

                # Relationship mapping: Indicator -> indicates -> Threat Actor
                rel_obj = {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "created": created_time,
                    "modified": created_time,
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": actor_id
                }
                objects.append(rel_obj)
            
            elif any(x in t_low for x in ('ransomware', 'cobalt', 'beacon', 'trojan', 'spyware', 'agenttesla', 'lockbit', 'bruteforce', 'botnet', 'malware', 'stealer', 'infostealer', 'mirai', 'icedid', 'qakbot')):
                # Malware Object
                malware_id = f"malware--{uuid.uuid4()}"
                malware_obj = {
                    "type": "malware",
                    "spec_version": "2.1",
                    "id": malware_id,
                    "created": created_time,
                    "modified": created_time,
                    "name": tag.capitalize(),
                    "is_family": True,
                    "description": f"Malware associated with IOC indicator '{record.value}'."
                }
                objects.append(malware_obj)

                # Relationship mapping: Indicator -> indicates -> Malware
                rel_obj = {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "created": created_time,
                    "modified": created_time,
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": malware_id
                }
                objects.append(rel_obj)

        # 3. Create STIX 2.1 Bundle Wrapper
        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": objects
        }

        return bundle
