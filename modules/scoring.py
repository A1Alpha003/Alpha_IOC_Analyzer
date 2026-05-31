"""
Scoring Engine
Computes a 0-100 risk score, Malicious / Suspicious / Clean classification,
detailed MITRE ATT&CK taxonomy mappings, and generates YARA/Sigma rules.
"""

import uuid
from datetime import datetime


class ScoringEngine:

    WEIGHTS = {
        'vt_malicious':    40,
        'vt_suspicious':   15,
        'abuse_score':     25,
        'otx_pulses':      10,
        'urlhaus':         10,
    }

    def score(self, ioc_type: str, data: dict) -> dict:
        score = 0.0
        tags  = []
        notes = []
        mitre_mappings = []
        yara_rule = ""
        sigma_rule = ""

        # Special scoring for CVE
        if ioc_type == 'cve':
            cve = data.get('cve', {})
            if cve.get('found'):
                # Base score: actively exploited vulnerabilities are extremely critical
                if cve.get('in_cisa_kev'):
                    score = 80.0
                    tags.append('CISA-KEV')
                    notes.append(f"Vulnerability is listed in CISA's Known Exploited Vulnerabilities catalog.")
                
                epss_score = cve.get('epss_score', 0.0)
                epss_pct = cve.get('epss_percentile', 0.0)
                
                # Add EPSS contribution: scale to 20 pts max
                score = min(score + (epss_score / 100.0) * 20.0, 100.0)
                
                if epss_pct >= 90.0:
                    tags.append(f"EPSS:High")
                    notes.append(f"High exploitation probability (EPSS score: {epss_score:.2f}% | Percentile: {epss_pct:.1f}%).")
                elif epss_pct > 0:
                    tags.append(f"EPSS:{epss_pct:.1f}%")
                
                score = round(score, 1)
                
                # Mitigation/Remediation note if present
                if cve.get('action'):
                    notes.append(f"Required remediation: {cve.get('action')}")
            else:
                score = 0.0
                notes.append("Vulnerability details not found. Check if the CVE ID is correct.")

        else:
            # Standard IOC scoring
            vt    = data.get('virustotal', {})
            abuse = data.get('abuseipdb',  {})
            otx   = data.get('otx',        {})
            uh    = data.get('urlhaus',    {})

            # ── VirusTotal contribution ───────────────────────────────────────
            if vt.get('found'):
                vt_mal = vt.get('malicious', 0)
                vt_sus = vt.get('suspicious', 0)
                total_engines = (vt_mal + vt_sus +
                                 vt.get('harmless', 0) + vt.get('undetected', 0)) or 1

                mal_ratio = vt_mal / total_engines
                sus_ratio = vt_sus / total_engines

                score += mal_ratio * self.WEIGHTS['vt_malicious']
                score += sus_ratio * self.WEIGHTS['vt_suspicious']

                if vt_mal > 0:
                    tags.append(f'VT:{vt_mal} engines')
                    notes.append(f'Flagged malicious by {vt_mal} VirusTotal engines.')
                if vt_sus > 0:
                    tags.append('VT:suspicious')
                if vt.get('reputation', 0) < -10:
                    score = min(score + 5, 100)
                    tags.append('bad-reputation')

            # ── AbuseIPDB contribution ─────────────────────────────────────────
            if abuse.get('found'):
                abuse_conf = abuse.get('abuseConfidenceScore', 0)
                score += (abuse_conf / 100) * self.WEIGHTS['abuse_score']
                if abuse_conf >= 50:
                    tags.append(f'AbuseIPDB:{abuse_conf}%')
                    notes.append(f'AbuseIPDB confidence: {abuse_conf}%.')
                if abuse.get('isWhitelisted'):
                    score = max(score - 10, 0)
                    tags.append('whitelisted')

            # ── OTX contribution ───────────────────────────────────────────────
            if otx.get('found'):
                pulse_count = otx.get('pulse_count', 0)
                if pulse_count > 0:
                    pulse_contribution = min(pulse_count / 10, 1.0) * self.WEIGHTS['otx_pulses']
                    score += pulse_contribution
                    tags.append(f'OTX:{pulse_count} pulses')
                    notes.append(f'Found in {pulse_count} OTX threat pulses.')
                
                # Check OTX tags for malware attribution
                otx_tags = otx.get('tags', [])
                for t in otx_tags[:3]:
                    tags.append(t.lower())

            # ── URLhaus contribution ──────────────────────────────────────────
            if uh.get('found') and uh.get('blacklisted'):
                score += self.WEIGHTS['urlhaus']
                tags.append('URLhaus:blacklisted')
                notes.append('Active on URLhaus blacklist.')
                uh_tags = uh.get('tags', [])
                for t in uh_tags[:2]:
                    tags.append(t.lower())

            score = round(min(score, 100), 1)

        # ── Classify Severity ────────────────────────────────────────────────
        if score >= 60:
            level = 'Malicious'
        elif score >= 25:
            level = 'Suspicious'
        elif score > 0 or (ioc_type != 'cve' and any(data.get(k, {}).get('found') for k in ['virustotal', 'abuseipdb', 'otx', 'urlhaus'])):
            level = 'Clean'
        elif ioc_type == 'cve' and data.get('cve', {}).get('found'):
            level = 'Clean'
        else:
            level = 'Unknown'

        # ── MITRE ATT&CK Mapping ─────────────────────────────────────────────
        if level in ('Malicious', 'Suspicious'):
            if ioc_type == 'cve':
                mitre_mappings = [
                    {"tactic_id": "TA0001", "tactic_name": "Initial Access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"},
                    {"tactic_id": "TA0002", "tactic_name": "Execution", "technique_id": "T1203", "technique_name": "Exploitation for Client Execution"}
                ]
            elif ioc_type == 'url' or ioc_type == 'email':
                mitre_mappings = [
                    {"tactic_id": "TA0001", "tactic_name": "Initial Access", "technique_id": "T1566", "technique_name": "Phishing"}
                ]
            elif ioc_type == 'ip' or ioc_type == 'domain':
                mitre_mappings = [
                    {"tactic_id": "TA0011", "tactic_name": "Command and Control", "technique_id": "T1071", "technique_name": "Application Layer Protocol"}
                ]
                # If scanner or scanning pattern
                if 'scanning' in tags or 'bruteforce' in tags:
                    mitre_mappings.append(
                        {"tactic_id": "TA0007", "tactic_name": "Discovery", "technique_id": "T1046", "technique_name": "Network Service Scanning"}
                    )
            elif ioc_type.startswith('hash'):
                mitre_mappings = [
                    {"tactic_id": "TA0002", "tactic_name": "Execution", "technique_id": "T1204.002", "technique_name": "User Execution: Malicious File"}
                ]

        # ── YARA & Sigma Rule Generator ─────────────────────────────────────
        if ioc_type != 'cve':
            # Clean string for signature names
            clean_name = "".join([c if c.isalnum() else "_" for c in data.get('value', 'ioc')[:30]])
            ioc_val = data.get('value', '')
            
            # YARA
            if ioc_type.startswith('hash'):
                hash_type_label = ioc_type.split('_')[-1].upper()
                yara_rule = f"""rule Detect_Malicious_Hash_{clean_name} {{
    meta:
        description = "Detects malicious file based on {hash_type_label} signature"
        author = "Automated IOC Threat Intelligence Analyzer"
        date = "{datetime.utcnow().strftime('%Y-%m-%d')}"
        severity = "{level}"
        risk_score = {score}
        hash = "{ioc_val}"
    condition:
        hash == "{ioc_val}"
}}"""
            else:
                esc_val = ioc_val.replace('"', '\\"')
                yara_rule = f"""rule Detect_Network_Indicator_{clean_name} {{
    meta:
        description = "Detects malicious network communication string"
        author = "Automated IOC Threat Intelligence Analyzer"
        date = "{datetime.utcnow().strftime('%Y-%m-%d')}"
        severity = "{level}"
        risk_score = {score}
    strings:
        $network_ioc = "{esc_val}" ascii wide nocase
    condition:
        $network_ioc
}}"""

            # Sigma
            if ioc_type in ('ip', 'domain'):
                category = "dns" if ioc_type == "domain" else "firewall"
                field = "query" if ioc_type == "domain" else "dst_ip"
                sigma_rule = f"""title: Network Connection to Malicious Destination - {clean_name}
id: {uuid.uuid4()}
status: experimental
description: Detects outbound network connections to malicious destination
author: Automated IOC Threat Intelligence Analyzer
date: {datetime.utcnow().strftime('%Y/%m/%d')}
logsource:
    category: {category}
detection:
    selection:
        {field}: '{ioc_val}'
    condition: selection
falsepositives:
    - Whitelisted internal domains/IPs
level: {'high' if level == 'Malicious' else 'medium'}"""

        # ── Fallback notes ───────────────────────────────────────────────────
        if not notes:
            if level == 'Clean':
                notes.append('No malicious indicators found across queried sources.')
            elif level == 'Unknown':
                notes.append('No enrichment data available. Configure API keys in Settings or verify the indicator format.')

        return {
            'score':   score,
            'level':   level,
            'tags':    tags,
            'summary': ' '.join(notes),
            'mitre':   mitre_mappings,
            'yara':    yara_rule,
            'sigma':   sigma_rule
        }
