"""
Enrichment Engine
Queries VirusTotal, AbuseIPDB, AlienVault OTX, URLhaus.
Falls back gracefully when API keys are missing or rate-limited.
"""

import requests
import hashlib
import time


TIMEOUT = 10  # seconds per request


class EnrichmentEngine:

    # ── VirusTotal ─────────────────────────────────────────────────────────────

    def _vt_headers(self, api_key):
        return {'x-apikey': api_key, 'Accept': 'application/json'}

    def _vt_ip(self, ip, api_key):
        try:
            r = requests.get(
                f'https://www.virustotal.com/api/v3/ip_addresses/{ip}',
                headers=self._vt_headers(api_key), timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json().get('data', {}).get('attributes', {})
                stats = d.get('last_analysis_stats', {})
                return {
                    'malicious':  stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless':   stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'country':    d.get('country', ''),
                    'asn':        d.get('asn', ''),
                    'owner':      d.get('as_owner', ''),
                    'reputation': d.get('reputation', 0),
                    'found': True,
                }
        except Exception:
            pass
        return {'found': False}

    def _vt_domain(self, domain, api_key):
        try:
            r = requests.get(
                f'https://www.virustotal.com/api/v3/domains/{domain}',
                headers=self._vt_headers(api_key), timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json().get('data', {}).get('attributes', {})
                stats = d.get('last_analysis_stats', {})
                return {
                    'malicious':  stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless':   stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'categories': d.get('categories', {}),
                    'reputation': d.get('reputation', 0),
                    'creation_date': d.get('creation_date', ''),
                    'found': True,
                }
        except Exception:
            pass
        return {'found': False}

    def _vt_url(self, url, api_key):
        try:
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip('=')
            r = requests.get(
                f'https://www.virustotal.com/api/v3/urls/{url_id}',
                headers=self._vt_headers(api_key), timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json().get('data', {}).get('attributes', {})
                stats = d.get('last_analysis_stats', {})
                return {
                    'malicious':  stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless':   stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'final_url':  d.get('last_final_url', url),
                    'reputation': d.get('reputation', 0),
                    'found': True,
                }
        except Exception:
            pass
        return {'found': False}

    def _vt_hash(self, file_hash, api_key):
        try:
            r = requests.get(
                f'https://www.virustotal.com/api/v3/files/{file_hash}',
                headers=self._vt_headers(api_key), timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json().get('data', {}).get('attributes', {})
                stats = d.get('last_analysis_stats', {})
                return {
                    'malicious':  stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless':   stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'type':       d.get('type_description', ''),
                    'size':       d.get('size', 0),
                    'name':       d.get('meaningful_name', ''),
                    'found': True,
                }
            elif r.status_code == 404:
                return {'found': False, 'not_found': True}
        except Exception:
            pass
        return {'found': False}

    # ── AbuseIPDB ──────────────────────────────────────────────────────────────

    def _abuseipdb(self, ip, api_key):
        try:
            r = requests.get(
                'https://api.abuseipdb.com/api/v2/check',
                params={'ipAddress': ip, 'maxAgeInDays': 90, 'verbose': True},
                headers={'Key': api_key, 'Accept': 'application/json'},
                timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json().get('data', {})
                return {
                    'abuseConfidenceScore': d.get('abuseConfidenceScore', 0),
                    'totalReports':         d.get('totalReports', 0),
                    'countryCode':          d.get('countryCode', ''),
                    'isp':                  d.get('isp', ''),
                    'usageType':            d.get('usageType', ''),
                    'domain':               d.get('domain', ''),
                    'isWhitelisted':        d.get('isWhitelisted', False),
                    'found': True,
                }
        except Exception:
            pass
        return {'found': False}

    # ── AlienVault OTX ────────────────────────────────────────────────────────

    def _otx_ip(self, ip, api_key):
        return self._otx_query(f'IPv4/{ip}/general', api_key)

    def _otx_domain(self, domain, api_key):
        return self._otx_query(f'domain/{domain}/general', api_key)

    def _otx_url(self, url, api_key):
        import urllib.parse
        encoded = urllib.parse.quote(url, safe='')
        return self._otx_query(f'url/{encoded}/general', api_key)

    def _otx_hash(self, file_hash, api_key):
        return self._otx_query(f'file/{file_hash}/general', api_key)

    def _otx_query(self, path, api_key):
        try:
            headers = {'X-OTX-API-KEY': api_key} if api_key else {}
            r = requests.get(
                f'https://otx.alienvault.com/api/v1/indicators/{path}',
                headers=headers, timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                pulses = d.get('pulse_info', {})
                return {
                    'pulse_count': pulses.get('count', 0),
                    'pulses':      [p.get('name', '') for p in pulses.get('pulses', [])[:5]],
                    'tags':        d.get('tags', []),
                    'reputation':  d.get('reputation', 0),
                    'found': True,
                }
        except Exception:
            pass
        return {'found': False}

    # ── URLhaus ───────────────────────────────────────────────────────────────

    def _urlhaus(self, value, ioc_type):
        """URLhaus lookup — no API key required."""
        try:
            if ioc_type == 'url':
                payload = {'url': value}
                endpoint = 'https://urlhaus-api.abuse.ch/v1/url/'
            elif ioc_type == 'domain':
                payload = {'host': value}
                endpoint = 'https://urlhaus-api.abuse.ch/v1/host/'
            elif ioc_type == 'ip':
                payload = {'host': value}
                endpoint = 'https://urlhaus-api.abuse.ch/v1/host/'
            elif ioc_type.startswith('hash'):
                payload = {'md5_hash': value} if 'md5' in ioc_type else {'sha256_hash': value}
                endpoint = 'https://urlhaus-api.abuse.ch/v1/payload/'
            else:
                return {'found': False}

            r = requests.post(endpoint, data=payload, timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                status = d.get('query_status', '')
                if status in ('is_host', 'ok'):
                    urls = d.get('urls', [])
                    return {
                        'found':       True,
                        'status':      status,
                        'url_count':   len(urls),
                        'tags':        list({tag for u in urls for tag in u.get('tags') or []}),
                        'blacklisted': any(u.get('url_status') == 'online' for u in urls),
                    }
                return {'found': False, 'status': status}
        except Exception:
            pass
        return {'found': False}

    # ── DNS Over HTTPS (DoH) ──────────────────────────────────────────────────
    def _dns_lookup(self, domain):
        """DNS lookup using Cloudflare DNS-over-HTTPS (DoH)."""
        dns_records = {}
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS']
        for rtype in record_types:
            try:
                r = requests.get(
                    'https://cloudflare-dns.com/dns-query',
                    params={'name': domain, 'type': rtype},
                    headers={'Accept': 'application/dns-json'},
                    timeout=TIMEOUT
                )
                if r.status_code == 200:
                    answer = r.json().get('Answer', [])
                    dns_records[rtype] = [ans.get('data') for ans in answer if 'data' in ans]
            except Exception:
                pass
        return dns_records if dns_records else {'found': False}

    # ── RDAP (Modern WHOIS) ───────────────────────────────────────────────────
    def _rdap_lookup(self, value, ioc_type):
        """RDAP query for domains or IP addresses."""
        try:
            if ioc_type == 'domain':
                url = f'https://rdap.org/domain/{value}'
            elif ioc_type == 'ip':
                url = f'https://rdap.org/ip/{value}'
            else:
                return {'found': False}

            r = requests.get(url, timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                
                # Parse registrar / entity details
                entities = d.get('entities', [])
                registrar = 'Unknown'
                for ent in entities:
                    roles = ent.get('roles', [])
                    if 'registrar' in roles:
                        vcard = ent.get('vcardArray', [])
                        if len(vcard) > 1:
                            for prop in vcard[1]:
                                if prop[0] == 'fn':
                                    registrar = prop[3]
                                    break
                
                # Parse events (dates)
                events = d.get('events', [])
                created = 'Unknown'
                expired = 'Unknown'
                for ev in events:
                    action = ev.get('eventAction', '')
                    date_str = ev.get('eventDate', '')
                    if date_str:
                        date_str = date_str.split('T')[0]
                    if action == 'registration':
                        created = date_str
                    elif action == 'expiration':
                        expired = date_str

                # Parse IP network or Domain name
                name = d.get('ldhName', d.get('name', ''))
                
                return {
                    'found': True,
                    'name': name,
                    'registrar': registrar,
                    'created': created,
                    'expired': expired,
                    'asn': d.get('parentHandle', ''),
                }
        except Exception:
            pass
        return {'found': False}

    # ── CVE / Vulnerability Enrichment ────────────────────────────────────────
    def _cve_lookup(self, cve_id):
        """Query CISA KEV and EPSS API for vulnerability intelligence."""
        import json
        result = {'cve_id': cve_id, 'in_cisa_kev': False, 'epss_score': 0.0, 'epss_percentile': 0.0, 'found': False}
        
        # 1. Cloudflare EPSS API query
        try:
            r = requests.get(f'https://api.first.org/data/v1/epss?cve={cve_id}', timeout=TIMEOUT)
            if r.status_code == 200:
                data = r.json().get('data', [])
                if data:
                    epss_val = data[0].get('epss', '0')
                    percentile_val = data[0].get('percentile', '0')
                    result['epss_score'] = float(epss_val) * 100
                    result['epss_percentile'] = float(percentile_val) * 100
                    result['found'] = True
        except Exception:
            pass

        # 2. CISA KEV
        try:
            import os
            cache_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'instance', 'cisa_kev.json')
            feed_data = None
            
            if os.path.exists(cache_file) and (time.time() - os.path.getmtime(cache_file)) < 86400:
                try:
                    with open(cache_file, 'r', encoding='utf-8') as f:
                        feed_data = json.load(f)
                except Exception:
                    pass

            if not feed_data:
                r_cisa = requests.get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', timeout=TIMEOUT)
                if r_cisa.status_code == 200:
                    feed_data = r_cisa.json()
                    os.makedirs(os.path.dirname(cache_file), exist_ok=True)
                    try:
                        with open(cache_file, 'w', encoding='utf-8') as f:
                            json.dump(feed_data, f)
                    except Exception:
                        pass
            
            if feed_data:
                vulns = feed_data.get('vulnerabilities', [])
                for v in vulns:
                    if v.get('cveID', '').upper() == cve_id.upper():
                        result['in_cisa_kev'] = True
                        result['vendor'] = v.get('vendorProject', 'Unknown')
                        result['product'] = v.get('product', 'Unknown')
                        result['vulnerability_name'] = v.get('vulnerabilityName', 'Unknown')
                        result['date_added'] = v.get('dateAdded', '')
                        result['description'] = v.get('shortDescription', '')
                        result['action'] = v.get('requiredAction', '')
                        result['found'] = True
                        break
        except Exception:
            pass

        return result

    # ── Main ──────────────────────────────────────────────────────────────────

    def enrich(self, value: str, ioc_type: str, settings: dict) -> dict:
        vt_key    = settings.get('vt_api_key', '')
        abuse_key = settings.get('abuse_api_key', '')
        otx_key   = settings.get('otx_api_key', '')

        result = {}

        # VirusTotal
        if vt_key and ioc_type != 'cve':
            if ioc_type == 'ip':
                result['virustotal'] = self._vt_ip(value, vt_key)
            elif ioc_type == 'domain':
                result['virustotal'] = self._vt_domain(value, vt_key)
            elif ioc_type == 'url':
                result['virustotal'] = self._vt_url(value, vt_key)
            elif ioc_type.startswith('hash'):
                result['virustotal'] = self._vt_hash(value, vt_key)
            else:
                result['virustotal'] = {'found': False}
        else:
            result['virustotal'] = {'found': False, 'no_key': not vt_key or ioc_type == 'cve'}

        # AbuseIPDB (IPs only)
        if ioc_type == 'ip' and abuse_key:
            result['abuseipdb'] = self._abuseipdb(value, abuse_key)
        else:
            result['abuseipdb'] = {'found': False, 'no_key': not abuse_key}

        # OTX
        if ioc_type != 'cve' and ioc_type != 'email':
            if ioc_type == 'ip':
                result['otx'] = self._otx_ip(value, otx_key)
            elif ioc_type == 'domain':
                result['otx'] = self._otx_domain(value, otx_key)
            elif ioc_type == 'url':
                result['otx'] = self._otx_url(value, otx_key)
            elif ioc_type.startswith('hash'):
                result['otx'] = self._otx_hash(value, otx_key)
            else:
                result['otx'] = {'found': False}
        else:
            result['otx'] = {'found': False}

        # URLhaus (no key needed, but skip emails/cve)
        if ioc_type != 'email' and ioc_type != 'cve':
            result['urlhaus'] = self._urlhaus(value, ioc_type)
        else:
            result['urlhaus'] = {'found': False}

        # New Enrichment Integrations
        
        # DNS Lookup (Domains only)
        if ioc_type == 'domain':
            result['dns'] = self._dns_lookup(value)
        else:
            result['dns'] = {'found': False}

        # RDAP Lookup (Domains and IPs only)
        if ioc_type in ('domain', 'ip'):
            result['rdap'] = self._rdap_lookup(value, ioc_type)
        else:
            result['rdap'] = {'found': False}

        # CVE Lookup (CVEs only)
        if ioc_type == 'cve':
            result['cve'] = self._cve_lookup(value)
        else:
            result['cve'] = {'found': False}

        return result
