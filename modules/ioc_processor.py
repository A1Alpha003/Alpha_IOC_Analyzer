"""IOC type detection, normalization, and defang/refang utilities."""

import re
import ipaddress


class IOCProcessor:
    """Detects, validates, and sanitizes/defangs IOC types."""

    # MD5, SHA1, SHA256
    HASH_RE = {
        'md5':    re.compile(r'^[a-fA-F0-9]{32}$'),
        'sha1':   re.compile(r'^[a-fA-F0-9]{40}$'),
        'sha256': re.compile(r'^[a-fA-F0-9]{64}$'),
    }

    URL_RE  = re.compile(
        r'^(https?|ftp)://'
        r'[^\s/$.?#].[^\s]*$', re.IGNORECASE
    )

    DOMAIN_RE = re.compile(
        r'^(?:[a-zA-Z0-9]'
        r'(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
        r'+[a-zA-Z]{2,}$'
    )

    EMAIL_RE = re.compile(
        r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    )

    CVE_RE = re.compile(
        r'^CVE-\d{4}-\d{4,7}$', re.IGNORECASE
    )

    # Patterns for extraction from unstructured text
    EXTRACT_IP_RE     = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    EXTRACT_HASH32_RE = re.compile(r'\b[a-fA-F0-9]{32}\b')
    EXTRACT_HASH40_RE = re.compile(r'\b[a-fA-F0-9]{40}\b')
    EXTRACT_HASH64_RE = re.compile(r'\b[a-fA-F0-9]{64}\b')
    EXTRACT_CVE_RE    = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)
    EXTRACT_EMAIL_RE  = re.compile(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b')
    EXTRACT_URL_RE    = re.compile(r'\bhttps?://[^\s/$.?#].[^\s]*', re.IGNORECASE)

    def detect_type(self, value: str) -> str:
        """Return the IOC type string or 'unknown'."""
        v = value.strip()

        # CVE detection
        if self.CVE_RE.match(v):
            return 'cve'

        # Email first (contains @)
        if self.EMAIL_RE.match(v):
            return 'email'

        # URL (has scheme)
        if self.URL_RE.match(v):
            return 'url'

        # IP address
        try:
            ipaddress.ip_address(v)
            return 'ip'
        except ValueError:
            pass

        # Hash
        for htype, pattern in self.HASH_RE.items():
            if pattern.match(v):
                return f'hash_{htype}'

        # Domain
        if self.DOMAIN_RE.match(v):
            return 'domain'

        return 'unknown'

    def normalize(self, value: str) -> str:
        return value.strip().lower()

    def is_private_ip(self, value: str) -> bool:
        try:
            return ipaddress.ip_address(value).is_private
        except ValueError:
            return False

    def defang(self, text: str) -> str:
        """Defang text containing IOCs to make them unclickable."""
        if not text:
            return ""
        # 1. Defang protocols
        text = re.sub(r'https?://', lambda m: 'hxxps://' if 's' in m.group(0).lower() else 'hxxp://', text, flags=re.IGNORECASE)
        text = re.sub(r'ftp://', 'fxp://', text, flags=re.IGNORECASE)
        
        # 2. Defang emails (@ -> [at])
        text = re.sub(r'([a-zA-Z0-9._%+\-]+)@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})', r'\1[at]\2', text)

        # 3. Defang domains and IPs (dots to [.])
        # We look for dot-separated parts that resemble IPs or domains
        # Let's do it safely: find IP addresses and replace dots
        def defang_ip(match):
            return match.group(0).replace('.', '[.]')
        text = self.EXTRACT_IP_RE.sub(defang_ip, text)

        # Now defang domain names. To prevent defanging random punctuation like sentence ends,
        # we target text matching domain structures specifically
        def defang_domain(match):
            domain = match.group(0)
            # Avoid matching words inside brackets like [at] or [.]
            if '[' in domain or ']' in domain:
                return domain
            return domain.replace('.', '[.]')
        
        # Simple domain defang: replace dot in matching domain strings
        text = re.sub(r'\b([a-zA-Z0-9\-]{2,}\.)+([a-zA-Z]{2,})\b', defang_domain, text)

        return text

    def refang(self, text: str) -> str:
        """Refang text containing defanged IOCs to make them active."""
        if not text:
            return ""
        # 1. Protocols
        text = re.sub(r'hxxps://', 'https://', text, flags=re.IGNORECASE)
        text = re.sub(r'hxxp://', 'http://', text, flags=re.IGNORECASE)
        text = re.sub(r'fxp://', 'ftp://', text, flags=re.IGNORECASE)

        # 2. Email [at] or (at)
        text = re.sub(r'\[at\]', '@', text, flags=re.IGNORECASE)
        text = re.sub(r'\(at\)', '@', text, flags=re.IGNORECASE)

        # 3. Dot sanitizations: [.] or (.) or {.} to .
        text = re.sub(r'\[\.\]', '.', text)
        text = re.sub(r'\(\.\)', '.', text)
        text = re.sub(r'\{\.\}', '.', text)

        return text

    def extract_iocs(self, text: str) -> list:
        """Extract unique refanged IOCs from unstructured text."""
        if not text:
            return []
        
        refanged_text = self.refang(text)
        found = set()

        # Extract IPs
        for ip in self.EXTRACT_IP_RE.findall(refanged_text):
            try:
                # Validate it's a real IP
                ipaddress.ip_address(ip)
                found.add(ip)
            except ValueError:
                pass

        # Extract URLs
        for url in self.EXTRACT_URL_RE.findall(refanged_text):
            found.add(url.strip('.,;()[]{}<>'))

        # Extract Emails
        for email in self.EXTRACT_EMAIL_RE.findall(refanged_text):
            found.add(email)

        # Extract CVEs
        for cve in self.EXTRACT_CVE_RE.findall(refanged_text):
            found.add(cve.upper())

        # Extract Hashes (SHA256, SHA1, MD5)
        # We sort by length descending to check larger hashes first
        for h in self.EXTRACT_HASH64_RE.findall(refanged_text):
            found.add(h.lower())
        for h in self.EXTRACT_HASH40_RE.findall(refanged_text):
            found.add(h.lower())
        for h in self.EXTRACT_HASH32_RE.findall(refanged_text):
            found.add(h.lower())

        # Extract Domains (words with dots, ending with a TLD, that aren't IPs or already extracted in URLs/Emails)
        potential_domains = re.findall(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b', refanged_text)
        for domain in potential_domains:
            # Check it's not an IP
            try:
                ipaddress.ip_address(domain)
            except ValueError:
                found.add(domain.lower())

        # Filter out empty or duplicate entries
        return sorted(list(found))
