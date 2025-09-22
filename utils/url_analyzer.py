import requests
import re
import socket
import ssl
import tldextract
from urllib.parse import urlparse, parse_qs
import base64
import hashlib
from datetime import datetime
import dns.resolver
import whois
import ipaddress
import numpy as np
import warnings
warnings.filterwarnings('ignore')

class URLAnalyzer:
    """
    Comprehensive URL analysis for phishing detection
    """
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 10
        self.suspicious_tlds = self._load_suspicious_tlds()
        self.short_url_services = self._load_short_url_services()
    
    def _load_suspicious_tlds(self):
        """Load list of suspicious TLDs"""
        return [
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download',
            '.racing', '.party', '.trade', '.accountant', '.science',
            '.work', '.bid', '.loan', '.win', '.date', '.faith'
        ]
    
    def _load_short_url_services(self):
        """Load list of URL shortening services"""
        return [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
            'is.gd', 'buff.ly', 'adf.ly', 'short.link', 'rebrand.ly',
            'cutt.ly', 'shorturl.at', 'tiny.cc', 'lnkd.in'
        ]
    
    def analyze_url(self, url):
        """
        Comprehensive URL analysis
        """
        analysis_result = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'is_accessible': False,
            'risk_score': 0.0,
            'risk_factors': []
        }
        
        try:
            # Parse URL
            parsed_url = urlparse(url)
            extracted = tldextract.extract(url)
            
            # Basic URL structure analysis
            url_structure = self._analyze_url_structure(url, parsed_url, extracted)
            analysis_result.update(url_structure)
            
            # Domain analysis
            domain_analysis = self._analyze_domain(extracted.registered_domain)
            analysis_result.update(domain_analysis)
            
            # Try to access URL
            try:
                response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                analysis_result['is_accessible'] = True
                analysis_result['status_code'] = response.status_code
                analysis_result['final_url'] = response.url
                
                # Analyze redirects
                redirect_analysis = self._analyze_redirects(response)
                analysis_result.update(redirect_analysis)
                
                # Content analysis
                if response.status_code == 200:
                    content_analysis = self._analyze_content(response.text, response.headers)
                    analysis_result.update(content_analysis)
                
            except requests.RequestException as e:
                analysis_result['access_error'] = str(e)
            
            # SSL analysis
            ssl_analysis = self._analyze_ssl(extracted.registered_domain)
            analysis_result.update(ssl_analysis)
            
            # Calculate overall risk score
            analysis_result['risk_score'] = self._calculate_risk_score(analysis_result)
            analysis_result['risk_level'] = self._determine_risk_level(analysis_result['risk_score'])
            
        except Exception as e:
            analysis_result['analysis_error'] = str(e)
            analysis_result['risk_score'] = 0.5  # Medium risk if analysis fails
        
        return analysis_result
    
    def quick_analyze(self, url):
        """
        Quick URL analysis without extensive network calls
        """
        try:
            parsed_url = urlparse(url)
            extracted = tldextract.extract(url)
            
            risk_factors = []
            risk_score = 0.0
            
            # Quick structural checks
            if len(url) > 100:
                risk_factors.append("Very long URL")
                risk_score += 0.2
            
            if extracted.suffix in self.suspicious_tlds:
                risk_factors.append(f"Suspicious TLD: {extracted.suffix}")
                risk_score += 0.3
            
            if extracted.domain in self.short_url_services:
                risk_factors.append("URL shortening service")
                risk_score += 0.1
            
            # Check for IP address instead of domain
            try:
                ipaddress.ip_address(parsed_url.netloc.split(':')[0])
                risk_factors.append("Uses IP address instead of domain")
                risk_score += 0.4
            except ValueError:
                pass
            
            # Check for suspicious patterns
            if re.search(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', url):
                risk_factors.append("Contains IP address")
                risk_score += 0.3
            
            suspicious_patterns = [
                r'secure.*update', r'verify.*account', r'suspended.*account',
                r'login.*verification', r'security.*alert'
            ]
            
            for pattern in suspicious_patterns:
                if re.search(pattern, url, re.IGNORECASE):
                    risk_factors.append(f"Suspicious pattern: {pattern}")
                    risk_score += 0.2
            
            return {
                'url': url,
                'risk_score': min(risk_score, 1.0),
                'risk_level': self._determine_risk_level(min(risk_score, 1.0)),
                'risk_factors': risk_factors,
                'domain': extracted.registered_domain
            }
        
        except Exception as e:
            return {
                'url': url,
                'risk_score': 0.5,
                'risk_level': 'medium',
                'risk_factors': [f"Analysis error: {str(e)}"],
                'domain': 'unknown'
            }
    
    def _analyze_url_structure(self, url, parsed_url, extracted):
        """Analyze URL structure for suspicious patterns"""
        analysis = {
            'url_length': len(url),
            'domain': extracted.registered_domain,
            'subdomain': extracted.subdomain,
            'path': parsed_url.path,
            'query_params': parse_qs(parsed_url.query),
            'has_port': bool(parsed_url.port),
            'scheme': parsed_url.scheme
        }
        
        # Count various elements
        analysis['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
        analysis['path_depth'] = len([p for p in parsed_url.path.split('/') if p])
        analysis['param_count'] = len(analysis['query_params'])
        
        # Character analysis
        analysis['special_char_count'] = len(re.findall(r'[^a-zA-Z0-9\-\.]', extracted.domain))
        analysis['digit_count'] = len(re.findall(r'\d', extracted.domain))
        analysis['hyphen_count'] = extracted.domain.count('-')
        
        # Suspicious patterns
        analysis['has_suspicious_keywords'] = any(
            keyword in url.lower() for keyword in [
                'secure', 'account', 'verify', 'update', 'suspended',
                'login', 'banking', 'paypal', 'amazon', 'apple'
            ]
        )
        
        # URL entropy (randomness measure)
        analysis['entropy'] = self._calculate_entropy(extracted.domain)
        
        # Check for obfuscation
        analysis['obfuscation_detected'] = self._detect_obfuscation(url)
        
        return analysis
    
    def _analyze_domain(self, domain):
        """Analyze domain properties"""
        analysis = {
            'domain_length': len(domain) if domain else 0,
            'domain_age_days': None,
            'registrar': None,
            'creation_date': None,
            'expiration_date': None,
            'whois_privacy': False
        }
        
        if not domain:
            return analysis
        
        try:
            # WHOIS lookup
            domain_info = whois.whois(domain)
            
            if domain_info and hasattr(domain_info, 'creation_date') and domain_info.creation_date:
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                if creation_date and hasattr(creation_date, 'strftime'):
                    analysis['creation_date'] = creation_date.strftime('%Y-%m-%d')
                    age = (datetime.now() - creation_date).days
                    analysis['domain_age_days'] = age
            
            if domain_info and hasattr(domain_info, 'registrar'):
                analysis['registrar'] = str(domain_info.registrar) if domain_info.registrar else None
            
            analysis['whois_privacy'] = 'privacy' in str(domain_info).lower() if domain_info else False
            
        except Exception as e:
            analysis['whois_error'] = str(e)
        
        # DNS analysis
        try:
            dns_records = self._get_dns_records(domain)
            analysis['dns_records'] = dns_records
            analysis['has_mx_record'] = 'MX' in dns_records
            analysis['has_spf_record'] = 'TXT' in dns_records
        except Exception as e:
            analysis['dns_error'] = str(e)
        
        return analysis
    
    def _analyze_redirects(self, response):
        """Analyze redirect chain"""
        analysis = {
            'redirect_count': len(response.history),
            'redirect_chain': [r.url for r in response.history],
            'suspicious_redirects': False
        }
        
        # Check for suspicious redirect patterns
        if analysis['redirect_count'] > 3:
            analysis['suspicious_redirects'] = True
        
        # Check for redirects through different domains
        domains = set()
        for redirect in response.history + [response]:
            domain = urlparse(redirect.url).netloc
            domains.add(domain)
        
        analysis['unique_domains_in_chain'] = len(domains)
        if len(domains) > 2:
            analysis['suspicious_redirects'] = True
        
        return analysis
    
    def _analyze_content(self, html_content, headers):
        """Analyze webpage content"""
        analysis = {
            'content_length': len(html_content),
            'has_forms': '<form' in html_content.lower(),
            'external_links_count': 0,
            'suspicious_scripts': False,
            'meta_tags': {}
        }
        
        # Count external links
        link_pattern = r'href=["\']https?://([^/"\'\s]+)'
        external_domains = set(re.findall(link_pattern, html_content, re.IGNORECASE))
        analysis['external_links_count'] = len(external_domains)
        
        # Check for suspicious JavaScript
        suspicious_js_patterns = [
            r'eval\s*\(',
            r'document\.write\s*\(',
            r'window\.location\s*=',
            r'location\.href\s*='
        ]
        
        for pattern in suspicious_js_patterns:
            if re.search(pattern, html_content, re.IGNORECASE):
                analysis['suspicious_scripts'] = True
                break
        
        # Extract meta tags
        meta_pattern = r'<meta\s+([^>]+)>'
        meta_matches = re.findall(meta_pattern, html_content, re.IGNORECASE)
        
        for meta in meta_matches:
            if 'name=' in meta and 'content=' in meta:
                name_match = re.search(r'name=["\']([^"\']+)["\']', meta, re.IGNORECASE)
                content_match = re.search(r'content=["\']([^"\']+)["\']', meta, re.IGNORECASE)
                
                if name_match and content_match:
                    analysis['meta_tags'][name_match.group(1)] = content_match.group(1)
        
        # Check content-security-policy header
        analysis['has_csp'] = 'content-security-policy' in [h.lower() for h in headers.keys()]
        
        return analysis
    
    def _analyze_ssl(self, domain):
        """Analyze SSL certificate"""
        analysis = {
            'ssl_valid': False,
            'ssl_issuer': None,
            'ssl_expiry': None,
            'ssl_self_signed': False
        }
        
        if not domain:
            return analysis
        
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((domain, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    analysis['ssl_valid'] = True
                    analysis['ssl_issuer'] = cert.get('issuer', [{}])[0].get('organizationName')
                    
                    # Parse expiry date
                    not_after = cert.get('notAfter')
                    if not_after:
                        expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        analysis['ssl_expiry'] = expiry_date.strftime('%Y-%m-%d')
                        
                        # Check if certificate is expiring soon
                        days_until_expiry = (expiry_date - datetime.now()).days
                        analysis['ssl_expires_soon'] = days_until_expiry < 30
                    
                    # Check if self-signed
                    issuer = cert.get('issuer', [])
                    subject = cert.get('subject', [])
                    analysis['ssl_self_signed'] = issuer == subject
        
        except Exception as e:
            analysis['ssl_error'] = str(e)
        
        return analysis
    
    def _get_dns_records(self, domain):
        """Get DNS records for domain"""
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS']
        records = {}
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                records[record_type] = [str(answer) for answer in answers]
            except:
                pass
        
        return records
    
    def _calculate_entropy(self, text):
        """Calculate entropy of text"""
        if not text:
            return 0
        
        # Calculate character frequency
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0
        text_length = len(text)
        
        for count in char_counts.values():
            probability = count / text_length
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _detect_obfuscation(self, url):
        """Detect URL obfuscation techniques"""
        obfuscation_patterns = []
        
        # Base64 encoding detection
        base64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
        if re.search(base64_pattern, url):
            obfuscation_patterns.append('base64_encoding')
        
        # Hex encoding detection
        hex_pattern = r'%[0-9A-Fa-f]{2}'
        if len(re.findall(hex_pattern, url)) > 3:
            obfuscation_patterns.append('url_encoding')
        
        # Unicode/Punycode detection
        if 'xn--' in url:
            obfuscation_patterns.append('punycode')
        
        # IP address obfuscation
        ip_obfuscation_patterns = [
            r'0x[0-9A-Fa-f]+',  # Hexadecimal IP
            r'[0-9]+\.[0-9]+',   # Partial IP
            r'[0-9]{8,10}'       # Decimal IP
        ]
        
        for pattern in ip_obfuscation_patterns:
            if re.search(pattern, url):
                obfuscation_patterns.append('ip_obfuscation')
                break
        
        return obfuscation_patterns
    
    def _calculate_risk_score(self, analysis):
        """Calculate overall risk score based on analysis results"""
        score = 0.0
        
        # URL length factor
        url_length = analysis.get('url_length', 0)
        if url_length > 100:
            score += 0.2
        elif url_length > 75:
            score += 0.1
        
        # Domain age factor
        domain_age = analysis.get('domain_age_days', 365)
        if domain_age is not None and domain_age < 30:
            score += 0.3
        elif domain_age is not None and domain_age < 90:
            score += 0.2
        
        # SSL factors
        if not analysis.get('ssl_valid', False):
            score += 0.3
        
        if analysis.get('ssl_self_signed', False):
            score += 0.2
        
        # Suspicious patterns
        if analysis.get('has_suspicious_keywords', False):
            score += 0.25
        
        if analysis.get('obfuscation_detected', []):
            score += 0.3
        
        # Redirect factors
        if analysis.get('redirect_count', 0) > 3:
            score += 0.2
        
        if analysis.get('suspicious_redirects', False):
            score += 0.25
        
        # Domain factors
        if analysis.get('subdomain_count', 0) > 3:
            score += 0.15
        
        # Low entropy (possible DGA)
        entropy = analysis.get('entropy', 3.0)
        if entropy < 2.0:
            score += 0.2
        
        return min(score, 1.0)
    
    def _determine_risk_level(self, risk_score):
        """Determine risk level based on score"""
        if risk_score >= 0.7:
            return 'high'
        elif risk_score >= 0.4:
            return 'medium'
        else:
            return 'low'
