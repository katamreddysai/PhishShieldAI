import numpy as np
import pandas as pd
import re
import tldextract
from urllib.parse import urlparse, parse_qs
import socket
import ssl
import hashlib
from datetime import datetime
import ipaddress

class FeatureExtractor:
    """
    Extract comprehensive features from URLs and content for ML models
    """
    
    def __init__(self):
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download',
            '.racing', '.party', '.trade', '.accountant', '.science'
        ]
        
        self.phishing_keywords = [
            'secure', 'account', 'verify', 'update', 'suspended',
            'login', 'banking', 'paypal', 'amazon', 'microsoft'
        ]
        
        self.short_url_services = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly'
        ]
    
    def extract_url_features(self, url):
        """
        Extract comprehensive features from a URL
        Returns a feature vector suitable for ML models
        """
        features = {}
        
        try:
            # Parse URL components
            parsed_url = urlparse(url)
            extracted = tldextract.extract(url)
            
            # Basic URL features
            features.update(self._extract_basic_features(url, parsed_url, extracted))
            
            # Domain features
            features.update(self._extract_domain_features(extracted))
            
            # Path and query features
            features.update(self._extract_path_query_features(parsed_url))
            
            # Security features
            features.update(self._extract_security_features(url, parsed_url))
            
            # Character-based features
            features.update(self._extract_character_features(url, extracted.domain))
            
            # Lexical features
            features.update(self._extract_lexical_features(url))
            
        except Exception as e:
            # If extraction fails, return default features
            features = self._get_default_features()
        
        return features
    
    def _extract_basic_features(self, url, parsed_url, extracted):
        """Extract basic URL structure features"""
        return {
            'url_length': len(url),
            'domain_length': len(extracted.domain) if extracted.domain else 0,
            'path_length': len(parsed_url.path),
            'query_length': len(parsed_url.query),
            'fragment_length': len(parsed_url.fragment),
            'has_port': 1 if parsed_url.port else 0,
            'is_https': 1 if parsed_url.scheme == 'https' else 0,
            'subdomain_count': len(extracted.subdomain.split('.')) if extracted.subdomain else 0,
            'path_depth': len([p for p in parsed_url.path.split('/') if p]),
            'param_count': len(parse_qs(parsed_url.query))
        }
    
    def _extract_domain_features(self, extracted):
        """Extract domain-specific features"""
        domain = extracted.domain or ''
        suffix = extracted.suffix or ''
        
        return {
            'domain_digit_count': sum(c.isdigit() for c in domain),
            'domain_alpha_count': sum(c.isalpha() for c in domain),
            'domain_special_char_count': sum(not c.isalnum() for c in domain),
            'domain_hyphen_count': domain.count('-'),
            'domain_underscore_count': domain.count('_'),
            'domain_dot_count': domain.count('.'),
            'tld_length': len(suffix),
            'is_suspicious_tld': 1 if f'.{suffix}' in self.suspicious_tlds else 0,
            'is_short_url_service': 1 if f'{extracted.domain}.{suffix}' in self.short_url_services else 0,
            'domain_entropy': self._calculate_entropy(domain),
            'domain_consonant_vowel_ratio': self._calculate_consonant_vowel_ratio(domain)
        }
    
    def _extract_path_query_features(self, parsed_url):
        """Extract path and query parameter features"""
        path = parsed_url.path
        query = parsed_url.query
        
        return {
            'path_digit_count': sum(c.isdigit() for c in path),
            'path_special_char_count': sum(not c.isalnum() and c != '/' for c in path),
            'path_slash_count': path.count('/'),
            'path_has_extension': 1 if '.' in path.split('/')[-1] else 0,
            'query_param_count': len(parse_qs(query)),
            'query_equals_count': query.count('='),
            'query_ampersand_count': query.count('&'),
            'query_suspicious_patterns': self._count_suspicious_query_patterns(query),
            'has_redirect_param': 1 if any(param in query.lower() for param in ['redirect', 'url', 'link', 'goto']) else 0
        }
    
    def _extract_security_features(self, url, parsed_url):
        """Extract security-related features"""
        return {
            'uses_ip_address': self._uses_ip_address(parsed_url.netloc),
            'has_at_symbol': 1 if '@' in url else 0,
            'has_double_slash_in_path': 1 if '//' in parsed_url.path else 0,
            'has_suspicious_keywords': sum(1 for keyword in self.phishing_keywords if keyword in url.lower()),
            'url_entropy': self._calculate_entropy(url),
            'contains_encoded_chars': self._count_encoded_characters(url),
            'suspicious_pattern_count': self._count_suspicious_patterns(url),
            'brand_mention_count': self._count_brand_mentions(url)
        }
    
    def _extract_character_features(self, url, domain):
        """Extract character-level features"""
        return {
            'total_digit_count': sum(c.isdigit() for c in url),
            'total_alpha_count': sum(c.isalpha() for c in url),
            'total_special_char_count': sum(not c.isalnum() for c in url),
            'uppercase_count': sum(c.isupper() for c in url),
            'lowercase_count': sum(c.islower() for c in url),
            'digit_ratio': sum(c.isdigit() for c in url) / max(len(url), 1),
            'special_char_ratio': sum(not c.isalnum() for c in url) / max(len(url), 1),
            'domain_digit_ratio': sum(c.isdigit() for c in domain) / max(len(domain), 1),
            'domain_vowel_count': sum(1 for c in domain.lower() if c in 'aeiou'),
            'domain_consonant_count': sum(1 for c in domain.lower() if c.isalpha() and c not in 'aeiou')
        }
    
    def _extract_lexical_features(self, url):
        """Extract lexical and linguistic features"""
        return {
            'longest_word_length': self._get_longest_word_length(url),
            'avg_word_length': self._get_average_word_length(url),
            'word_count': self._count_words(url),
            'repeated_char_count': self._count_repeated_characters(url),
            'consecutive_consonants': self._count_consecutive_consonants(url),
            'consecutive_vowels': self._count_consecutive_vowels(url),
            'domain_distance_from_alexa': self._calculate_domain_distance_metric(url),
            'tld_country_code': self._is_country_code_tld(url),
            'has_www': 1 if 'www.' in url else 0,
            'has_non_standard_port': self._has_non_standard_port(url)
        }
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text:
            return 0
        
        # Count character frequencies
        char_counts = {}
        for char in text.lower():
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0
        text_length = len(text)
        
        for count in char_counts.values():
            probability = count / text_length
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _calculate_consonant_vowel_ratio(self, text):
        """Calculate ratio of consonants to vowels"""
        vowels = sum(1 for c in text.lower() if c in 'aeiou')
        consonants = sum(1 for c in text.lower() if c.isalpha() and c not in 'aeiou')
        
        if vowels == 0:
            return consonants  # Return consonant count if no vowels
        return consonants / vowels
    
    def _uses_ip_address(self, netloc):
        """Check if URL uses IP address instead of domain name"""
        try:
            # Remove port if present
            host = netloc.split(':')[0]
            ipaddress.ip_address(host)
            return 1
        except ValueError:
            return 0
    
    def _count_encoded_characters(self, url):
        """Count URL-encoded characters"""
        return len(re.findall(r'%[0-9A-Fa-f]{2}', url))
    
    def _count_suspicious_patterns(self, url):
        """Count suspicious patterns in URL"""
        suspicious_patterns = [
            r'secure.*update',
            r'verify.*account',
            r'suspended.*account',
            r'login.*verification',
            r'security.*alert',
            r'click.*here',
            r'urgent.*action'
        ]
        
        count = 0
        for pattern in suspicious_patterns:
            count += len(re.findall(pattern, url, re.IGNORECASE))
        
        return count
    
    def _count_brand_mentions(self, url):
        """Count mentions of popular brands"""
        brands = [
            'paypal', 'amazon', 'google', 'microsoft', 'apple',
            'facebook', 'netflix', 'ebay', 'instagram', 'twitter'
        ]
        
        count = 0
        url_lower = url.lower()
        for brand in brands:
            count += url_lower.count(brand)
        
        return count
    
    def _count_suspicious_query_patterns(self, query):
        """Count suspicious patterns in query parameters"""
        if not query:
            return 0
        
        suspicious_params = ['redirect', 'url', 'link', 'goto', 'next', 'return']
        count = 0
        
        for param in suspicious_params:
            if param in query.lower():
                count += 1
        
        return count
    
    def _get_longest_word_length(self, url):
        """Get length of longest word in URL"""
        # Split by common delimiters
        words = re.split(r'[/\-_\.\?&=]', url)
        words = [word for word in words if word.isalpha()]
        
        return max(len(word) for word in words) if words else 0
    
    def _get_average_word_length(self, url):
        """Get average word length in URL"""
        words = re.split(r'[/\-_\.\?&=]', url)
        words = [word for word in words if word.isalpha()]
        
        if not words:
            return 0
        
        return sum(len(word) for word in words) / len(words)
    
    def _count_words(self, url):
        """Count number of words in URL"""
        words = re.split(r'[/\-_\.\?&=]', url)
        return len([word for word in words if word.isalpha()])
    
    def _count_repeated_characters(self, url):
        """Count repeated consecutive characters"""
        count = 0
        for i in range(len(url) - 1):
            if url[i] == url[i + 1]:
                count += 1
        return count
    
    def _count_consecutive_consonants(self, url):
        """Count maximum consecutive consonants"""
        max_consonants = 0
        current_consonants = 0
        
        for char in url.lower():
            if char.isalpha() and char not in 'aeiou':
                current_consonants += 1
                max_consonants = max(max_consonants, current_consonants)
            else:
                current_consonants = 0
        
        return max_consonants
    
    def _count_consecutive_vowels(self, url):
        """Count maximum consecutive vowels"""
        max_vowels = 0
        current_vowels = 0
        
        for char in url.lower():
            if char in 'aeiou':
                current_vowels += 1
                max_vowels = max(max_vowels, current_vowels)
            else:
                current_vowels = 0
        
        return max_vowels
    
    def _calculate_domain_distance_metric(self, url):
        """Calculate a distance metric from common legitimate domains"""
        # This is a simplified implementation
        # In practice, you'd use edit distance from known good domains
        extracted = tldextract.extract(url)
        domain = extracted.domain or ''
        
        common_domains = ['google', 'amazon', 'microsoft', 'apple', 'facebook']
        
        if not domain:
            return 1.0
        
        min_distance = min(self._levenshtein_distance(domain, common) / max(len(domain), len(common)) 
                          for common in common_domains)
        
        return min_distance
    
    def _levenshtein_distance(self, s1, s2):
        """Calculate Levenshtein distance between two strings"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]
    
    def _is_country_code_tld(self, url):
        """Check if TLD is a country code"""
        extracted = tldextract.extract(url)
        country_codes = [
            'us', 'uk', 'ca', 'au', 'de', 'fr', 'jp', 'cn', 'in', 'br',
            'ru', 'it', 'es', 'nl', 'se', 'no', 'fi', 'dk', 'pl', 'mx'
        ]
        
        return 1 if extracted.suffix in country_codes else 0
    
    def _has_non_standard_port(self, url):
        """Check if URL has non-standard port"""
        parsed = urlparse(url)
        if not parsed.port:
            return 0
        
        standard_ports = {80, 443, 8080, 8443}
        return 0 if parsed.port in standard_ports else 1
    
    def _get_default_features(self):
        """Return default feature values if extraction fails"""
        feature_names = [
            'url_length', 'domain_length', 'path_length', 'query_length',
            'fragment_length', 'has_port', 'is_https', 'subdomain_count',
            'path_depth', 'param_count', 'domain_digit_count', 'domain_alpha_count',
            'domain_special_char_count', 'domain_hyphen_count', 'domain_underscore_count',
            'domain_dot_count', 'tld_length', 'is_suspicious_tld', 'is_short_url_service',
            'domain_entropy', 'domain_consonant_vowel_ratio', 'path_digit_count',
            'path_special_char_count', 'path_slash_count', 'path_has_extension'
        ]
        
        return {feature: 0.0 for feature in feature_names}
    
    def features_to_vector(self, features):
        """Convert feature dictionary to numpy array"""
        # Define feature order for consistent vector creation
        feature_order = [
            'url_length', 'domain_length', 'path_length', 'query_length',
            'fragment_length', 'has_port', 'is_https', 'subdomain_count',
            'path_depth', 'param_count', 'domain_digit_count', 'domain_alpha_count',
            'domain_special_char_count', 'domain_hyphen_count', 'domain_underscore_count',
            'domain_dot_count', 'tld_length', 'is_suspicious_tld', 'is_short_url_service',
            'domain_entropy', 'domain_consonant_vowel_ratio', 'path_digit_count',
            'path_special_char_count', 'path_slash_count', 'path_has_extension'
        ]
        
        return np.array([features.get(feature, 0.0) for feature in feature_order])
    
    def extract_content_features(self, html_content):
        """Extract features from webpage content"""
        if not html_content:
            return {}
        
        features = {
            'content_length': len(html_content),
            'form_count': html_content.lower().count('<form'),
            'input_count': html_content.lower().count('<input'),
            'script_count': html_content.lower().count('<script'),
            'iframe_count': html_content.lower().count('<iframe'),
            'external_link_count': len(re.findall(r'href=["\']https?://[^"\']+', html_content, re.IGNORECASE)),
            'internal_link_count': html_content.lower().count('href="#') + html_content.lower().count("href='#"),
            'image_count': html_content.lower().count('<img'),
            'meta_tag_count': html_content.lower().count('<meta'),
            'title_length': len(re.findall(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE)[0]) 
                           if re.findall(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE) else 0,
            'has_password_field': 1 if 'type="password"' in html_content.lower() or "type='password'" in html_content.lower() else 0,
            'has_hidden_elements': 1 if 'style="display:none"' in html_content.lower() or 'style="visibility:hidden"' in html_content.lower() else 0,
            'suspicious_js_patterns': len(re.findall(r'eval\s*\(|document\.write\s*\(|window\.location\s*=', html_content, re.IGNORECASE))
        }
        
        return features
