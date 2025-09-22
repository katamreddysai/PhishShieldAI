import asyncio
import aiohttp
import numpy as np
import pandas as pd
from datetime import datetime
import logging
import hashlib
import json
from typing import Dict, List, Any, Optional
import warnings
warnings.filterwarnings('ignore')

from .url_analyzer import URLAnalyzer
from .feature_extractor import FeatureExtractor
from .postgresql_data_loader import PostgreSQLDataLoader
from models.ml_models import PhishingMLModels
from models.nlp_analyzer import NLPAnalyzer

class ThreatDetector:
    """
    Comprehensive threat detection system that combines multiple analysis techniques
    """
    
    def __init__(self):
        # Initialize logging first
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
        self.url_analyzer = URLAnalyzer()
        self.feature_extractor = FeatureExtractor()
        self.ml_models = PhishingMLModels()
        self.nlp_analyzer = NLPAnalyzer()
        
        # Initialize PostgreSQL data loader
        try:
            self.data_loader = PostgreSQLDataLoader()
        except Exception as e:
            self.logger.error(f"Failed to initialize database: {e}")
            self.data_loader = None
        
        # Threat intelligence sources
        self.threat_intel_sources = {
            'phishtank': 'https://phishtank.org/api/info',
            'openphish': 'https://openphish.com/feed.txt',
            'urlvoid': 'https://api.urlvoid.com/v1'
        }
        
        # Cache for recent analyses
        self.analysis_cache = {}
        self.cache_duration = 3600  # 1 hour in seconds
        
        # Risk thresholds
        self.risk_thresholds = {
            'low': 0.3,
            'medium': 0.6,
            'high': 0.8
        }
    
    def analyze_url_comprehensive(self, url: str) -> Dict[str, Any]:
        """
        Perform comprehensive URL analysis combining multiple detection methods
        """
        analysis_start_time = datetime.now()
        
        # Check cache first
        url_hash = hashlib.md5(url.encode()).hexdigest()
        if self._is_cached_and_valid(url_hash):
            cached_result = self.analysis_cache[url_hash]
            cached_result['from_cache'] = True
            return cached_result
        
        analysis_result = {
            'url': url,
            'analysis_timestamp': analysis_start_time.isoformat(),
            'threat_score': 0.0,
            'risk_level': 'unknown',
            'confidence': 0.5,
            'risk_indicators': [],
            'analysis_components': {
                'url_analysis': {},
                'ml_predictions': {},
                'feature_analysis': {},
                'threat_intel': {}
            }
        }
        
        try:
            # 1. URL Structure Analysis
            self.logger.info(f"Analyzing URL structure for: {url}")
            url_analysis = self.url_analyzer.analyze_url(url)
            analysis_result['analysis_components']['url_analysis'] = url_analysis
            
            # Extract domain info for display
            if 'domain' in url_analysis:
                analysis_result['domain'] = url_analysis['domain']
                analysis_result['domain_info'] = {
                    'domain': url_analysis.get('domain'),
                    'registrar': url_analysis.get('registrar'),
                    'creation_date': url_analysis.get('creation_date'),
                    'ssl_valid': url_analysis.get('ssl_valid', False),
                    'country': 'Unknown'  # Would be extracted from WHOIS in production
                }
            
            # 2. Feature Extraction for ML
            self.logger.info(f"Extracting features for: {url}")
            url_features = self.feature_extractor.extract_url_features(url)
            analysis_result['analysis_components']['feature_analysis'] = url_features
            analysis_result['url_features'] = {
                'url_length': url_features.get('url_length', 0),
                'subdomain_count': url_features.get('subdomain_count', 0),
                'param_count': url_features.get('param_count', 0),
                'special_char_count': url_features.get('total_special_char_count', 0)
            }
            
            # 3. Machine Learning Predictions
            self.logger.info(f"Running ML predictions for: {url}")
            feature_vector = self.feature_extractor.features_to_vector(url_features)
            ml_predictions = self.ml_models.predict_all_models(feature_vector.reshape(1, -1))
            analysis_result['analysis_components']['ml_predictions'] = ml_predictions
            analysis_result['model_predictions'] = ml_predictions
            
            # 4. Security Checks
            security_checks = self._perform_security_checks(url, url_analysis)
            analysis_result['security_checks'] = security_checks
            
            # 5. Threat Intelligence Check
            threat_intel_result = self._check_threat_intelligence(url)
            analysis_result['analysis_components']['threat_intel'] = threat_intel_result
            
            # 6. Calculate Overall Threat Score
            threat_score = self._calculate_comprehensive_threat_score(
                url_analysis, ml_predictions, security_checks, threat_intel_result
            )
            analysis_result['threat_score'] = threat_score
            
            # 7. Determine Risk Level
            analysis_result['risk_level'] = self._determine_risk_level(threat_score)
            
            # 8. Generate Risk Indicators
            risk_indicators = self._generate_risk_indicators(
                url_analysis, ml_predictions, security_checks, threat_intel_result, threat_score
            )
            analysis_result['risk_indicators'] = risk_indicators
            
            # 9. Calculate Confidence
            analysis_result['confidence'] = self._calculate_analysis_confidence(
                url_analysis, ml_predictions, security_checks
            )
            
            # 10. Extract features for display
            analysis_result['features'] = self._format_features_for_display(url_features)
            
            # Analysis timing
            analysis_duration = (datetime.now() - analysis_start_time).total_seconds()
            analysis_result['analysis_duration_seconds'] = analysis_duration
            
            # Cache the result
            self.analysis_cache[url_hash] = analysis_result.copy()
            
            # Save to database
            if self.data_loader:
                try:
                    db_id = self.data_loader.save_analysis_result(analysis_result)
                    analysis_result['db_id'] = db_id
                except Exception as e:
                    self.logger.error(f"Failed to save analysis result to database: {e}")
            
            self.logger.info(f"Analysis completed for {url} in {analysis_duration:.2f}s - Risk: {analysis_result['risk_level']}")
            
        except Exception as e:
            self.logger.error(f"Error analyzing URL {url}: {str(e)}")
            analysis_result['error'] = str(e)
            analysis_result['threat_score'] = 0.5  # Medium risk on error
            analysis_result['risk_level'] = 'medium'
            analysis_result['risk_indicators'] = ['Analysis error occurred']
        
        return analysis_result
    
    def analyze_url_batch(self, urls: List[str]) -> List[Dict[str, Any]]:
        """
        Analyze multiple URLs in batch
        """
        results = []
        
        self.logger.info(f"Starting batch analysis of {len(urls)} URLs")
        
        for i, url in enumerate(urls):
            try:
                result = self.analyze_url_comprehensive(url)
                result['batch_index'] = i
                results.append(result)
                
                # Log progress
                if (i + 1) % 10 == 0:
                    self.logger.info(f"Batch progress: {i + 1}/{len(urls)} URLs analyzed")
                    
            except Exception as e:
                self.logger.error(f"Error in batch analysis for URL {url}: {str(e)}")
                results.append({
                    'url': url,
                    'batch_index': i,
                    'error': str(e),
                    'threat_score': 0.5,
                    'risk_level': 'medium'
                })
        
        self.logger.info(f"Batch analysis completed: {len(results)} results")
        return results
    
    def _perform_security_checks(self, url: str, url_analysis: Dict[str, Any]) -> Dict[str, bool]:
        """
        Perform various security checks on the URL
        """
        checks = {
            'ssl_valid': url_analysis.get('ssl_valid', False),
            'domain_age_acceptable': True,
            'no_suspicious_patterns': True,
            'legitimate_tld': True,
            'no_ip_address': True,
            'short_url_safe': True
        }
        
        # Domain age check
        domain_age = url_analysis.get('domain_age_days')
        if domain_age is not None and domain_age < 30:
            checks['domain_age_acceptable'] = False
        
        # Suspicious pattern check
        if url_analysis.get('has_suspicious_keywords', False):
            checks['no_suspicious_patterns'] = False
        
        # IP address check
        if url_analysis.get('uses_ip_address', False):
            checks['no_ip_address'] = False
        
        # Short URL check
        if any(service in url.lower() for service in ['bit.ly', 'tinyurl', 'goo.gl', 't.co']):
            checks['short_url_safe'] = False
        
        return checks
    
    def _check_threat_intelligence(self, url: str) -> Dict[str, Any]:
        """
        Check URL against threat intelligence sources
        """
        threat_intel = {
            'is_known_threat': False,
            'threat_sources': [],
            'last_seen': None,
            'threat_categories': []
        }
        
        # In a production environment, this would make actual API calls
        # For this implementation, we'll simulate threat intelligence checks
        
        # Simulate some basic threat detection
        suspicious_domains = [
            'phishing-test.com', 'fake-bank.net', 'malicious-site.org',
            'scam-alert.info', 'threat-example.com'
        ]
        
        domain = url.split('/')[2] if '//' in url else url.split('/')[0]
        
        if any(suspicious in domain.lower() for suspicious in suspicious_domains):
            threat_intel['is_known_threat'] = True
            threat_intel['threat_sources'] = ['simulated_threat_db']
            threat_intel['last_seen'] = datetime.now().isoformat()
            threat_intel['threat_categories'] = ['phishing']
        
        # Check for obvious phishing indicators in URL
        phishing_indicators = ['verify', 'update', 'suspended', 'security-alert']
        if any(indicator in url.lower() for indicator in phishing_indicators):
            threat_intel['threat_categories'].append('social_engineering')
        
        return threat_intel
    
    def _calculate_comprehensive_threat_score(self, url_analysis: Dict, ml_predictions: Dict, 
                                            security_checks: Dict, threat_intel: Dict) -> float:
        """
        Calculate comprehensive threat score combining all analysis results
        """
        score = 0.0
        
        # ML Model predictions (40% weight)
        if ml_predictions:
            avg_ml_score = np.mean(list(ml_predictions.values()))
            score += avg_ml_score * 0.4
        
        # URL Analysis (30% weight)
        url_risk_score = url_analysis.get('risk_score', 0.0)
        score += url_risk_score * 0.3
        
        # Security Checks (20% weight)
        failed_checks = sum(1 for check in security_checks.values() if not check)
        total_checks = len(security_checks)
        security_risk = failed_checks / total_checks if total_checks > 0 else 0
        score += security_risk * 0.2
        
        # Threat Intelligence (10% weight)
        if threat_intel.get('is_known_threat', False):
            score += 0.1
        
        return min(score, 1.0)
    
    def _determine_risk_level(self, threat_score: float) -> str:
        """
        Determine risk level based on threat score
        """
        if threat_score >= self.risk_thresholds['high']:
            return 'high'
        elif threat_score >= self.risk_thresholds['medium']:
            return 'medium'
        else:
            return 'low'
    
    def _generate_risk_indicators(self, url_analysis: Dict, ml_predictions: Dict, 
                                security_checks: Dict, threat_intel: Dict, threat_score: float) -> List[str]:
        """
        Generate human-readable risk indicators
        """
        indicators = []
        
        # High threat score
        if threat_score > 0.8:
            indicators.append("Very high phishing probability detected")
        elif threat_score > 0.6:
            indicators.append("Elevated phishing risk detected")
        
        # URL analysis indicators
        if not security_checks.get('ssl_valid', True):
            indicators.append("Missing or invalid SSL certificate")
        
        if not security_checks.get('domain_age_acceptable', True):
            indicators.append("Recently registered domain (less than 30 days)")
        
        if not security_checks.get('no_suspicious_patterns', True):
            indicators.append("Suspicious keywords detected in URL")
        
        if not security_checks.get('no_ip_address', True):
            indicators.append("Uses IP address instead of domain name")
        
        # ML predictions
        if ml_predictions:
            high_risk_models = [model for model, score in ml_predictions.items() if score > 0.7]
            if high_risk_models:
                indicators.append(f"High risk predicted by {len(high_risk_models)} ML model(s)")
        
        # Threat intelligence
        if threat_intel.get('is_known_threat', False):
            indicators.append("URL found in threat intelligence databases")
        
        # URL structure issues
        if url_analysis.get('redirect_count', 0) > 3:
            indicators.append("Multiple redirects detected")
        
        if url_analysis.get('obfuscation_detected', []):
            indicators.append("URL obfuscation techniques detected")
        
        return indicators[:10]  # Limit to top 10 indicators
    
    def _calculate_analysis_confidence(self, url_analysis: Dict, ml_predictions: Dict, 
                                     security_checks: Dict) -> float:
        """
        Calculate confidence in the analysis results
        """
        confidence_factors = []
        
        # URL analysis confidence
        if url_analysis.get('is_accessible', False):
            confidence_factors.append(0.8)
        else:
            confidence_factors.append(0.4)
        
        # ML predictions confidence
        if ml_predictions:
            # Higher confidence if models agree
            scores = list(ml_predictions.values())
            score_variance = float(np.var(scores)) if len(scores) > 1 else 0.0
            ml_confidence = max(0.3, 1.0 - score_variance)
            confidence_factors.append(ml_confidence)
        
        # Security checks confidence
        successful_checks = sum(1 for check in security_checks.values() if check)
        check_confidence = successful_checks / len(security_checks) if security_checks else 0.5
        confidence_factors.append(check_confidence)
        
        return float(np.mean(confidence_factors)) if confidence_factors else 0.5
    
    def _format_features_for_display(self, features: Dict[str, Any]) -> Dict[str, float]:
        """
        Format features for display in the UI
        """
        display_features = {
            'URL Length': features.get('url_length', 0),
            'Domain Length': features.get('domain_length', 0),
            'Subdomain Count': features.get('subdomain_count', 0),
            'Path Depth': features.get('path_depth', 0),
            'Parameter Count': features.get('param_count', 0),
            'Special Characters': features.get('total_special_char_count', 0),
            'Domain Entropy': round(features.get('domain_entropy', 0), 3),
            'Has HTTPS': features.get('is_https', 0),
            'Has Port': features.get('has_port', 0),
            'Suspicious TLD': features.get('is_suspicious_tld', 0)
        }
        
        return display_features
    
    def _is_cached_and_valid(self, url_hash: str) -> bool:
        """
        Check if analysis result is cached and still valid
        """
        if url_hash not in self.analysis_cache:
            return False
        
        cached_time = datetime.fromisoformat(
            self.analysis_cache[url_hash]['analysis_timestamp']
        )
        
        age_seconds = (datetime.now() - cached_time).total_seconds()
        return age_seconds < self.cache_duration
    
    def get_threat_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about recent threat analysis
        """
        if not self.analysis_cache:
            return {
                'total_analyses': 0,
                'high_risk_count': 0,
                'medium_risk_count': 0,
                'low_risk_count': 0,
                'avg_threat_score': 0.0
            }
        
        analyses = list(self.analysis_cache.values())
        
        stats = {
            'total_analyses': len(analyses),
            'high_risk_count': sum(1 for a in analyses if a.get('risk_level') == 'high'),
            'medium_risk_count': sum(1 for a in analyses if a.get('risk_level') == 'medium'),
            'low_risk_count': sum(1 for a in analyses if a.get('risk_level') == 'low'),
            'avg_threat_score': np.mean([a.get('threat_score', 0) for a in analyses])
        }
        
        return stats
    
    def clear_cache(self):
        """
        Clear the analysis cache
        """
        self.analysis_cache.clear()
        self.logger.info("Analysis cache cleared")
