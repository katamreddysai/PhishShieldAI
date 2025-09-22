import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import json
from typing import Dict, List, Any

class SampleDataLoader:
    """
    Sample data loader for demo purposes and testing
    """
    
    def __init__(self):
        self.phishing_urls = self._generate_phishing_urls()
        self.legitimate_urls = self._generate_legitimate_urls()
        self.threat_locations = self._generate_threat_locations()
        
    def _generate_phishing_urls(self) -> List[Dict[str, Any]]:
        """Generate sample phishing URLs for testing"""
        return [
            {
                'url': 'http://secure-paypal-verification.suspicious-domain.tk/login',
                'domain': 'suspicious-domain.tk',
                'type': 'Brand Impersonation',
                'risk_score': 0.89,
                'description': 'PayPal phishing attempt'
            },
            {
                'url': 'https://amazon-account-suspended.malware-site.ml/verify',
                'domain': 'malware-site.ml',
                'type': 'Account Suspension Scam',
                'risk_score': 0.92,
                'description': 'Amazon account suspension phishing'
            },
            {
                'url': 'http://192.168.1.100/microsoft-login/update.php',
                'domain': '192.168.1.100',
                'type': 'IP-based Phishing',
                'risk_score': 0.85,
                'description': 'Microsoft login phishing using IP'
            },
            {
                'url': 'https://bit.ly/3x9mPqR',
                'domain': 'bit.ly',
                'type': 'URL Shortener',
                'risk_score': 0.45,
                'description': 'Shortened URL with unknown destination'
            },
            {
                'url': 'http://apple-security-alert.phishing-test.com/urgent',
                'domain': 'phishing-test.com',
                'type': 'Security Alert Scam',
                'risk_score': 0.88,
                'description': 'Fake Apple security alert'
            },
            {
                'url': 'https://google-verification-required.fake-site.cf/login',
                'domain': 'fake-site.cf',
                'type': 'Verification Scam',
                'risk_score': 0.91,
                'description': 'Google verification phishing'
            },
            {
                'url': 'http://urgent-bank-update.suspicious.ga/account',
                'domain': 'suspicious.ga',
                'type': 'Banking Fraud',
                'risk_score': 0.94,
                'description': 'Banking credentials phishing'
            },
            {
                'url': 'https://netflix-subscription-expired.scam.top/renew',
                'domain': 'scam.top',
                'type': 'Subscription Scam',
                'risk_score': 0.87,
                'description': 'Netflix subscription renewal scam'
            }
        ]
    
    def _generate_legitimate_urls(self) -> List[Dict[str, Any]]:
        """Generate sample legitimate URLs for testing"""
        return [
            {
                'url': 'https://www.google.com',
                'domain': 'google.com',
                'type': 'Search Engine',
                'risk_score': 0.02,
                'description': 'Google search engine'
            },
            {
                'url': 'https://github.com/microsoft/vscode',
                'domain': 'github.com',
                'type': 'Code Repository',
                'risk_score': 0.05,
                'description': 'VS Code GitHub repository'
            },
            {
                'url': 'https://stackoverflow.com/questions/tagged/python',
                'domain': 'stackoverflow.com',
                'type': 'Q&A Platform',
                'risk_score': 0.03,
                'description': 'Stack Overflow Python questions'
            },
            {
                'url': 'https://www.amazon.com/dp/B08N5WRWNW',
                'domain': 'amazon.com',
                'type': 'E-commerce',
                'risk_score': 0.04,
                'description': 'Amazon product page'
            },
            {
                'url': 'https://docs.python.org/3/library/urllib.html',
                'domain': 'python.org',
                'type': 'Documentation',
                'risk_score': 0.01,
                'description': 'Python documentation'
            },
            {
                'url': 'https://www.wikipedia.org/wiki/Machine_learning',
                'domain': 'wikipedia.org',
                'type': 'Encyclopedia',
                'risk_score': 0.02,
                'description': 'Wikipedia article on ML'
            },
            {
                'url': 'https://www.bbc.com/news/technology',
                'domain': 'bbc.com',
                'type': 'News',
                'risk_score': 0.03,
                'description': 'BBC Technology news'
            },
            {
                'url': 'https://streamlit.io/docs',
                'domain': 'streamlit.io',
                'type': 'Documentation',
                'risk_score': 0.02,
                'description': 'Streamlit documentation'
            }
        ]
    
    def _generate_threat_locations(self) -> List[Dict[str, Any]]:
        """Generate geographic threat data"""
        locations = [
            {'country': 'United States', 'latitude': 39.8283, 'longitude': -98.5795, 'threat_count': 45, 'threat_level': 'medium'},
            {'country': 'Russia', 'latitude': 61.5240, 'longitude': 105.3188, 'threat_count': 78, 'threat_level': 'high'},
            {'country': 'China', 'latitude': 35.8617, 'longitude': 104.1954, 'threat_count': 65, 'threat_level': 'high'},
            {'country': 'Brazil', 'latitude': -14.2350, 'longitude': -51.9253, 'threat_count': 32, 'threat_level': 'medium'},
            {'country': 'India', 'latitude': 20.5937, 'longitude': 78.9629, 'threat_count': 41, 'threat_level': 'medium'},
            {'country': 'Nigeria', 'latitude': 9.0820, 'longitude': 8.6753, 'threat_count': 89, 'threat_level': 'high'},
            {'country': 'Romania', 'latitude': 45.9432, 'longitude': 24.9668, 'threat_count': 56, 'threat_level': 'high'},
            {'country': 'Ukraine', 'latitude': 48.3794, 'longitude': 31.1656, 'threat_count': 67, 'threat_level': 'high'},
            {'country': 'Germany', 'latitude': 51.1657, 'longitude': 10.4515, 'threat_count': 23, 'threat_level': 'low'},
            {'country': 'United Kingdom', 'latitude': 55.3781, 'longitude': -3.4360, 'threat_count': 18, 'threat_level': 'low'}
        ]
        return locations
    
    def get_demo_urls(self) -> Dict[str, List[Dict[str, Any]]]:
        """Get demo URLs for testing"""
        return {
            'phishing': self.phishing_urls[:5],
            'legitimate': self.legitimate_urls[:5],
            'mixed': self.phishing_urls[5:] + self.legitimate_urls[5:]
        }
    
    def get_threat_geographic_data(self) -> pd.DataFrame:
        """Get geographic threat distribution data"""
        return pd.DataFrame(self.threat_locations)
    
    def get_live_threat_feed(self) -> List[Dict[str, Any]]:
        """Get simulated live threat feed"""
        threat_types = [
            'Phishing', 'Malware', 'Ransomware', 'Credential Theft', 
            'Social Engineering', 'Brand Impersonation', 'Tech Support Scam'
        ]
        
        locations = ['United States', 'Russia', 'China', 'Brazil', 'Nigeria', 'Germany', 'India']
        risk_levels = ['high', 'medium', 'low']
        
        threats = []
        for i in range(20):
            threat = {
                'id': f'threat_{i+1}',
                'type': random.choice(threat_types),
                'location': random.choice(locations),
                'level': random.choice(risk_levels),
                'timestamp': (datetime.now() - timedelta(minutes=random.randint(1, 60))).strftime('%H:%M:%S'),
                'source': random.choice(['PhishTank', 'URLVoid', 'VirusTotal', 'Internal'])
            }
            threats.append(threat)
        
        return sorted(threats, key=lambda x: x['timestamp'], reverse=True)
    
    def get_attack_type_distribution(self) -> pd.DataFrame:
        """Get attack type distribution data"""
        attack_data = [
            {'attack_type': 'Phishing', 'count': 342},
            {'attack_type': 'Malware', 'count': 158},
            {'attack_type': 'Ransomware', 'count': 89},
            {'attack_type': 'Credential Theft', 'count': 234},
            {'attack_type': 'Social Engineering', 'count': 167},
            {'attack_type': 'Brand Impersonation', 'count': 198},
            {'attack_type': 'Tech Support Scam', 'count': 76}
        ]
        return pd.DataFrame(attack_data)
    
    def get_attack_severity_timeline(self) -> pd.DataFrame:
        """Get attack severity timeline data"""
        dates = pd.date_range(start='2024-01-01', end='2024-01-30', freq='D')
        severities = ['low', 'medium', 'high']
        
        timeline_data = []
        for date in dates:
            for severity in severities:
                count = random.randint(5, 50) if severity == 'medium' else random.randint(1, 25)
                timeline_data.append({
                    'date': date,
                    'severity': severity,
                    'count': count
                })
        
        return pd.DataFrame(timeline_data)
    
    def get_temporal_analysis(self) -> Dict[str, pd.DataFrame]:
        """Get temporal analysis data"""
        # Hourly distribution
        hourly_data = []
        for hour in range(24):
            # More threats during business hours
            if 9 <= hour <= 17:
                count = random.randint(15, 35)
            else:
                count = random.randint(5, 20)
            
            hourly_data.append({'hour': hour, 'threat_count': count})
        
        # Weekly distribution  
        days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
        weekly_data = []
        for day in days:
            # More threats on weekdays
            if day in ['Saturday', 'Sunday']:
                count = random.randint(50, 80)
            else:
                count = random.randint(80, 150)
            
            weekly_data.append({'day': day, 'threat_count': count})
        
        return {
            'hourly': pd.DataFrame(hourly_data),
            'weekly': pd.DataFrame(weekly_data)
        }
    
    def get_model_performance_data(self) -> Dict[str, Any]:
        """Get model performance data"""
        models = ['Random Forest', 'XGBoost', 'Neural Network', 'Ensemble']
        
        # Model comparison data
        model_comparison = []
        for model in models:
            accuracy = random.uniform(0.85, 0.95)
            model_comparison.append({'model': model, 'accuracy': accuracy})
        
        # ROC curve data
        roc_curves = {}
        for model in models:
            # Generate synthetic ROC curve data
            fpr = np.linspace(0, 1, 100)
            tpr = np.power(fpr, random.uniform(0.3, 0.7))  # Realistic ROC curve shape
            auc = np.trapz(tpr, fpr)
            
            roc_curves[model] = {
                'fpr': fpr.tolist(),
                'tpr': tpr.tolist(),
                'auc': auc
            }
        
        return {
            'model_comparison': pd.DataFrame(model_comparison),
            'roc_curves': roc_curves
        }
    
    def get_training_data_status(self) -> Dict[str, int]:
        """Get training data status"""
        return {
            'total_samples': 15000,
            'phishing_samples': 7500,
            'legitimate_samples': 7500,
            'labeled_samples': 14800,
            'unlabeled_samples': 200
        }
    
    def get_current_threats(self) -> List[Dict[str, Any]]:
        """Get current threats for threat intelligence feed"""
        current_threats = []
        
        for i, phishing_url in enumerate(self.phishing_urls):
            threat = {
                'id': f'current_threat_{i+1}',
                'url': phishing_url['url'],
                'type': phishing_url['type'],
                'risk_level': 'high' if phishing_url['risk_score'] > 0.8 else 'medium',
                'source': random.choice(['PhishTank', 'URLVoid', 'VirusTotal']),
                'timestamp': (datetime.now() - timedelta(minutes=random.randint(1, 120))).strftime('%H:%M'),
                'description': phishing_url['description']
            }
            current_threats.append(threat)
        
        return current_threats
    
    def get_unlabeled_data(self) -> List[Dict[str, Any]]:
        """Get unlabeled data for manual labeling"""
        unlabeled_samples = [
            {
                'id': 'sample_1',
                'content': 'http://secure-login-verification.suspicious-domain.com/account/verify',
                'type': 'url'
            },
            {
                'id': 'sample_2', 
                'content': 'Your account has been temporarily suspended. Click here to reactivate immediately.',
                'type': 'email_content'
            },
            {
                'id': 'sample_3',
                'content': 'https://update-payment-info.amazon-security.net/billing',
                'type': 'url'
            },
            {
                'id': 'sample_4',
                'content': 'Congratulations! You have won $1,000,000 in our lottery. Claim your prize now!',
                'type': 'email_content'
            }
        ]
        
        return unlabeled_samples
    
    def get_data_quality_metrics(self) -> Dict[str, Any]:
        """Get data quality metrics"""
        return {
            'completeness': 0.987,  # 98.7% complete
            'balance': 0.98,        # Well balanced classes
            'confidence': 0.943,    # 94.3% labeling confidence
            'issues': [
                'Missing labels for 200 samples',
                'Potential duplicate URLs detected: 15',
                'Low confidence labels: 45'
            ]
        }
