import os
from datetime import timedelta

class AppConfig:
    """
    Application configuration settings
    """
    
    # Application Info
    APP_NAME = "Advanced Anti-Phishing Detector"
    APP_VERSION = "1.0.0"
    APP_DESCRIPTION = "Comprehensive real-time anti-phishing detection system"
    
    # Security Settings
    SECRET_KEY = os.getenv("SESSION_SECRET", "default-secret-key-change-in-production")
    
    # API Configuration
    PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY", "")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    URLVOID_API_KEY = os.getenv("URLVOID_API_KEY", "")
    
    # Model Configuration
    MODEL_PATH = "models/trained_models/"
    MODEL_UPDATE_INTERVAL = timedelta(hours=24)  # Update models every 24 hours
    
    # Cache Configuration
    CACHE_DURATION = 3600  # 1 hour in seconds
    MAX_CACHE_SIZE = 1000  # Maximum number of cached analyses
    
    # Analysis Configuration
    REQUEST_TIMEOUT = 10  # seconds
    MAX_REDIRECTS = 10
    USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
    
    # Threat Intelligence Configuration
    THREAT_INTEL_SOURCES = {
        'phishtank': {
            'url': 'https://phishtank.org/api/info',
            'enabled': True,
            'rate_limit': 100  # requests per hour
        },
        'openphish': {
            'url': 'https://openphish.com/feed.txt',
            'enabled': True,
            'rate_limit': 50
        },
        'urlvoid': {
            'url': 'https://api.urlvoid.com/v1',
            'enabled': bool(os.getenv("URLVOID_API_KEY")),
            'rate_limit': 1000
        },
        'virustotal': {
            'url': 'https://www.virustotal.com/vtapi/v2',
            'enabled': bool(os.getenv("VIRUSTOTAL_API_KEY")),
            'rate_limit': 500
        }
    }
    
    # ML Model Configuration
    ML_CONFIG = {
        'models': {
            'random_forest': {
                'enabled': True,
                'weight': 0.3,
                'hyperparameters': {
                    'n_estimators': 100,
                    'max_depth': 20,
                    'min_samples_split': 5,
                    'min_samples_leaf': 2,
                    'random_state': 42
                }
            },
            'xgboost': {
                'enabled': True,
                'weight': 0.4,
                'hyperparameters': {
                    'n_estimators': 100,
                    'max_depth': 6,
                    'learning_rate': 0.1,
                    'subsample': 0.8,
                    'colsample_bytree': 0.8,
                    'random_state': 42
                }
            },
            'neural_network': {
                'enabled': True,
                'weight': 0.3,
                'hyperparameters': {
                    'hidden_layer_sizes': (100, 50),
                    'activation': 'relu',
                    'solver': 'adam',
                    'alpha': 0.001,
                    'batch_size': 'auto',
                    'learning_rate': 'constant',
                    'max_iter': 200,
                    'random_state': 42
                }
            }
        },
        'ensemble': {
            'voting': 'soft',
            'weights': [0.3, 0.4, 0.3]  # RF, XGB, NN
        }
    }
    
    # Feature Extraction Configuration
    FEATURE_CONFIG = {
        'url_features': {
            'max_url_length': 2000,
            'max_domain_length': 253,
            'suspicious_tlds': [
                '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download',
                '.racing', '.party', '.trade', '.accountant', '.science'
            ],
            'short_url_services': [
                'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
                'is.gd', 'buff.ly', 'adf.ly', 'short.link'
            ]
        },
        'content_features': {
            'max_content_size': 1024 * 1024,  # 1MB
            'extract_forms': True,
            'extract_scripts': True,
            'extract_links': True,
            'analyze_meta_tags': True
        }
    }
    
    # Risk Assessment Configuration
    RISK_CONFIG = {
        'thresholds': {
            'low': 0.3,
            'medium': 0.6,
            'high': 0.8
        },
        'weights': {
            'ml_prediction': 0.4,
            'url_analysis': 0.3,
            'security_checks': 0.2,
            'threat_intel': 0.1
        },
        'domain_age_threshold': 30,  # days
        'ssl_expiry_warning': 30     # days
    }
    
    # NLP Configuration
    NLP_CONFIG = {
        'models': {
            'sentiment_analyzer': 'vader',
            'spacy_model': 'en_core_web_sm',
            'language_detection': True
        },
        'features': {
            'extract_entities': True,
            'analyze_sentiment': True,
            'detect_urgency': True,
            'analyze_grammar': True,
            'detect_manipulation': True
        },
        'keywords': {
            'phishing': [
                'urgent', 'immediate', 'action required', 'verify account',
                'suspended', 'limited access', 'click here', 'confirm identity',
                'security alert', 'unusual activity', 'act now', 'expires',
                'winner', 'congratulations', 'prize', 'lottery'
            ],
            'urgency': [
                'urgent', 'immediately', 'asap', 'right now', 'expires today',
                'limited time', 'act fast', 'don\'t delay', 'hurry',
                'time sensitive', 'deadline', 'final notice', 'last chance'
            ],
            'brands': [
                'paypal', 'amazon', 'apple', 'microsoft', 'google',
                'facebook', 'netflix', 'spotify', 'ebay', 'instagram',
                'twitter', 'linkedin', 'dropbox', 'adobe', 'zoom'
            ]
        }
    }
    
    # Logging Configuration
    LOGGING_CONFIG = {
        'level': 'INFO',
        'format': '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        'file': 'logs/anti_phishing.log',
        'max_size': 10 * 1024 * 1024,  # 10MB
        'backup_count': 5
    }
    
    # UI Configuration
    UI_CONFIG = {
        'theme': {
            'primary_color': '#3B82F6',
            'background_color': '#0F172A',
            'secondary_background_color': '#1E293B',
            'text_color': '#F8FAFC'
        },
        'layout': {
            'wide_mode': True,
            'sidebar_expanded': True,
            'hide_menu': False,
            'show_toolbar': True
        },
        'components': {
            'max_upload_size': 200,  # MB
            'chart_height': 400,
            'table_height': 300,
            'auto_refresh_interval': 30  # seconds
        }
    }
    
    # Performance Configuration
    PERFORMANCE_CONFIG = {
        'caching': {
            'enabled': True,
            'ttl': 3600,  # seconds
            'max_entries': 1000
        },
        'async_processing': {
            'enabled': True,
            'max_workers': 4,
            'timeout': 30
        },
        'rate_limiting': {
            'enabled': True,
            'requests_per_minute': 60,
            'burst_limit': 10
        }
    }
    
    # Data Configuration
    DATA_CONFIG = {
        'sample_data': {
            'phishing_samples': 50,
            'legitimate_samples': 50,
            'mixed_samples': 25
        },
        'training_data': {
            'min_samples_per_class': 1000,
            'validation_split': 0.2,
            'test_split': 0.1
        },
        'data_sources': {
            'phishing_datasets': [
                'PhishTank',
                'OpenPhish',
                'URLVoid',
                'Custom Dataset'
            ],
            'legitimate_datasets': [
                'Alexa Top Sites',
                'Majestic Million',
                'Tranco List',
                'Custom Whitelist'
            ]
        }
    }

# Global configuration instance
APP_CONFIG = AppConfig()
