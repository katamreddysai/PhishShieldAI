import pandas as pd
import numpy as np
import json
import os
import psycopg2
import psycopg2.extras
from psycopg2 import sql
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
import warnings
warnings.filterwarnings('ignore')

class PostgreSQLDataLoader:
    """
    PostgreSQL data loading and management utilities for the anti-phishing system
    """
    
    def __init__(self):
        self.database_url = os.getenv("DATABASE_URL")
        if not self.database_url:
            raise ValueError("DATABASE_URL environment variable not found")
        self.init_database()
    
    def get_connection(self):
        """Get PostgreSQL connection"""
        return psycopg2.connect(self.database_url)
    
    def init_database(self):
        """Initialize PostgreSQL database for storing analysis results"""
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                # Analysis results table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS analysis_results (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL,
                        domain TEXT,
                        analysis_timestamp TIMESTAMP,
                        threat_score REAL,
                        risk_level TEXT,
                        confidence REAL,
                        is_phishing BOOLEAN,
                        analysis_duration REAL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Training data table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS training_data (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL,
                        label INTEGER, -- 0 for legitimate, 1 for phishing
                        source TEXT,
                        confidence REAL DEFAULT 1.0,
                        verified BOOLEAN DEFAULT FALSE,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Threat intelligence table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS threat_intelligence (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL,
                        domain TEXT,
                        threat_type TEXT,
                        source TEXT,
                        confidence REAL,
                        first_seen TIMESTAMP,
                        last_seen TIMESTAMP,
                        status TEXT DEFAULT 'active',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Model performance table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS model_performance (
                        id SERIAL PRIMARY KEY,
                        model_name TEXT NOT NULL,
                        accuracy REAL,
                        precision_score REAL,
                        recall REAL,
                        f1_score REAL,
                        auc_roc REAL,
                        training_samples INTEGER,
                        evaluation_date TIMESTAMP,
                        hyperparameters TEXT, -- JSON string
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                conn.commit()
    
    def save_analysis_result(self, analysis_result: Dict[str, Any]) -> int:
        """Save analysis result to database"""
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                # Convert ISO timestamp string to datetime object for type safety
                analysis_timestamp = analysis_result.get('analysis_timestamp')
                if isinstance(analysis_timestamp, str):
                    try:
                        analysis_timestamp = datetime.fromisoformat(analysis_timestamp.replace('Z', '+00:00'))
                    except ValueError:
                        analysis_timestamp = datetime.now()
                elif analysis_timestamp is None:
                    analysis_timestamp = datetime.now()
                
                cursor.execute("""
                    INSERT INTO analysis_results 
                    (url, domain, analysis_timestamp, threat_score, risk_level, confidence, 
                     is_phishing, analysis_duration)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    analysis_result.get('url'),
                    analysis_result.get('domain', 'unknown'),  # Ensure domain is never None
                    analysis_timestamp,
                    analysis_result.get('threat_score'),
                    analysis_result.get('risk_level'),
                    analysis_result.get('confidence'),
                    analysis_result.get('threat_score', 0) > 0.5,  # Simple threshold
                    analysis_result.get('analysis_duration_seconds')
                ))
                
                result = cursor.fetchone()
                conn.commit()
                return result[0] if result else 0
    
    def get_recent_analyses(self, limit: int = 100) -> pd.DataFrame:
        """Get recent analysis results"""
        with self.get_connection() as conn:
            query = """
                SELECT * FROM analysis_results 
                ORDER BY created_at DESC 
                LIMIT %s
            """
            return pd.read_sql_query(query, conn, params=[limit])
    
    def get_threat_statistics(self, days: int = 30) -> Dict[str, Any]:
        """Get threat statistics for specified period"""
        with self.get_connection() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cursor:
                
                # Date range
                end_date = datetime.now()
                start_date = end_date - timedelta(days=days)
                
                # Total analyses
                cursor.execute("""
                    SELECT COUNT(*) as count FROM analysis_results 
                    WHERE created_at >= %s AND created_at <= %s
                """, (start_date, end_date))
                total_analyses = cursor.fetchone()['count']
                
                # Risk level distribution
                cursor.execute("""
                    SELECT risk_level, COUNT(*) as count FROM analysis_results 
                    WHERE created_at >= %s AND created_at <= %s
                    GROUP BY risk_level
                """, (start_date, end_date))
                risk_distribution = {row['risk_level']: row['count'] for row in cursor.fetchall()}
                
                # Average threat score
                cursor.execute("""
                    SELECT AVG(threat_score) as avg_score FROM analysis_results 
                    WHERE created_at >= %s AND created_at <= %s
                """, (start_date, end_date))
                avg_threat_score = cursor.fetchone()['avg_score'] or 0.0
                
                # Daily trend
                cursor.execute("""
                    SELECT DATE(created_at) as date, COUNT(*) as count,
                           AVG(threat_score) as avg_score
                    FROM analysis_results 
                    WHERE created_at >= %s AND created_at <= %s
                    GROUP BY DATE(created_at)
                    ORDER BY date
                """, (start_date, end_date))
                daily_trend = [(row['date'], row['count'], row['avg_score']) for row in cursor.fetchall()]
                
                return {
                    'total_analyses': total_analyses,
                    'risk_distribution': risk_distribution,
                    'avg_threat_score': float(avg_threat_score),
                    'daily_trend': daily_trend,
                    'period_days': days
                }
    
    def load_training_data(self, source: Optional[str] = None) -> Tuple[pd.Series, pd.Series]:
        """Load training data for model training"""
        with self.get_connection() as conn:
            query = "SELECT url, label FROM training_data WHERE verified = TRUE"
            params = []
            
            if source:
                query += " AND source = %s"
                params.append(source)
            
            df = pd.read_sql_query(query, conn, params=params)
            
            if df.empty:
                # Return synthetic data for initial training
                return self._generate_synthetic_training_data()
            
            X = df['url']
            y = df['label']
            
            return X, y
    
    def _generate_synthetic_training_data(self) -> Tuple[pd.Series, pd.Series]:
        """Generate synthetic training data for initial model training"""
        # Phishing URLs patterns
        phishing_patterns = [
            "http://secure-{}.{}/login",
            "https://{}-verification.{}/account",
            "http://{}-suspended.{}/verify",
            "https://update-{}.{}/security",
            "http://{}-alert.{}/urgent"
        ]
        
        legitimate_patterns = [
            "https://www.{}.com",
            "https://{}.org/about",
            "https://docs.{}.io/guide",
            "https://blog.{}.net/post",
            "https://api.{}.com/v1"
        ]
        
        suspicious_domains = [
            "suspicious-site.tk", "fake-bank.ml", "phishing-test.ga",
            "malware-domain.cf", "scam-alert.top", "threat-example.click"
        ]
        
        legitimate_domains = [
            "google", "microsoft", "amazon", "github", "stackoverflow",
            "wikipedia", "reddit", "youtube", "twitter", "linkedin"
        ]
        
        # Generate phishing URLs
        phishing_urls = []
        for _ in range(500):
            pattern = np.random.choice(phishing_patterns)
            if "{}" in pattern:
                brand = np.random.choice(["paypal", "amazon", "apple", "microsoft", "google"])
                domain = np.random.choice(suspicious_domains)
                url = pattern.format(brand, domain)
            else:
                url = pattern
            phishing_urls.append(url)
        
        # Generate legitimate URLs
        legitimate_urls = []
        for _ in range(500):
            pattern = np.random.choice(legitimate_patterns)
            domain = np.random.choice(legitimate_domains)
            url = pattern.format(domain)
            legitimate_urls.append(url)
        
        # Combine data
        urls = phishing_urls + legitimate_urls
        labels = [1] * len(phishing_urls) + [0] * len(legitimate_urls)
        
        # Shuffle
        indices = np.random.permutation(len(urls))
        urls = [urls[i] for i in indices]
        labels = [labels[i] for i in indices]
        
        X = pd.Series(urls)
        y = pd.Series(labels)
        
        return X, y
    
    def add_training_sample(self, url: str, label: int, source: str = "manual", 
                          confidence: float = 1.0) -> int:
        """Add a new training sample"""
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                cursor.execute("""
                    INSERT INTO training_data (url, label, source, confidence, verified)
                    VALUES (%s, %s, %s, %s, TRUE)
                    RETURNING id
                """, (url, label, source, confidence))
                
                result = cursor.fetchone()
                conn.commit()
                return result[0] if result else 0
    
    def update_threat_intelligence(self, threats: List[Dict[str, Any]]) -> int:
        """Update threat intelligence database"""
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                added_count = 0
                for threat in threats:
                    # Check if threat already exists
                    cursor.execute("""
                        SELECT id FROM threat_intelligence 
                        WHERE url = %s AND source = %s
                    """, (threat['url'], threat['source']))
                    
                    existing = cursor.fetchone()
                    
                    if existing:
                        # Update existing record
                        cursor.execute("""
                            UPDATE threat_intelligence 
                            SET last_seen = %s, status = %s
                            WHERE id = %s
                        """, (datetime.now(), threat.get('status', 'active'), existing[0]))
                    else:
                        # Insert new record
                        cursor.execute("""
                            INSERT INTO threat_intelligence 
                            (url, domain, threat_type, source, confidence, first_seen, last_seen)
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """, (
                            threat['url'],
                            threat.get('domain'),
                            threat.get('threat_type'),
                            threat['source'],
                            threat.get('confidence', 0.8),
                            datetime.now(),
                            datetime.now()
                        ))
                        added_count += 1
                
                conn.commit()
                return added_count
    
    def get_threat_intelligence(self, url: str) -> List[Dict[str, Any]]:
        """Get threat intelligence for a specific URL"""
        with self.get_connection() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cursor:
                
                cursor.execute("""
                    SELECT * FROM threat_intelligence 
                    WHERE url = %s AND status = 'active'
                    ORDER BY last_seen DESC
                """, (url,))
                
                results = []
                for row in cursor.fetchall():
                    results.append(dict(row))
                
                return results
    
    def save_model_performance(self, model_name: str, metrics: Dict[str, float], 
                             hyperparameters: Optional[Dict[str, Any]] = None) -> int:
        """Save model performance metrics"""
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                cursor.execute("""
                    INSERT INTO model_performance 
                    (model_name, accuracy, precision_score, recall, f1_score, auc_roc,
                     training_samples, evaluation_date, hyperparameters)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    model_name,
                    metrics.get('accuracy'),
                    metrics.get('precision'),
                    metrics.get('recall'),
                    metrics.get('f1_score'),
                    metrics.get('auc_roc'),
                    metrics.get('training_samples'),
                    datetime.now(),
                    json.dumps(hyperparameters) if hyperparameters else '{}'
                ))
                
                result = cursor.fetchone()
                conn.commit()
                return result[0] if result else 0
    
    def get_model_performance_history(self, model_name: Optional[str] = None) -> pd.DataFrame:
        """Get model performance history"""
        with self.get_connection() as conn:
            query = "SELECT * FROM model_performance"
            params = []
            
            if model_name:
                query += " WHERE model_name = %s"
                params.append(model_name)
            
            query += " ORDER BY evaluation_date DESC"
            
            return pd.read_sql_query(query, conn, params=params)
    
    def export_data(self, table_name: str, file_path: str, format: str = 'csv') -> bool:
        """Export data to file"""
        # Allowlist of valid table names to prevent SQL injection
        valid_tables = {
            'analysis_results', 'training_data', 'threat_intelligence', 'model_performance'
        }
        
        if table_name not in valid_tables:
            raise ValueError(f"Invalid table name: {table_name}")
        
        try:
            with self.get_connection() as conn:
                # Use sql.Identifier for safe table name interpolation
                query = sql.SQL("SELECT * FROM {}").format(sql.Identifier(table_name))
                df = pd.read_sql_query(query, conn)
                
                if format.lower() == 'csv':
                    df.to_csv(file_path, index=False)
                elif format.lower() == 'json':
                    df.to_json(file_path, orient='records', indent=2)
                elif format.lower() == 'excel':
                    df.to_excel(file_path, index=False)
                else:
                    raise ValueError(f"Unsupported format: {format}")
            
            return True
        except Exception as e:
            print(f"Error exporting data: {e}")
            return False
    
    def get_data_quality_metrics(self) -> Dict[str, Any]:
        """Calculate data quality metrics"""
        with self.get_connection() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cursor:
                
                # Training data quality
                cursor.execute("SELECT COUNT(*) as count FROM training_data")
                total_training = cursor.fetchone()['count']
                
                cursor.execute("SELECT COUNT(*) as count FROM training_data WHERE verified = TRUE")
                verified_training = cursor.fetchone()['count']
                
                cursor.execute("""
                    SELECT label, COUNT(*) as count FROM training_data 
                    WHERE verified = TRUE 
                    GROUP BY label
                """)
                label_distribution = {row['label']: row['count'] for row in cursor.fetchall()}
                
                # Calculate class balance
                if len(label_distribution) == 2:
                    class_0 = label_distribution.get(0, 0)
                    class_1 = label_distribution.get(1, 0)
                    balance_ratio = min(class_0, class_1) / max(class_0, class_1) if max(class_0, class_1) > 0 else 0
                else:
                    balance_ratio = 0
                
                # Analysis data quality
                cursor.execute("SELECT COUNT(*) as count FROM analysis_results")
                total_analyses = cursor.fetchone()['count']
                
                cursor.execute("""
                    SELECT COUNT(*) as count FROM analysis_results 
                    WHERE confidence >= 0.8
                """)
                high_confidence_analyses = cursor.fetchone()['count']
                
                return {
                    'training_data': {
                        'total_samples': total_training,
                        'verified_samples': verified_training,
                        'verification_rate': verified_training / total_training if total_training > 0 else 0,
                        'class_balance': balance_ratio,
                        'label_distribution': label_distribution
                    },
                    'analysis_data': {
                        'total_analyses': total_analyses,
                        'high_confidence_rate': high_confidence_analyses / total_analyses if total_analyses > 0 else 0
                    }
                }
    
    def cleanup_old_data(self, days_to_keep: int = 90) -> Dict[str, int]:
        """Clean up old data beyond retention period"""
        cutoff_date = datetime.now() - timedelta(days=days_to_keep)
        
        with self.get_connection() as conn:
            with conn.cursor() as cursor:
                
                # Clean old analysis results
                cursor.execute("""
                    DELETE FROM analysis_results 
                    WHERE created_at < %s
                """, (cutoff_date,))
                deleted_analyses = cursor.rowcount
                
                # Clean old threat intelligence (keep active threats)
                cursor.execute("""
                    DELETE FROM threat_intelligence 
                    WHERE last_seen < %s AND status != 'active'
                """, (cutoff_date,))
                deleted_threats = cursor.rowcount
                
                conn.commit()
                
                return {
                    'deleted_analyses': deleted_analyses,
                    'deleted_threats': deleted_threats
                }