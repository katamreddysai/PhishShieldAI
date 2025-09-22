import nltk
import spacy
from textblob import TextBlob
import re
import numpy as np
from datetime import datetime
import pandas as pd
from urllib.parse import urlparse
import warnings
warnings.filterwarnings('ignore')

# Download required NLTK data
try:
    nltk.data.find('tokenizers/punkt')
    nltk.data.find('corpora/vader_lexicon')
    nltk.data.find('corpora/stopwords')
except LookupError:
    try:
        nltk.download('punkt', quiet=True)
        nltk.download('vader_lexicon', quiet=True)
        nltk.download('stopwords', quiet=True)
    except:
        pass  # Continue without NLTK if download fails

from nltk.sentiment import SentimentIntensityAnalyzer
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

class NLPAnalyzer:
    """
    Advanced NLP analyzer for email and message content phishing detection
    """
    
    def __init__(self):
        self.sentiment_analyzer = self._init_sentiment_analyzer()
        self.nlp = self._init_spacy()
        self.phishing_keywords = self._load_phishing_keywords()
        self.urgency_keywords = self._load_urgency_keywords()
        self.brand_keywords = self._load_brand_keywords()
    
    def _init_sentiment_analyzer(self):
        """Initialize sentiment analyzer"""
        try:
            return SentimentIntensityAnalyzer()
        except:
            return None
    
    def _init_spacy(self):
        """Initialize spaCy NLP model"""
        try:
            return spacy.load("en_core_web_sm")
        except:
            # If spaCy model not available, return None
            return None
    
    def _load_phishing_keywords(self):
        """Load phishing-related keywords"""
        return [
            'urgent', 'immediate', 'action required', 'verify account',
            'suspended', 'limited access', 'click here', 'confirm identity',
            'security alert', 'unusual activity', 'act now', 'expires',
            'winner', 'congratulations', 'prize', 'lottery',
            'free money', 'refund', 'tax refund', 'inheritance',
            'prince', 'million dollars', 'transfer funds',
            'update payment', 'billing problem', 'account locked',
            'validate', 'authenticate', 'reactivate', 'restore access'
        ]
    
    def _load_urgency_keywords(self):
        """Load urgency-related keywords"""
        return [
            'urgent', 'immediately', 'asap', 'right now', 'expires today',
            'limited time', 'act fast', 'don\'t delay', 'hurry',
            'time sensitive', 'deadline', 'final notice', 'last chance',
            'expires soon', 'within 24 hours', 'emergency', 'critical'
        ]
    
    def _load_brand_keywords(self):
        """Load legitimate brand keywords often impersonated"""
        return [
            'paypal', 'amazon', 'apple', 'microsoft', 'google',
            'facebook', 'netflix', 'spotify', 'ebay', 'instagram',
            'twitter', 'linkedin', 'dropbox', 'adobe', 'zoom',
            'bank of america', 'chase', 'wells fargo', 'citibank',
            'irs', 'dhl', 'fedex', 'ups', 'usps'
        ]
    
    def analyze_email_content(self, content, headers=None, analyze_sentiment=True, 
                            analyze_entities=True, analyze_urgency=True):
        """
        Comprehensive email content analysis
        """
        results = {
            'phishing_score': 0.0,
            'risk_indicators': [],
            'confidence': 0.5
        }
        
        # Clean and preprocess content
        cleaned_content = self._preprocess_text(content)
        
        # Sentiment analysis
        if analyze_sentiment:
            sentiment_results = self._analyze_sentiment(cleaned_content)
            results['sentiment'] = sentiment_results
            results['emotional_indicators'] = self._detect_emotional_manipulation(cleaned_content)
        
        # Named Entity Recognition
        if analyze_entities:
            entities = self._extract_entities(cleaned_content)
            results['entities'] = entities
        
        # Urgency detection
        if analyze_urgency:
            urgency_score = self._detect_urgency(cleaned_content)
            results['urgency_score'] = urgency_score
        
        # Phishing keyword detection
        phishing_indicators = self._detect_phishing_keywords(cleaned_content)
        results['phishing_keywords'] = phishing_indicators
        
        # Brand impersonation detection
        brand_mentions = self._detect_brand_impersonation(cleaned_content)
        results['brand_mentions'] = brand_mentions
        
        # Extract and analyze links
        links = self._extract_links(content)
        results['extracted_links'] = links
        
        # Grammar and spelling analysis
        grammar_score = self._analyze_grammar_spelling(cleaned_content)
        results['grammar_score'] = grammar_score
        
        # Calculate overall phishing score
        results['phishing_score'] = self._calculate_phishing_score(results)
        
        # Generate threat indicators
        results['threat_indicators'] = self._generate_threat_indicators(results)
        
        # Calculate confidence
        results['confidence'] = self._calculate_confidence(results)
        
        return results
    
    def _preprocess_text(self, text):
        """Clean and preprocess text"""
        # Remove HTML tags
        text = re.sub(r'<[^>]+>', '', text)
        
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text)
        
        # Convert to lowercase for analysis
        text = text.lower().strip()
        
        return text
    
    def _analyze_sentiment(self, text):
        """Analyze sentiment of the text"""
        sentiment_results = {}
        
        try:
            # TextBlob sentiment
            blob = TextBlob(text)
            sentiment_results['polarity'] = float(blob.sentiment.polarity)
            sentiment_results['subjectivity'] = float(blob.sentiment.subjectivity)
            
            # VADER sentiment (if available)
            if self.sentiment_analyzer:
                vader_scores = self.sentiment_analyzer.polarity_scores(text)
                sentiment_results.update(vader_scores)
            else:
                # Fallback sentiment scores
                polarity = float(blob.sentiment.polarity)
                sentiment_results.update({
                    'neg': abs(min(polarity, 0)),
                    'neu': 1 - abs(polarity),
                    'pos': max(polarity, 0),
                    'compound': polarity
                })
        except Exception as e:
            # Fallback to neutral sentiment
            sentiment_results = {
                'polarity': 0.0,
                'subjectivity': 0.0,
                'neg': 0.0,
                'neu': 1.0,
                'pos': 0.0,
                'compound': 0.0
            }
        
        return sentiment_results
    
    def _extract_entities(self, text):
        """Extract named entities from text"""
        entities = []
        
        if self.nlp:
            doc = self.nlp(text)
            for ent in doc.ents:
                try:
                    description = ent.label_
                    if hasattr(spacy, 'explain'):
                        description = spacy.explain(ent.label_) or ent.label_
                except:
                    description = ent.label_
                
                entities.append({
                    'text': ent.text,
                    'label': ent.label_,
                    'description': description
                })
        else:
            # Fallback: simple pattern matching for common entities
            # Email addresses
            emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text)
            for email in emails:
                entities.append({
                    'text': email,
                    'label': 'EMAIL',
                    'description': 'Email address'
                })
            
            # Phone numbers
            phones = re.findall(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', text)
            for phone in phones:
                entities.append({
                    'text': phone,
                    'label': 'PHONE',
                    'description': 'Phone number'
                })
        
        return entities
    
    def _detect_urgency(self, text):
        """Detect urgency indicators in text"""
        urgency_count = 0
        total_words = len(text.split())
        
        for keyword in self.urgency_keywords:
            if keyword in text:
                urgency_count += text.count(keyword)
        
        # Detect time-related urgency patterns
        time_patterns = [
            r'\d+\s*(hour|minute|day)s?\s*remaining',
            r'expires?\s*(today|tomorrow|soon)',
            r'deadline\s*(is|in)',
            r'final\s*(notice|warning|reminder)'
        ]
        
        for pattern in time_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            urgency_count += len(matches)
        
        # Calculate urgency score (normalized)
        urgency_score = min(urgency_count / max(total_words, 1) * 100, 1.0)
        
        return urgency_score
    
    def _detect_phishing_keywords(self, text):
        """Detect phishing-related keywords"""
        found_keywords = []
        
        for keyword in self.phishing_keywords:
            if keyword in text:
                count = text.count(keyword)
                found_keywords.append({
                    'keyword': keyword,
                    'count': count,
                    'risk_level': 'high' if count > 2 else 'medium'
                })
        
        return found_keywords
    
    def _detect_brand_impersonation(self, text):
        """Detect potential brand impersonation"""
        brand_mentions = []
        
        for brand in self.brand_keywords:
            if brand in text:
                # Check for suspicious patterns around brand mentions
                brand_pattern = rf'\b{re.escape(brand)}\b'
                matches = re.finditer(brand_pattern, text, re.IGNORECASE)
                
                for match in matches:
                    start = max(0, match.start() - 50)
                    end = min(len(text), match.end() + 50)
                    context = text[start:end]
                    
                    # Simple heuristic for suspicious context
                    suspicious_indicators = [
                        'verify', 'suspended', 'locked', 'confirm',
                        'urgent', 'immediate', 'click here'
                    ]
                    
                    suspicion_score = sum(1 for indicator in suspicious_indicators if indicator in context)
                    
                    brand_mentions.append({
                        'brand': brand,
                        'context': context,
                        'suspicion_score': suspicion_score,
                        'risk_level': 'high' if suspicion_score >= 3 else 'medium' if suspicion_score >= 1 else 'low'
                    })
        
        return brand_mentions
    
    def _extract_links(self, text):
        """Extract URLs from text"""
        # URL pattern
        url_pattern = r'https?://(?:[-\w.])+(?:\:[0-9]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:\#(?:[\w.])*)?)?'
        urls = re.findall(url_pattern, text, re.IGNORECASE)
        
        # Also look for domain patterns without protocol
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, text)
        
        # Filter out common words that might match domain pattern
        common_words = {'example.com', 'test.com', 'localhost'}
        domains = [d for d in domains if d.lower() not in common_words and '.' in d]
        
        return list(set(urls + domains))
    
    def _analyze_grammar_spelling(self, text):
        """Analyze grammar and spelling quality"""
        blob = TextBlob(text)
        
        # Count potential spelling errors
        words = blob.words
        misspelled_count = 0
        
        for word in words:
            # Simple heuristic: very short or very long words might be suspicious
            if len(word) < 2 or len(word) > 20:
                continue
            
            # Check if word looks like it might be misspelled (very basic check)
            if not word.isalpha():
                continue
            
            # This is a simplified approach - in practice, you'd use a proper spell checker
            try:
                corrected = str(word.correct())
                if corrected != str(word) and len(corrected) > 2:
                    misspelled_count += 1
            except:
                pass
        
        # Calculate grammar score (higher is better)
        total_words = len([w for w in words if w.isalpha()])
        if total_words == 0:
            return 0.5
        
        grammar_score = max(0, 1 - (misspelled_count / total_words))
        
        return grammar_score
    
    def _detect_emotional_manipulation(self, text):
        """Detect emotional manipulation tactics"""
        manipulation_indicators = []
        
        # Fear-based appeals
        fear_keywords = ['danger', 'risk', 'threat', 'lose', 'stolen', 'hacked', 'compromised']
        fear_count = sum(1 for keyword in fear_keywords if keyword in text)
        if fear_count > 0:
            manipulation_indicators.append(f"Fear-based appeals detected ({fear_count} instances)")
        
        # Greed appeals
        greed_keywords = ['money', 'cash', 'prize', 'winner', 'free', 'reward', 'bonus']
        greed_count = sum(1 for keyword in greed_keywords if keyword in text)
        if greed_count > 2:
            manipulation_indicators.append(f"Greed appeals detected ({greed_count} instances)")
        
        # Authority impersonation
        authority_keywords = ['government', 'irs', 'fbi', 'police', 'court', 'legal', 'official']
        authority_count = sum(1 for keyword in authority_keywords if keyword in text)
        if authority_count > 0:
            manipulation_indicators.append(f"Authority impersonation detected ({authority_count} instances)")
        
        # Social proof manipulation
        social_keywords = ['everyone', 'thousands', 'popular', 'trending', 'exclusive']
        social_count = sum(1 for keyword in social_keywords if keyword in text)
        if social_count > 1:
            manipulation_indicators.append(f"Social proof manipulation detected ({social_count} instances)")
        
        return manipulation_indicators
    
    def _calculate_phishing_score(self, analysis_results):
        """Calculate overall phishing score based on analysis results"""
        score = 0.0
        
        # Sentiment factors
        sentiment = analysis_results.get('sentiment', {})
        if sentiment.get('neg', 0) > 0.3:  # High negative sentiment
            score += 0.2
        
        # Urgency factor
        urgency_score = analysis_results.get('urgency_score', 0)
        score += urgency_score * 0.3
        
        # Phishing keywords factor
        phishing_keywords = analysis_results.get('phishing_keywords', [])
        keyword_score = min(len(phishing_keywords) * 0.15, 0.4)
        score += keyword_score
        
        # Brand mentions factor
        brand_mentions = analysis_results.get('brand_mentions', [])
        high_risk_brands = [b for b in brand_mentions if b.get('risk_level') == 'high']
        score += min(len(high_risk_brands) * 0.2, 0.3)
        
        # Grammar score factor (poor grammar increases phishing score)
        grammar_score = analysis_results.get('grammar_score', 0.5)
        if grammar_score < 0.7:
            score += (0.7 - grammar_score) * 0.4
        
        # Emotional manipulation factor
        emotional_indicators = analysis_results.get('emotional_indicators', [])
        score += min(len(emotional_indicators) * 0.1, 0.2)
        
        return min(score, 1.0)  # Cap at 1.0
    
    def _generate_threat_indicators(self, analysis_results):
        """Generate threat indicators based on analysis"""
        indicators = []
        
        phishing_score = analysis_results.get('phishing_score', 0)
        
        # High phishing score
        if phishing_score > 0.7:
            indicators.append({
                'type': 'High Phishing Risk',
                'description': 'Content shows strong indicators of phishing attempt',
                'severity': 'high'
            })
        
        # Urgency detection
        urgency_score = analysis_results.get('urgency_score', 0)
        if urgency_score > 0.5:
            indicators.append({
                'type': 'Urgency Tactics',
                'description': 'Content uses urgent language to pressure quick action',
                'severity': 'medium'
            })
        
        # Brand impersonation
        brand_mentions = analysis_results.get('brand_mentions', [])
        high_risk_brands = [b for b in brand_mentions if b.get('risk_level') == 'high']
        if high_risk_brands:
            indicators.append({
                'type': 'Brand Impersonation',
                'description': f'Potential impersonation of {len(high_risk_brands)} brand(s)',
                'severity': 'high'
            })
        
        # Emotional manipulation
        emotional_indicators = analysis_results.get('emotional_indicators', [])
        if emotional_indicators:
            indicators.append({
                'type': 'Emotional Manipulation',
                'description': 'Content uses emotional manipulation tactics',
                'severity': 'medium'
            })
        
        # Poor grammar
        grammar_score = analysis_results.get('grammar_score', 0.5)
        if grammar_score < 0.5:
            indicators.append({
                'type': 'Poor Grammar/Spelling',
                'description': 'Content contains numerous grammar or spelling errors',
                'severity': 'low'
            })
        
        return indicators
    
    def _calculate_confidence(self, analysis_results):
        """Calculate confidence in the analysis"""
        confidence_factors = []
        
        # Sentiment analysis confidence
        sentiment = analysis_results.get('sentiment', {})
        if 'compound' in sentiment:
            confidence_factors.append(min(abs(sentiment['compound']) + 0.3, 1.0))
        
        # Keyword detection confidence
        phishing_keywords = analysis_results.get('phishing_keywords', [])
        if phishing_keywords:
            confidence_factors.append(min(len(phishing_keywords) * 0.2 + 0.5, 1.0))
        
        # Brand mention confidence
        brand_mentions = analysis_results.get('brand_mentions', [])
        if brand_mentions:
            confidence_factors.append(0.8)
        
        # Entity extraction confidence
        entities = analysis_results.get('entities', [])
        if entities:
            confidence_factors.append(0.7)
        
        # Default confidence if no factors
        if not confidence_factors:
            return 0.5
        
        return np.mean(confidence_factors)
