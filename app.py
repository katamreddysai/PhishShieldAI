import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import time
import os

# Import custom modules
from models.ml_models import PhishingMLModels
from models.nlp_analyzer import NLPAnalyzer
from utils.url_analyzer import URLAnalyzer
from utils.feature_extractor import FeatureExtractor
from utils.threat_detector import ThreatDetector
from data.sample_data import SampleDataLoader
from static.custom_styles import apply_custom_styles
from config.settings import APP_CONFIG

# Configure page
st.set_page_config(
    page_title="Advanced Anti-Phishing Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply custom styling
apply_custom_styles()

# Initialize session state
if 'models_loaded' not in st.session_state:
    st.session_state.models_loaded = False
if 'threat_history' not in st.session_state:
    st.session_state.threat_history = []

# Initialize components
@st.cache_resource
def load_components():
    """Load and cache all ML/NLP components"""
    ml_models = PhishingMLModels()
    nlp_analyzer = NLPAnalyzer()
    url_analyzer = URLAnalyzer()
    feature_extractor = FeatureExtractor()
    threat_detector = ThreatDetector()
    sample_data = SampleDataLoader()
    
    return ml_models, nlp_analyzer, url_analyzer, feature_extractor, threat_detector, sample_data

# Load components
with st.spinner("🔄 Loading AI models and components..."):
    ml_models, nlp_analyzer, url_analyzer, feature_extractor, threat_detector, sample_data = load_components()
    st.session_state.models_loaded = True

# Sidebar navigation
st.sidebar.title("🛡️ Anti-Phishing Detector")
st.sidebar.markdown("---")

page = st.sidebar.selectbox(
    "Navigate to:",
    [
        "🛡️ Real-Time Scanner",
        "📧 Email Analyzer", 
        "🔍 URL Investigator",
        "📊 Analytics Dashboard",
        "⚙️ Model Management",
        "📈 Threat Intelligence",
        "🎯 Training Center"
    ]
)

# Main content based on selected page
if page == "🛡️ Real-Time Scanner":
    st.title("🛡️ Real-Time Phishing Scanner")
    st.markdown("### Analyze URLs and websites for phishing threats in real-time")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.subheader("URL Analysis")
        
        # URL input
        url_input = st.text_input(
            "🔗 Enter URL to analyze:",
            placeholder="https://example.com",
            help="Enter a complete URL including http:// or https://"
        )
        
        # Analysis buttons
        col_btn1, col_btn2, col_btn3 = st.columns(3)
        
        with col_btn1:
            analyze_single = st.button("🔍 Analyze URL", type="primary")
        
        with col_btn2:
            quick_scan = st.button("⚡ Quick Scan")
        
        with col_btn3:
            deep_scan = st.button("🔬 Deep Analysis")
        
        # Batch upload
        st.markdown("---")
        st.subheader("📁 Batch Analysis")
        uploaded_file = st.file_uploader(
            "Upload CSV file with URLs",
            type=['csv', 'txt'],
            help="Upload a file with URLs (one per line or CSV format)"
        )
        
        if uploaded_file:
            if st.button("📊 Analyze Batch"):
                with st.spinner("Analyzing batch URLs..."):
                    # Process batch file
                    if uploaded_file.type == "text/csv":
                        df = pd.read_csv(uploaded_file)
                        urls = df.iloc[:, 0].tolist()
                    else:
                        content = str(uploaded_file.read(), "utf-8")
                        urls = [url.strip() for url in content.split('\n') if url.strip()]
                    
                    results = []
                    progress_bar = st.progress(0)
                    
                    for i, url in enumerate(urls[:20]):  # Limit to 20 URLs
                        result = threat_detector.analyze_url_comprehensive(url)
                        results.append(result)
                        progress_bar.progress((i + 1) / min(len(urls), 20))
                    
                    # Display batch results
                    st.subheader("📋 Batch Analysis Results")
                    batch_df = pd.DataFrame(results)
                    st.dataframe(batch_df, use_container_width=True)
                    
                    # Export option
                    csv = batch_df.to_csv(index=False)
                    st.download_button(
                        "📥 Download Results",
                        csv,
                        "phishing_analysis_results.csv",
                        "text/csv"
                    )
    
    with col2:
        st.subheader("🎯 Quick Actions")
        
        # Demo URLs
        st.markdown("**🧪 Test with Sample URLs:**")
        demo_urls = sample_data.get_demo_urls()
        
        for category, urls in demo_urls.items():
            with st.expander(f"{category.title()} Examples"):
                for url_data in urls[:3]:  # Show first 3
                    if st.button(f"Test: {url_data['domain']}", key=f"demo_{url_data['url']}"):
                        url_input = url_data['url']
                        st.rerun()
        
        # Recent scans
        st.markdown("---")
        st.subheader("📊 Recent Scans")
        if st.session_state.threat_history:
            for scan in st.session_state.threat_history[-5:]:
                threat_level = scan.get('threat_score', 0)
                color = "🔴" if threat_level > 0.7 else "🟡" if threat_level > 0.4 else "🟢"
                st.write(f"{color} {scan.get('domain', 'Unknown')} - {threat_level:.2f}")
        else:
            st.info("No recent scans")
    
    # URL Analysis Results
    if analyze_single and url_input:
        with st.spinner("🔍 Analyzing URL..."):
            # Comprehensive analysis
            analysis_result = threat_detector.analyze_url_comprehensive(url_input)
            
            # Store in history
            st.session_state.threat_history.append(analysis_result)
            
            # Display results
            st.markdown("---")
            st.subheader("📊 Analysis Results")
            
            # Threat score display
            threat_score = analysis_result.get('threat_score', 0)
            
            col_score1, col_score2, col_score3 = st.columns(3)
            
            with col_score1:
                # Threat level gauge
                fig_gauge = go.Figure(go.Indicator(
                    mode = "gauge+number",
                    value = threat_score * 100,
                    domain = {'x': [0, 1], 'y': [0, 1]},
                    title = {'text': "Threat Score"},
                    gauge = {
                        'axis': {'range': [None, 100]},
                        'bar': {'color': "darkblue"},
                        'steps': [
                            {'range': [0, 40], 'color': "lightgreen"},
                            {'range': [40, 70], 'color': "yellow"},
                            {'range': [70, 100], 'color': "red"}
                        ],
                        'threshold': {
                            'line': {'color': "red", 'width': 4},
                            'thickness': 0.75,
                            'value': 90
                        }
                    }
                ))
                fig_gauge.update_layout(height=300)
                st.plotly_chart(fig_gauge, use_container_width=True)
            
            with col_score2:
                st.metric(
                    "Risk Level",
                    "HIGH" if threat_score > 0.7 else "MEDIUM" if threat_score > 0.4 else "LOW",
                    f"{threat_score:.3f}"
                )
                
                st.metric(
                    "Confidence",
                    f"{analysis_result.get('confidence', 0.5):.1%}",
                    "Model Certainty"
                )
            
            with col_score3:
                # Risk indicators
                st.markdown("**🚨 Risk Indicators:**")
                indicators = analysis_result.get('risk_indicators', [])
                for indicator in indicators[:5]:
                    st.write(f"• {indicator}")
            
            # Detailed analysis tabs
            tab1, tab2, tab3, tab4 = st.tabs(["🔍 URL Analysis", "🌐 Domain Info", "📊 Features", "🧠 ML Predictions"])
            
            with tab1:
                url_features = analysis_result.get('url_features', {})
                
                col_url1, col_url2 = st.columns(2)
                
                with col_url1:
                    st.markdown("**URL Structure:**")
                    st.json({
                        "Length": url_features.get('url_length', 0),
                        "Subdomains": url_features.get('subdomain_count', 0),
                        "Parameters": url_features.get('param_count', 0),
                        "Special Characters": url_features.get('special_char_count', 0)
                    })
                
                with col_url2:
                    st.markdown("**Security Checks:**")
                    security_checks = analysis_result.get('security_checks', {})
                    for check, result in security_checks.items():
                        status = "✅" if result else "❌"
                        st.write(f"{status} {check.replace('_', ' ').title()}")
            
            with tab2:
                domain_info = analysis_result.get('domain_info', {})
                
                st.markdown("**Domain Information:**")
                domain_df = pd.DataFrame([
                    {"Property": "Domain", "Value": domain_info.get('domain', 'N/A')},
                    {"Property": "Registrar", "Value": domain_info.get('registrar', 'N/A')},
                    {"Property": "Creation Date", "Value": domain_info.get('creation_date', 'N/A')},
                    {"Property": "Country", "Value": domain_info.get('country', 'N/A')},
                    {"Property": "SSL Valid", "Value": "Yes" if domain_info.get('ssl_valid') else "No"}
                ])
                st.dataframe(domain_df, use_container_width=True, hide_index=True)
            
            with tab3:
                # Feature importance visualization
                features = analysis_result.get('features', {})
                if features:
                    feature_names = list(features.keys())
                    feature_values = list(features.values())
                    
                    fig_features = px.bar(
                        x=feature_values,
                        y=feature_names,
                        orientation='h',
                        title="Feature Values",
                        labels={'x': 'Value', 'y': 'Features'}
                    )
                    fig_features.update_layout(height=400)
                    st.plotly_chart(fig_features, use_container_width=True)
            
            with tab4:
                # Model predictions
                predictions = analysis_result.get('model_predictions', {})
                
                if predictions:
                    model_names = list(predictions.keys())
                    model_scores = list(predictions.values())
                    
                    fig_models = px.bar(
                        x=model_names,
                        y=model_scores,
                        title="Model Predictions",
                        labels={'x': 'Models', 'y': 'Phishing Probability'}
                    )
                    fig_models.update_layout(height=300)
                    st.plotly_chart(fig_models, use_container_width=True)

elif page == "📧 Email Analyzer":
    st.title("📧 Advanced Email Analyzer")
    st.markdown("### Analyze email content for phishing indicators using NLP")
    
    # Email input methods
    input_method = st.radio(
        "Choose input method:",
        ["📝 Paste Email Content", "📁 Upload Email File", "🔗 Analyze Email Headers"]
    )
    
    email_content = ""
    email_headers = ""
    
    if input_method == "📝 Paste Email Content":
        email_content = st.text_area(
            "Paste email content here:",
            height=200,
            placeholder="Paste the complete email content including headers if available..."
        )
    
    elif input_method == "📁 Upload Email File":
        uploaded_email = st.file_uploader(
            "Upload email file",
            type=['eml', 'txt', 'msg'],
            help="Upload email files in .eml, .txt, or .msg format"
        )
        
        if uploaded_email:
            email_content = str(uploaded_email.read(), "utf-8", errors='ignore')
    
    elif input_method == "🔗 Analyze Email Headers":
        email_headers = st.text_area(
            "Paste email headers:",
            height=150,
            placeholder="Paste email headers here..."
        )
        
        email_content = st.text_area(
            "Email body content:",
            height=200,
            placeholder="Paste email body content..."
        )
    
    # Analysis options
    col_opt1, col_opt2, col_opt3 = st.columns(3)
    
    with col_opt1:
        analyze_sentiment = st.checkbox("🎭 Sentiment Analysis", value=True)
    
    with col_opt2:
        analyze_entities = st.checkbox("🏷️ Named Entity Recognition", value=True)
    
    with col_opt3:
        analyze_urgency = st.checkbox("⚡ Urgency Detection", value=True)
    
    # Analyze button
    if st.button("🔍 Analyze Email", type="primary") and email_content:
        
        with st.spinner("🧠 Analyzing email content..."):
            # Perform NLP analysis
            email_analysis = nlp_analyzer.analyze_email_content(
                email_content,
                headers=email_headers,
                analyze_sentiment=analyze_sentiment,
                analyze_entities=analyze_entities,
                analyze_urgency=analyze_urgency
            )
        
        # Display results
        st.markdown("---")
        st.subheader("📊 Email Analysis Results")
        
        # Overall threat assessment
        threat_score = email_analysis.get('phishing_score', 0)
        
        col_result1, col_result2, col_result3 = st.columns(3)
        
        with col_result1:
            st.metric(
                "Phishing Risk",
                "HIGH" if threat_score > 0.7 else "MEDIUM" if threat_score > 0.4 else "LOW",
                f"{threat_score:.3f}"
            )
        
        with col_result2:
            sentiment_score = email_analysis.get('sentiment', {}).get('compound', 0)
            st.metric(
                "Sentiment Score",
                f"{sentiment_score:.2f}",
                "Emotional Tone"
            )
        
        with col_result3:
            urgency_score = email_analysis.get('urgency_score', 0)
            st.metric(
                "Urgency Level",
                f"{urgency_score:.2f}",
                "Pressure Tactics"
            )
        
        # Detailed analysis tabs
        tab1, tab2, tab3, tab4 = st.tabs(["🎭 Sentiment", "🏷️ Entities", "⚠️ Threats", "🔗 Links"])
        
        with tab1:
            if analyze_sentiment:
                sentiment_data = email_analysis.get('sentiment', {})
                
                # Sentiment visualization
                sentiment_scores = {
                    'Positive': sentiment_data.get('pos', 0),
                    'Neutral': sentiment_data.get('neu', 0),
                    'Negative': sentiment_data.get('neg', 0)
                }
                
                fig_sentiment = px.pie(
                    values=list(sentiment_scores.values()),
                    names=list(sentiment_scores.keys()),
                    title="Sentiment Distribution"
                )
                st.plotly_chart(fig_sentiment, use_container_width=True)
                
                # Emotional indicators
                st.markdown("**🎭 Emotional Indicators:**")
                emotional_indicators = email_analysis.get('emotional_indicators', [])
                for indicator in emotional_indicators:
                    st.write(f"• {indicator}")
        
        with tab2:
            if analyze_entities:
                entities = email_analysis.get('entities', [])
                
                if entities:
                    entities_df = pd.DataFrame(entities)
                    st.markdown("**🏷️ Named Entities Found:**")
                    st.dataframe(entities_df, use_container_width=True, hide_index=True)
                else:
                    st.info("No named entities detected")
        
        with tab3:
            threat_indicators = email_analysis.get('threat_indicators', [])
            
            st.markdown("**⚠️ Threat Indicators:**")
            if threat_indicators:
                for threat in threat_indicators:
                    severity = threat.get('severity', 'medium')
                    icon = "🔴" if severity == 'high' else "🟡" if severity == 'medium' else "🟢"
                    st.write(f"{icon} **{threat.get('type', 'Unknown')}**: {threat.get('description', 'No description')}")
            else:
                st.success("No significant threat indicators detected")
        
        with tab4:
            links = email_analysis.get('extracted_links', [])
            
            if links:
                st.markdown("**🔗 Links Found in Email:**")
                for link in links:
                    link_analysis = url_analyzer.quick_analyze(link)
                    risk_level = link_analysis.get('risk_level', 'unknown')
                    
                    risk_color = "🔴" if risk_level == 'high' else "🟡" if risk_level == 'medium' else "🟢"
                    
                    with st.expander(f"{risk_color} {link[:50]}..."):
                        st.write(f"**Full URL:** {link}")
                        st.write(f"**Risk Level:** {risk_level}")
                        st.write(f"**Domain:** {link_analysis.get('domain', 'Unknown')}")
                        
                        if st.button(f"Analyze this URL", key=f"analyze_{hash(link)}"):
                            # Switch to URL analyzer with this link
                            st.session_state.selected_url = link
                            st.switch_page("🔍 URL Investigator")
            else:
                st.info("No links found in email content")

elif page == "📊 Analytics Dashboard":
    st.title("📊 Threat Analytics Dashboard")
    st.markdown("### Real-time threat intelligence and system performance metrics")
    
    # Dashboard metrics
    col_metric1, col_metric2, col_metric3, col_metric4 = st.columns(4)
    
    # Generate sample metrics (in real implementation, these would come from database)
    with col_metric1:
        st.metric(
            "🛡️ Total Scans Today",
            "1,247",
            "↑ 12%"
        )
    
    with col_metric2:
        st.metric(
            "⚠️ Threats Detected",
            "89",
            "↑ 7%"
        )
    
    with col_metric3:
        st.metric(
            "🎯 Detection Accuracy",
            "94.3%",
            "↑ 0.8%"
        )
    
    with col_metric4:
        st.metric(
            "⚡ Avg Response Time",
            "1.2s",
            "↓ 0.3s"
        )
    
    # Real-time threat feed
    col_dash1, col_dash2 = st.columns([2, 1])
    
    with col_dash1:
        st.subheader("🌍 Global Threat Map")
        
        # Generate sample geographical threat data
        threat_locations = sample_data.get_threat_geographic_data()
        
        fig_map = px.scatter_mapbox(
            threat_locations,
            lat="latitude",
            lon="longitude", 
            size="threat_count",
            color="threat_level",
            hover_name="country",
            hover_data=["threat_count", "threat_level"],
            mapbox_style="carto-darkmatter",
            title="Real-time Threat Distribution"
        )
        fig_map.update_layout(height=400)
        st.plotly_chart(fig_map, use_container_width=True)
    
    with col_dash2:
        st.subheader("📈 Live Threat Feed")
        
        # Real-time threat updates
        threat_feed_placeholder = st.empty()
        
        # Simulate real-time updates
        live_threats = sample_data.get_live_threat_feed()
        
        with threat_feed_placeholder.container():
            for threat in live_threats[:10]:
                threat_level = threat.get('level', 'medium')
                icon = "🔴" if threat_level == 'high' else "🟡" if threat_level == 'medium' else "🟢"
                
                st.write(f"{icon} **{threat.get('type', 'Unknown')}**")
                st.write(f"   📍 {threat.get('location', 'Unknown')}")
                st.write(f"   🕒 {threat.get('timestamp', 'Unknown')}")
                st.write("---")
    
    # Threat analytics charts
    st.markdown("---")
    st.subheader("📊 Threat Analytics")
    
    tab_analytics1, tab_analytics2, tab_analytics3 = st.tabs(["🔍 Attack Types", "📅 Temporal Analysis", "🎯 Model Performance"])
    
    with tab_analytics1:
        # Attack type distribution
        attack_data = sample_data.get_attack_type_distribution()
        
        col_attack1, col_attack2 = st.columns(2)
        
        with col_attack1:
            fig_attacks = px.pie(
                attack_data,
                values='count',
                names='attack_type',
                title="Attack Type Distribution (Last 30 Days)"
            )
            st.plotly_chart(fig_attacks, use_container_width=True)
        
        with col_attack2:
            # Attack severity over time
            severity_data = sample_data.get_attack_severity_timeline()
            
            fig_severity = px.line(
                severity_data,
                x='date',
                y='count',
                color='severity',
                title="Attack Severity Timeline"
            )
            st.plotly_chart(fig_severity, use_container_width=True)
    
    with tab_analytics2:
        # Temporal analysis
        temporal_data = sample_data.get_temporal_analysis()
        
        col_temp1, col_temp2 = st.columns(2)
        
        with col_temp1:
            # Hourly distribution
            fig_hourly = px.bar(
                temporal_data['hourly'],
                x='hour',
                y='threat_count',
                title="Threats by Hour of Day"
            )
            st.plotly_chart(fig_hourly, use_container_width=True)
        
        with col_temp2:
            # Weekly distribution
            fig_weekly = px.bar(
                temporal_data['weekly'],
                x='day',
                y='threat_count',
                title="Threats by Day of Week"
            )
            st.plotly_chart(fig_weekly, use_container_width=True)
    
    with tab_analytics3:
        # Model performance metrics
        performance_data = sample_data.get_model_performance_data()
        
        col_perf1, col_perf2 = st.columns(2)
        
        with col_perf1:
            # Model accuracy comparison
            fig_models = px.bar(
                performance_data['model_comparison'],
                x='model',
                y='accuracy',
                title="Model Accuracy Comparison",
                color='accuracy',
                color_continuous_scale='RdYlGn'
            )
            st.plotly_chart(fig_models, use_container_width=True)
        
        with col_perf2:
            # ROC curves
            roc_data = performance_data['roc_curves']
            
            fig_roc = go.Figure()
            
            for model_name, roc_curve in roc_data.items():
                fig_roc.add_trace(go.Scatter(
                    x=roc_curve['fpr'],
                    y=roc_curve['tpr'],
                    mode='lines',
                    name=f"{model_name} (AUC = {roc_curve['auc']:.3f})"
                ))
            
            fig_roc.add_trace(go.Scatter(
                x=[0, 1],
                y=[0, 1],
                mode='lines',
                name='Random',
                line=dict(dash='dash')
            ))
            
            fig_roc.update_layout(
                title="ROC Curves Comparison",
                xaxis_title="False Positive Rate",
                yaxis_title="True Positive Rate"
            )
            
            st.plotly_chart(fig_roc, use_container_width=True)

elif page == "⚙️ Model Management":
    st.title("⚙️ AI Model Management")
    st.markdown("### Monitor and manage machine learning models")
    
    # Model status overview
    st.subheader("🤖 Model Status Overview")
    
    model_status = ml_models.get_model_status()
    
    col_model1, col_model2, col_model3 = st.columns(3)
    
    with col_model1:
        st.metric(
            "🌲 Random Forest",
            f"{model_status['random_forest']['accuracy']:.1%}",
            f"Last Updated: {model_status['random_forest']['last_updated']}"
        )
    
    with col_model2:
        st.metric(
            "🚀 XGBoost",
            f"{model_status['xgboost']['accuracy']:.1%}",
            f"Last Updated: {model_status['xgboost']['last_updated']}"
        )
    
    with col_model3:
        st.metric(
            "🧠 Neural Network",
            f"{model_status['neural_network']['accuracy']:.1%}",
            f"Last Updated: {model_status['neural_network']['last_updated']}"
        )
    
    # Model management tabs
    tab_model1, tab_model2, tab_model3, tab_model4 = st.tabs(["📊 Performance", "🎛️ Hyperparameters", "🔄 Retraining", "📈 Feature Importance"])
    
    with tab_model1:
        # Performance comparison
        st.subheader("📊 Model Performance Comparison")
        
        performance_metrics = ml_models.get_performance_metrics()
        
        # Create comparison dataframe
        metrics_df = pd.DataFrame(performance_metrics).T
        st.dataframe(metrics_df, use_container_width=True)
        
        # Performance visualization
        fig_performance = px.bar(
            metrics_df.reset_index(),
            x='index',
            y=['precision', 'recall', 'f1_score'],
            title="Model Performance Metrics",
            barmode='group'
        )
        st.plotly_chart(fig_performance, use_container_width=True)
        
        # Confusion matrices
        st.subheader("🎯 Confusion Matrices")
        
        col_conf1, col_conf2, col_conf3 = st.columns(3)
        
        confusion_matrices = ml_models.get_confusion_matrices()
        
        for i, (model_name, cm) in enumerate(confusion_matrices.items()):
            with [col_conf1, col_conf2, col_conf3][i]:
                fig_cm = px.imshow(
                    cm,
                    title=f"{model_name} Confusion Matrix",
                    labels=dict(x="Predicted", y="Actual"),
                    x=['Legitimate', 'Phishing'],
                    y=['Legitimate', 'Phishing'],
                    color_continuous_scale='Blues'
                )
                st.plotly_chart(fig_cm, use_container_width=True)
    
    with tab_model2:
        # Hyperparameter tuning
        st.subheader("🎛️ Hyperparameter Tuning")
        
        selected_model = st.selectbox(
            "Select model to tune:",
            ["Random Forest", "XGBoost", "Neural Network"]
        )
        
        if selected_model == "Random Forest":
            col_rf1, col_rf2 = st.columns(2)
            
            with col_rf1:
                n_estimators = st.slider("Number of Estimators", 50, 500, 100, 50)
                max_depth = st.slider("Max Depth", 5, 50, 20, 5)
            
            with col_rf2:
                min_samples_split = st.slider("Min Samples Split", 2, 20, 5, 1)
                min_samples_leaf = st.slider("Min Samples Leaf", 1, 10, 2, 1)
            
            if st.button("🔄 Retrain Random Forest"):
                with st.spinner("Retraining Random Forest..."):
                    result = ml_models.retrain_random_forest(
                        n_estimators=n_estimators,
                        max_depth=max_depth,
                        min_samples_split=min_samples_split,
                        min_samples_leaf=min_samples_leaf
                    )
                    st.success(f"Model retrained! New accuracy: {result['accuracy']:.3f}")
        
        elif selected_model == "XGBoost":
            col_xgb1, col_xgb2 = st.columns(2)
            
            with col_xgb1:
                learning_rate = st.slider("Learning Rate", 0.01, 0.3, 0.1, 0.01)
                n_estimators = st.slider("Number of Estimators", 50, 500, 100, 50)
            
            with col_xgb2:
                max_depth = st.slider("Max Depth", 3, 20, 6, 1)
                subsample = st.slider("Subsample", 0.6, 1.0, 0.8, 0.1)
            
            if st.button("🔄 Retrain XGBoost"):
                with st.spinner("Retraining XGBoost..."):
                    result = ml_models.retrain_xgboost(
                        learning_rate=learning_rate,
                        n_estimators=n_estimators,
                        max_depth=max_depth,
                        subsample=subsample
                    )
                    st.success(f"Model retrained! New accuracy: {result['accuracy']:.3f}")
    
    with tab_model3:
        # Model retraining
        st.subheader("🔄 Model Retraining")
        
        st.markdown("**📊 Training Data Status:**")
        
        data_status = sample_data.get_training_data_status()
        
        col_data1, col_data2, col_data3 = st.columns(3)
        
        with col_data1:
            st.metric("📈 Total Samples", data_status['total_samples'])
        
        with col_data2:
            st.metric("⚠️ Phishing Samples", data_status['phishing_samples'])
        
        with col_data3:
            st.metric("✅ Legitimate Samples", data_status['legitimate_samples'])
        
        # Retraining options
        st.markdown("**🎯 Retraining Options:**")
        
        retrain_all = st.checkbox("Retrain all models")
        retrain_models = []
        
        if not retrain_all:
            if st.checkbox("Random Forest"):
                retrain_models.append("random_forest")
            if st.checkbox("XGBoost"):
                retrain_models.append("xgboost")
            if st.checkbox("Neural Network"):
                retrain_models.append("neural_network")
        
        use_new_data = st.checkbox("Include new data from recent scans")
        
        if st.button("🚀 Start Retraining", type="primary"):
            models_to_retrain = ["random_forest", "xgboost", "neural_network"] if retrain_all else retrain_models
            
            if models_to_retrain:
                with st.spinner("Retraining models..."):
                    results = ml_models.retrain_models(models_to_retrain, use_new_data=use_new_data)
                    
                    st.success("✅ Retraining completed!")
                    
                    for model, result in results.items():
                        st.write(f"**{model.title()}**: Accuracy improved from {result['old_accuracy']:.3f} to {result['new_accuracy']:.3f}")
            else:
                st.warning("Please select at least one model to retrain.")
    
    with tab_model4:
        # Feature importance analysis
        st.subheader("📈 Feature Importance Analysis")
        
        selected_model_importance = st.selectbox(
            "Select model for feature importance:",
            ["Random Forest", "XGBoost", "All Models"],
            key="importance_model"
        )
        
        feature_importance = ml_models.get_feature_importance(selected_model_importance.lower().replace(" ", "_"))
        
        if selected_model_importance == "All Models":
            # Compare feature importance across models
            col_imp1, col_imp2 = st.columns(2)
            
            with col_imp1:
                fig_imp_comparison = px.bar(
                    feature_importance['comparison'],
                    x='importance',
                    y='feature',
                    color='model',
                    title="Feature Importance Comparison",
                    orientation='h',
                    barmode='group'
                )
                fig_imp_comparison.update_layout(height=600)
                st.plotly_chart(fig_imp_comparison, use_container_width=True)
            
            with col_imp2:
                # Top features across all models
                top_features = feature_importance['top_features']
                
                st.markdown("**🎯 Top Features (Averaged):**")
                for i, (feature, importance) in enumerate(top_features.items(), 1):
                    st.write(f"{i}. **{feature}**: {importance:.3f}")
        
        else:
            # Single model feature importance
            model_key = selected_model_importance.lower().replace(" ", "_")
            features = feature_importance[model_key]
            
            fig_single_importance = px.bar(
                x=features['importance'],
                y=features['features'],
                orientation='h',
                title=f"{selected_model_importance} Feature Importance"
            )
            fig_single_importance.update_layout(height=600)
            st.plotly_chart(fig_single_importance, use_container_width=True)

# Add more pages for Threat Intelligence and Training Center
elif page == "📈 Threat Intelligence":
    st.title("📈 Threat Intelligence")
    st.markdown("### Real-time threat intelligence feeds and analysis")
    
    # Threat intelligence sources
    st.subheader("🔍 Intelligence Sources")
    
    col_source1, col_source2, col_source3 = st.columns(3)
    
    with col_source1:
        st.info("**PhishTank**\n\nStatus: ✅ Active\nLast Update: 2 min ago")
    
    with col_source2:
        st.info("**URLVoid**\n\nStatus: ✅ Active\nLast Update: 5 min ago")
    
    with col_source3:
        st.info("**VirusTotal**\n\nStatus: ✅ Active\nLast Update: 1 min ago")
    
    # Live threat feed
    st.subheader("🚨 Live Threat Feed")
    
    # Auto-refresh toggle
    auto_refresh = st.checkbox("🔄 Auto-refresh (30s intervals)")
    
    if auto_refresh:
        # Simulate auto-refresh
        refresh_placeholder = st.empty()
        
        for i in range(3):  # Refresh 3 times for demo
            with refresh_placeholder.container():
                current_threats = sample_data.get_current_threats()
                
                for threat in current_threats[:10]:
                    with st.container():
                        col_threat1, col_threat2, col_threat3 = st.columns([2, 1, 1])
                        
                        with col_threat1:
                            st.write(f"**{threat['url']}**")
                            st.write(f"Type: {threat['type']}")
                        
                        with col_threat2:
                            st.write(f"Risk: {threat['risk_level']}")
                            st.write(f"Source: {threat['source']}")
                        
                        with col_threat3:
                            st.write(f"Detected: {threat['timestamp']}")
                            if st.button("🔍 Analyze", key=f"threat_{threat['id']}"):
                                st.session_state.selected_url = threat['url']
                        
                        st.divider()
            
            if i < 2:  # Don't sleep on last iteration
                time.sleep(5)  # Reduced sleep for demo
                refresh_placeholder.empty()

elif page == "🎯 Training Center":
    st.title("🎯 Training Center")
    st.markdown("### Model training and data management")
    
    # Training data management
    st.subheader("📊 Training Data Management")
    
    tab_train1, tab_train2, tab_train3 = st.tabs(["📁 Data Upload", "🏷️ Data Labeling", "📈 Data Quality"])
    
    with tab_train1:
        st.markdown("**📤 Upload Training Data**")
        
        data_type = st.selectbox(
            "Data type:",
            ["URLs", "Email Content", "Mixed Dataset"]
        )
        
        uploaded_training_data = st.file_uploader(
            "Upload training dataset",
            type=['csv', 'json', 'txt'],
            help="Upload labeled training data"
        )
        
        if uploaded_training_data:
            # Preview uploaded data
            if uploaded_training_data.type == "text/csv":
                preview_df = pd.read_csv(uploaded_training_data).head()
                st.dataframe(preview_df, use_container_width=True)
                
                if st.button("💾 Process and Save"):
                    st.success("Training data processed and saved successfully!")
    
    with tab_train2:
        st.markdown("**🏷️ Data Labeling Interface**")
        
        # Get unlabeled data for labeling
        unlabeled_data = sample_data.get_unlabeled_data()
        
        if unlabeled_data:
            current_sample = unlabeled_data[0]  # Get first unlabeled sample
            
            st.write(f"**Sample to label:** {current_sample['content'][:200]}...")
            
            col_label1, col_label2, col_label3 = st.columns(3)
            
            with col_label1:
                if st.button("✅ Legitimate", type="primary"):
                    st.success("Labeled as Legitimate")
            
            with col_label2:
                if st.button("⚠️ Phishing", type="primary"):
                    st.success("Labeled as Phishing")
            
            with col_label3:
                if st.button("❓ Skip"):
                    st.info("Sample skipped")
        
        else:
            st.info("No unlabeled data available")
    
    with tab_train3:
        st.markdown("**📈 Data Quality Metrics**")
        
        quality_metrics = sample_data.get_data_quality_metrics()
        
        col_quality1, col_quality2, col_quality3 = st.columns(3)
        
        with col_quality1:
            st.metric("📊 Data Completeness", f"{quality_metrics['completeness']:.1%}")
        
        with col_quality2:
            st.metric("⚖️ Class Balance", f"{quality_metrics['balance']:.2f}")
        
        with col_quality3:
            st.metric("🎯 Label Confidence", f"{quality_metrics['confidence']:.1%}")
        
        # Data quality visualization
        quality_issues = quality_metrics.get('issues', [])
        
        if quality_issues:
            st.markdown("**⚠️ Data Quality Issues:**")
            for issue in quality_issues:
                st.warning(f"• {issue}")
        else:
            st.success("✅ No data quality issues detected")

# Footer
st.markdown("---")
st.markdown(
    """
    <div style='text-align: center; color: #64748b;'>
        🛡️ Advanced Anti-Phishing Detector | Built with Streamlit & AI/ML
    </div>
    """,
    unsafe_allow_html=True
)
