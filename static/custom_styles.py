import streamlit as st

def apply_custom_styles():
    """
    Apply custom CSS styles for cybersecurity dark theme with glassmorphism design
    """
    
    custom_css = """
    <style>
    /* Import modern fonts */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
    
    /* Global styles */
    .stApp {
        background: linear-gradient(135deg, #0F172A 0%, #1E293B 50%, #334155 100%);
        font-family: 'Inter', sans-serif;
    }
    
    /* Sidebar styling */
    .css-1d391kg {
        background: rgba(15, 23, 42, 0.95);
        backdrop-filter: blur(10px);
        border-right: 1px solid rgba(59, 130, 246, 0.1);
    }
    
    /* Main content area */
    .main .block-container {
        padding: 2rem 1rem;
        max-width: 1200px;
    }
    
    /* Card-like containers with glassmorphism */
    .stContainer > div {
        background: rgba(30, 41, 59, 0.7);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(59, 130, 246, 0.1);
        border-radius: 12px;
        padding: 1.5rem;
        margin: 1rem 0;
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
    }
    
    /* Metric cards */
    [data-testid="metric-container"] {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.2);
        border-radius: 10px;
        padding: 1rem;
        backdrop-filter: blur(15px);
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.2);
        transition: all 0.3s ease;
    }
    
    [data-testid="metric-container"]:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 25px rgba(59, 130, 246, 0.15);
        border-color: rgba(59, 130, 246, 0.4);
    }
    
    /* Buttons */
    .stButton > button {
        background: linear-gradient(135deg, #3B82F6 0%, #1D4ED8 100%);
        border: none;
        border-radius: 8px;
        color: white;
        font-weight: 500;
        padding: 0.5rem 1.5rem;
        transition: all 0.3s ease;
        box-shadow: 0 4px 12px rgba(59, 130, 246, 0.2);
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #2563EB 0%, #1E40AF 100%);
        transform: translateY(-1px);
        box-shadow: 0 6px 20px rgba(59, 130, 246, 0.3);
    }
    
    /* Input fields */
    .stTextInput > div > div > input {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 8px;
        color: #F8FAFC;
        padding: 0.75rem;
        backdrop-filter: blur(10px);
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #3B82F6;
        box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.2);
    }
    
    /* Text areas */
    .stTextArea > div > div > textarea {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 8px;
        color: #F8FAFC;
        backdrop-filter: blur(10px);
    }
    
    /* Selectbox */
    .stSelectbox > div > div > select {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 8px;
        color: #F8FAFC;
    }
    
    /* File uploader */
    .stFileUploader > div {
        background: rgba(30, 41, 59, 0.6);
        border: 2px dashed rgba(59, 130, 246, 0.4);
        border-radius: 8px;
        padding: 1.5rem;
        text-align: center;
        transition: all 0.3s ease;
    }
    
    .stFileUploader > div:hover {
        border-color: rgba(59, 130, 246, 0.7);
        background: rgba(30, 41, 59, 0.8);
    }
    
    /* Expanders */
    .streamlit-expanderHeader {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.2);
        border-radius: 8px;
        color: #F8FAFC;
        font-weight: 500;
    }
    
    .streamlit-expanderContent {
        background: rgba(15, 23, 42, 0.9);
        border: 1px solid rgba(59, 130, 246, 0.1);
        border-top: none;
        border-radius: 0 0 8px 8px;
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 2px;
        background: rgba(15, 23, 42, 0.8);
        border-radius: 8px;
        padding: 0.25rem;
    }
    
    .stTabs [data-baseweb="tab"] {
        background: transparent;
        border-radius: 6px;
        color: #94A3B8;
        font-weight: 500;
        padding: 0.5rem 1rem;
        transition: all 0.3s ease;
    }
    
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #3B82F6 0%, #1D4ED8 100%);
        color: white;
        box-shadow: 0 2px 8px rgba(59, 130, 246, 0.3);
    }
    
    /* Progress bars */
    .stProgress > div > div > div {
        background: linear-gradient(90deg, #3B82F6 0%, #10B981 100%);
        border-radius: 4px;
    }
    
    /* DataFrames */
    .dataframe {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.2);
        border-radius: 8px;
        color: #F8FAFC;
    }
    
    .dataframe th {
        background: rgba(59, 130, 246, 0.2);
        color: #F8FAFC;
        font-weight: 600;
    }
    
    .dataframe td {
        background: rgba(30, 41, 59, 0.6);
        color: #E2E8F0;
    }
    
    /* Success/Error/Warning messages */
    .stSuccess {
        background: rgba(16, 185, 129, 0.1);
        border: 1px solid rgba(16, 185, 129, 0.3);
        border-radius: 8px;
        color: #34D399;
    }
    
    .stError {
        background: rgba(239, 68, 68, 0.1);
        border: 1px solid rgba(239, 68, 68, 0.3);
        border-radius: 8px;
        color: #F87171;
    }
    
    .stWarning {
        background: rgba(245, 158, 11, 0.1);
        border: 1px solid rgba(245, 158, 11, 0.3);
        border-radius: 8px;
        color: #FBBF24;
    }
    
    .stInfo {
        background: rgba(59, 130, 246, 0.1);
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 8px;
        color: #60A5FA;
    }
    
    /* Custom threat level indicators */
    .threat-high {
        background: linear-gradient(135deg, #DC2626 0%, #B91C1C 100%);
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.85rem;
        font-weight: 600;
        display: inline-block;
        box-shadow: 0 2px 8px rgba(220, 38, 38, 0.3);
    }
    
    .threat-medium {
        background: linear-gradient(135deg, #D97706 0%, #B45309 100%);
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.85rem;
        font-weight: 600;
        display: inline-block;
        box-shadow: 0 2px 8px rgba(217, 119, 6, 0.3);
    }
    
    .threat-low {
        background: linear-gradient(135deg, #059669 0%, #047857 100%);
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.85rem;
        font-weight: 600;
        display: inline-block;
        box-shadow: 0 2px 8px rgba(5, 150, 105, 0.3);
    }
    
    /* Animation for loading states */
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    
    .loading {
        animation: pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
    }
    
    /* Custom scrollbar */
    ::-webkit-scrollbar {
        width: 8px;
        height: 8px;
    }
    
    ::-webkit-scrollbar-track {
        background: rgba(15, 23, 42, 0.5);
        border-radius: 4px;
    }
    
    ::-webkit-scrollbar-thumb {
        background: rgba(59, 130, 246, 0.6);
        border-radius: 4px;
    }
    
    ::-webkit-scrollbar-thumb:hover {
        background: rgba(59, 130, 246, 0.8);
    }
    
    /* Custom headers */
    h1, h2, h3, h4, h5, h6 {
        color: #F8FAFC;
        font-weight: 600;
        margin: 1rem 0 0.5rem 0;
    }
    
    h1 {
        background: linear-gradient(135deg, #3B82F6 0%, #8B5CF6 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-size: 2.5rem;
        font-weight: 700;
    }
    
    /* Links */
    a {
        color: #60A5FA;
        text-decoration: none;
        transition: color 0.3s ease;
    }
    
    a:hover {
        color: #93C5FD;
        text-decoration: underline;
    }
    
    /* Code blocks */
    code {
        background: rgba(15, 23, 42, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.2);
        border-radius: 4px;
        color: #E2E8F0;
        padding: 0.25rem 0.5rem;
        font-family: 'Fira Code', monospace;
    }
    
    /* Custom dividers */
    hr {
        border: none;
        height: 1px;
        background: linear-gradient(90deg, transparent 0%, rgba(59, 130, 246, 0.3) 50%, transparent 100%);
        margin: 2rem 0;
    }
    
    /* Footer styling */
    .footer {
        background: rgba(15, 23, 42, 0.95);
        border-top: 1px solid rgba(59, 130, 246, 0.1);
        color: #94A3B8;
        padding: 1rem;
        text-align: center;
        margin-top: 2rem;
    }
    
    /* Responsive design */
    @media (max-width: 768px) {
        .main .block-container {
            padding: 1rem 0.5rem;
        }
        
        .stContainer > div {
            margin: 0.5rem 0;
            padding: 1rem;
        }
        
        h1 {
            font-size: 2rem;
        }
    }
    
    /* Animation for new elements */
    @keyframes slideIn {
        from {
            opacity: 0;
            transform: translateY(20px);
        }
        to {
            opacity: 1;
            transform: translateY(0);
        }
    }
    
    .slide-in {
        animation: slideIn 0.5s ease-out;
    }
    
    /* Custom spinner */
    .custom-spinner {
        border: 3px solid rgba(59, 130, 246, 0.3);
        border-top: 3px solid #3B82F6;
        border-radius: 50%;
        width: 24px;
        height: 24px;
        animation: spin 1s linear infinite;
        display: inline-block;
        margin-right: 0.5rem;
    }
    
    @keyframes spin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(360deg); }
    }
    </style>
    """
    
    st.markdown(custom_css, unsafe_allow_html=True)

def get_threat_level_badge(level):
    """
    Generate HTML for threat level badge
    """
    level_classes = {
        'high': 'threat-high',
        'medium': 'threat-medium', 
        'low': 'threat-low'
    }
    
    level_icons = {
        'high': '🔴',
        'medium': '🟡',
        'low': '🟢'
    }
    
    css_class = level_classes.get(level.lower(), 'threat-medium')
    icon = level_icons.get(level.lower(), '⚪')
    
    return f'<span class="{css_class}">{icon} {level.upper()}</span>'

def create_metric_card(title, value, change=None, icon="📊"):
    """
    Create a custom metric card with glassmorphism design
    """
    change_html = ""
    if change:
        change_color = "#10B981" if change.startswith("↑") else "#EF4444" if change.startswith("↓") else "#6B7280"
        change_html = f'<div style="color: {change_color}; font-size: 0.875rem; margin-top: 0.25rem;">{change}</div>'
    
    card_html = f"""
    <div style="
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(59, 130, 246, 0.2);
        border-radius: 12px;
        padding: 1.5rem;
        backdrop-filter: blur(15px);
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.2);
        transition: all 0.3s ease;
        text-align: center;
    ">
        <div style="font-size: 2rem; margin-bottom: 0.5rem;">{icon}</div>
        <div style="color: #94A3B8; font-size: 0.875rem; margin-bottom: 0.5rem; text-transform: uppercase; letter-spacing: 0.05em;">{title}</div>
        <div style="color: #F8FAFC; font-size: 2rem; font-weight: 700; margin-bottom: 0.25rem;">{value}</div>
        {change_html}
    </div>
    """
    
    return card_html

def create_status_indicator(status, text):
    """
    Create a status indicator with appropriate styling
    """
    status_config = {
        'online': {'color': '#10B981', 'icon': '🟢'},
        'offline': {'color': '#EF4444', 'icon': '🔴'},
        'warning': {'color': '#F59E0B', 'icon': '🟡'},
        'maintenance': {'color': '#6B7280', 'icon': '⚪'}
    }
    
    config = status_config.get(status.lower(), status_config['offline'])
    
    return f"""
    <div style="
        display: inline-flex;
        align-items: center;
        background: rgba(30, 41, 59, 0.6);
        border: 1px solid {config['color']}33;
        border-radius: 20px;
        padding: 0.25rem 0.75rem;
        color: {config['color']};
        font-size: 0.875rem;
        font-weight: 500;
    ">
        <span style="margin-right: 0.5rem;">{config['icon']}</span>
        {text}
    </div>
    """
