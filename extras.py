# Create extras.py
@"
import streamlit as st
import pandas as pd
import plotly.express as px
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
import io

st.set_page_config(page_title="PhishShieldAI Extras", layout="wide")
st.title("✨ PhishShieldAI - Extra Features Demo")

dark_mode = st.checkbox("🌙 Dark Mode")
if dark_mode:
    st.markdown(
        '''
        <style>
        .stApp { background-color: #0e1117; color: #e6eef8; }
        </style>
        ''',
        unsafe_allow_html=True
    )

st.subheader("📂 Upload CSV with URLs (column name: URL)")
uploaded_file = st.file_uploader("Upload CSV", type=["csv"])

def compute_demo_risk_score(url: str) -> float:
    return round((abs(hash(url)) % 100) / 100, 2)

if uploaded_file is not None:
    data = pd.read_csv(uploaded_file)
    if "URL" not in data.columns:
        st.error("CSV must have a column named 'URL'")
    else:
        data["Risk Score"] = data["URL"].map(compute_demo_risk_score)
        st.dataframe(data, use_container_width=True)

        fig = px.bar(data, x="URL", y="Risk Score", color="Risk Score",
                     color_continuous_scale="RdYlGn_r")
        st.plotly_chart(fig, use_container_width=True)

        if st.button("📥 Export Results to PDF"):
            buffer = io.BytesIO()
            doc = SimpleDocTemplate(buffer)
            styles = getSampleStyleSheet()
            story = [Paragraph("PhishShieldAI - Scan Results", styles["Title"]), Spacer(1, 12)]
            for _, row in data.iterrows():
                story.append(Paragraph(f"{row['URL']} → {row['Risk Score']}", styles["Normal"]))
                story.append(Spacer(1, 6))
            doc.build(story)
            buffer.seek(0)
            st.download_button("⬇ Download PDF", data=buffer.read(), file_name="scan_results.pdf", mime="application/pdf")
"@ | Out-File extras.py -Encoding utf8

# Create generate_sample_csv.py
@"
import pandas as pd

data = {
    "URL": [
        "http://example.com",
        "https://securebank.com/login",
        "http://malicious-site.tk/login",
        "http://phishingsite.com@fake.com",
        "https://github.com",
        "http://free-money.ru",
        "https://openai.com",
        "http://secure-paypal.com.fake.com"
    ]
}

pd.DataFrame(data).to_csv("sample_urls_for_extras.csv", index=False)
print("Created sample_urls_for_extras.csv")
"@ | Out-File generate_sample_csv.py -Encoding utf8
