import pandas as pd

# Sample phishing + safe URLs
sample_data = {
    "URL": [
        "http://example.com/login",
        "https://secure-paypal.com.verify-account.net",
        "http://google.com",
        "https://banking-secure-login.co/verify",
        "http://phishing-attack-example.org/reset",
        "https://github.com",
        "http://free-gift-card-phishing.com",
        "https://microsoft.com",
        "http://update-your-account-phish.net",
        "https://yahoo.com"
    ],
    "Label": [
        "Safe",
        "Phishing",
        "Safe",
        "Phishing",
        "Phishing",
        "Safe",
        "Phishing",
        "Safe",
        "Phishing",
        "Safe"
    ]
}

# Convert to DataFrame
df = pd.DataFrame(sample_data)

# Save as CSV
df.to_csv("sample_urls_for_extras.csv", index=False)

print("✅ Sample CSV file 'sample_urls_for_extras.csv' created successfully!")
