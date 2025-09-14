import streamlit as st
import pandas as pd
import joblib

# ================================
# Load model
# ================================
@st.cache_resource
def load_model():
    with open("best_rf_model.pkl", "rb") as f:
        return joblib.load(f)
    


model = load_model()


# ================================
# Sidebar input function
# ================================
def user_input():
    st.sidebar.header("🔐 Input Security Alert Details")

    # Numerical features
    ip_reputation_score = st.sidebar.slider("IP Reputation Score", 0.0, 100.0, 50.0)
    login_attempts = st.sidebar.slider("Login Attempts", 0, 5000, 10)
    payload_size = st.sidebar.slider("Payload Size (bytes)", 0, 10000, 500)
    system_resource_usage = st.sidebar.slider("System Resource Usage (%)", 0, 100, 50)

    # Categorical features
    alert_type = st.sidebar.selectbox(
        "Alert Type", ["Phishing", "Malware", "Brute Force", "DDoS", "Data Exfiltration"]
    )
    cve_score = st.sidebar.selectbox("CVE Score", ["Low","Medium", "High", "Critical"])

    user_role = st.sidebar.selectbox(
        "User Role", ["Admin", "Developer", "Finance", "External Contractor", "Support"]
    )
    system_context = st.sidebar.selectbox(
        "System Context",
        ["Critical Server", "Database", "API Gateway", "End User Laptop", "IoT Device", "Mobile Device", "Cloud Instance"],
    )

    # Collect inputs into dataframe
    data = {
        "ip_reputation_score": [ip_reputation_score],
        "login_attempts": [login_attempts],
        "payload_size": [payload_size],
        "system_resource_usage": [system_resource_usage],
        "alert_type": [alert_type],
        "cve_score": [cve_score],
        "user_role": [user_role],
        "system_context": [system_context],
    }

    return pd.DataFrame(data)

# ================================
# App layout
# ================================
#st.set_page_config(page_title="IT Security Incident Prediction", layout="wide")

st.title("🛡️ Intelligent IT Security Alert Analysis")
st.markdown("Provide alert details in the sidebar to predict the **incident priority**.")

# Collect input
input_df = user_input()

# ================================
# Prediction
# ================================
try:
    prediction = model.predict(input_df)[0]
    probabilities = model.predict_proba(input_df)[0]

    # Display result
    st.subheader("💻 Prediction Result")
    st.success(f"Predicted Incident Priority: **{prediction}**")

    # Show probability distribution
    st.subheader("Prediction Probabilities")
    prob_df = pd.DataFrame([probabilities], columns=model.classes_)
    st.bar_chart(prob_df.T)

    # Show input values for reference
    st.subheader("🔍 Input Summary")
    st.dataframe(input_df)

except Exception as e:
    st.error(f"⚠️ Model error: {e}")
