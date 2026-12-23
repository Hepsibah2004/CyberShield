
import streamlit as st
import pandas as pd
import plotly.express as px
from datetime import datetime, timedelta
import random

# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="CyberShield",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------
# CUSTOM STYLING
# -------------------------------

st.markdown("""
<style>
.stApp {
    background-color: #0e1726;
    color: white;
}

[data-testid="stMetric"] {
    background-color: #19283d;
    padding: 20px;
    border-radius: 10px;
}

h1, h2, h3 {
    color: #00d4ff;
}
</style>
""", unsafe_allow_html=True)


# -------------------------------
# LOAD SECURITY DATASET
# -------------------------------

@st.cache_data
def load_data():
    df = pd.read_csv("sample_login_logs.csv")

    df = df.rename(columns={
        "timestamp": "Timestamp",
        "user": "Username",
        "ip_address": "IP Address",
        "status": "Status"
    })

    df["Timestamp"] = pd.to_datetime(df["Timestamp"])

    return df

df = load_data()

# -------------------------------
# SIDEBAR NAVIGATION
# -------------------------------

st.sidebar.title("🛡️ CyberShield")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Login Monitoring",
        "Threat Detection",
        "Incident Management",
        "Reports"
    ]
)

# -------------------------------
# DASHBOARD
# -------------------------------

if page == "Dashboard":

    st.title("🛡️ CyberShield Security Dashboard")

    st.write("Enterprise Cybersecurity Monitoring System")

    total = len(df)
    successful = len(df[df["Status"] == "Success"])
    failed = len(df[df["Status"] == "Failed"])

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Login Attempts", total)
    col2.metric("Successful Logins", successful)
    col3.metric("Failed Logins", failed)

    st.subheader("Login Activity Overview")

    chart_data = df["Status"].value_counts().reset_index()
    chart_data.columns = ["Status", "Count"]

    fig = px.pie(
        chart_data,
        names="Status",
        values="Count",
        title="Successful vs Failed Logins"
    )

    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Recent Login Activities")

    st.dataframe(
        df.sort_values("Timestamp", ascending=False).head(10),
        use_container_width=True
    )

# -------------------------------
# LOGIN MONITORING
# -------------------------------

elif page == "Login Monitoring":

    st.title("📋 Login Monitoring")

    status_filter = st.selectbox(
        "Filter by login status",
        ["All", "Success", "Failed"]
    )

    filtered_df = df

    if status_filter != "All":
        filtered_df = df[df["Status"] == status_filter]

    st.dataframe(
        filtered_df,
        use_container_width=True
    )

# -------------------------------
# THREAT DETECTION
# -------------------------------

elif page == "Threat Detection":

    st.title("🚨 Threat Detection")

    failed_df = df[df["Status"] == "Failed"]

    ip_counts = failed_df["IP Address"].value_counts()

    suspicious = ip_counts[ip_counts >= 5]

    if len(suspicious) > 0:

        st.warning("Suspicious login activity detected!")

        st.dataframe(
            suspicious.reset_index().rename(
                columns={
                    "index": "IP Address",
                    "count": "Failed Attempts"
                }
            ),
            use_container_width=True
        )

    else:
        st.success("No suspicious IP addresses detected.")

# -------------------------------
# INCIDENT MANAGEMENT
# -------------------------------

elif page == "Incident Management":

    st.title("🚨 Incident Management")

    failed_df = df[df["Status"] == "Failed"]

    incidents = failed_df.groupby("IP Address").size().reset_index(
        name="Failed Attempts"
    )

    incidents = incidents[incidents["Failed Attempts"] >= 5]

    if incidents.empty:
        st.success("No incidents currently detected.")
    else:
        st.dataframe(incidents, use_container_width=True)

# -------------------------------
# REPORTS
# -------------------------------

elif page == "Reports":

    st.title("📊 Security Reports")

    st.write("Download the login activity report.")

    csv = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download Login Report",
        data=csv,
        file_name="cybershield_report.csv",
        mime="text/csv"
    )

    st.success("Your report is ready.")
