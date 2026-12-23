import streamlit as st
import pandas as pd
import plotly.express as px
import sqlite3
import hashlib
from pathlib import Path

# ==========================================
# CYBERSHIELD - ENTERPRISE SECURITY PLATFORM
# ==========================================

st.set_page_config(
    page_title="CyberShield",
    page_icon="🛡️",
    layout="wide"
)

DB_PATH = "cybershield.db"
CSV_PATH = "sample_login_logs.csv"

# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def initialize_database():

    with sqlite3.connect(DB_PATH) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_logs (
                log_key TEXT PRIMARY KEY,
                timestamp TEXT,
                username TEXT,
                ip_address TEXT,
                status TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature TEXT UNIQUE,
                ip_address TEXT,
                failed_attempts INTEGER,
                severity TEXT,
                description TEXT,
                status TEXT DEFAULT 'Open',
                created_at TEXT
            )
        """)

initialize_database()

# ==========================================
# LOAD DATASET
# ==========================================

@st.cache_data
def load_csv():

    df = pd.read_csv(CSV_PATH)

    df = df.rename(columns={
        "timestamp": "Timestamp",
        "user": "Username",
        "ip_address": "IP Address",
        "status": "Status"
    })

    df["Timestamp"] = pd.to_datetime(df["Timestamp"])

    return df

if not Path(CSV_PATH).exists():
    st.error("Dataset not found. Please upload sample_login_logs.csv to GitHub.")
    st.stop()

df = load_csv()

# ==========================================
# SAVE LOGIN LOGS TO SQLITE
# ==========================================

def save_logs(data):

    with sqlite3.connect(DB_PATH) as conn:

        records = []

        for _, row in data.iterrows():

            log_key = hashlib.sha256(
                f"{row['Timestamp']}|{row['Username']}|"
                f"{row['IP Address']}|{row['Status']}".encode()
            ).hexdigest()

            records.append((
                log_key,
                str(row["Timestamp"]),
                row["Username"],
                row["IP Address"],
                row["Status"]
            ))

        conn.executemany("""
            INSERT OR IGNORE INTO login_logs
            VALUES (?, ?, ?, ?, ?)
        """, records)

save_logs(df)

# ==========================================
# THREAT DETECTION ENGINE
# ==========================================

def detect_threats(data):

    failed = data[data["Status"] == "Failed"].copy()

    threats = []

    for ip, group in failed.groupby("IP Address"):

        times = group["Timestamp"].sort_values()

        rolling_counts = (
            times.rolling("30min").count()
        )

        max_attempts = int(rolling_counts.max())

        if max_attempts >= 5:

            end_time = rolling_counts.idxmax()

            if max_attempts >= 10:
                severity = "Critical"
            elif max_attempts >= 7:
                severity = "High"
            else:
                severity = "Medium"

            start_time = end_time - pd.Timedelta(minutes=30)

            threats.append({
                "IP Address": ip,
                "Failed Attempts": max_attempts,
                "Severity": severity,
                "Window Start": start_time,
                "Window End": end_time
            })

    return pd.DataFrame(threats)

threats = detect_threats(df)

# ==========================================
# INCIDENT CREATION
# ==========================================

def create_incidents(threat_data):

    with sqlite3.connect(DB_PATH) as conn:

        for _, threat in threat_data.iterrows():

            signature = (
                f"{threat['IP Address']}|"
                f"{threat['Window End']}"
            )

            description = (
                f"{threat['Failed Attempts']} failed login "
                f"attempts detected within 30 minutes."
            )

            conn.execute("""
                INSERT OR IGNORE INTO incidents (
                    signature,
                    ip_address,
                    failed_attempts,
                    severity,
                    description,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, 'Open', ?)
            """, (
                signature,
                threat["IP Address"],
                int(threat["Failed Attempts"]),
                threat["Severity"],
                description,
                str(threat["Window End"])
            ))

create_incidents(threats)

# ==========================================
# LOAD INCIDENTS
# ==========================================

def load_incidents():

    with sqlite3.connect(DB_PATH) as conn:

        return pd.read_sql_query(
            "SELECT * FROM incidents ORDER BY incident_id DESC",
            conn
        )

# ==========================================
# CUSTOM STYLING
# ==========================================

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

# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.title("🛡️ CyberShield")

st.sidebar.caption("Enterprise Security Monitoring")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Login Monitoring",
        "Threat Detection",
        "Incident Management",
        "Security Reports",
        "Database Overview"
    ]
)

st.sidebar.markdown("---")
st.sidebar.success("Security System Active")
st.sidebar.caption("Portfolio Simulation | Version 3")

# ==========================================
# DASHBOARD
# ==========================================

if page == "Dashboard":

    st.title("🛡️ CyberShield Security Dashboard")

    st.write(
        "Enterprise Cybersecurity Log Monitoring "
        "and Threat Detection Platform"
    )

    total = len(df)

    successful = len(
        df[df["Status"] == "Success"]
    )

    failed = len(
        df[df["Status"] == "Failed"]
    )

    incident_data = load_incidents()

    open_incidents = len(
        incident_data[incident_data["status"] == "Open"]
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Login Attempts", total)
    col2.metric("Successful Logins", successful)
    col3.metric("Failed Logins", failed)
    col4.metric("Open Incidents", open_incidents)

    st.markdown("---")

    left, right = st.columns(2)

    with left:

        st.subheader("Login Activity")

        chart_data = (
            df["Status"]
            .value_counts()
            .reset_index()
        )

        chart_data.columns = ["Status", "Count"]

        fig = px.pie(
            chart_data,
            names="Status",
            values="Count",
            title="Successful vs Failed Logins"
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:

        st.subheader("Threat Severity")

        if not threats.empty:

            severity_data = (
                threats["Severity"]
                .value_counts()
                .reset_index()
            )

            severity_data.columns = ["Severity", "Count"]

            fig = px.bar(
                severity_data,
                x="Severity",
                y="Count",
                title="Detected Threats"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        else:
            st.info("No threats detected.")

    st.subheader("Recent Login Activities")

    st.dataframe(
        df.sort_values(
            "Timestamp",
            ascending=False
        ).head(10),
        use_container_width=True
    )

# ==========================================
# LOGIN MONITORING
# ==========================================

elif page == "Login Monitoring":

    st.title("📋 Login Monitoring")

    col1, col2 = st.columns(2)

    with col1:

        status_filter = st.selectbox(
            "Login Status",
            ["All", "Success", "Failed"]
        )

    with col2:

        username_filter = st.selectbox(
            "Username",
            ["All"] + sorted(df["Username"].unique().tolist())
        )

    filtered = df.copy()

    if status_filter != "All":

        filtered = filtered[
            filtered["Status"] == status_filter
        ]

    if username_filter != "All":

        filtered = filtered[
            filtered["Username"] == username_filter
        ]

    st.metric("Matching Login Records", len(filtered))

    st.dataframe(
        filtered,
        use_container_width=True
    )

# ==========================================
# THREAT DETECTION
# ==========================================

elif page == "Threat Detection":

    st.title("🚨 Advanced Threat Detection")

    st.write(
        "Detection of repeated failed login attempts "
        "within a rolling 30-minute window."
    )

    if not threats.empty:

        st.warning("Suspicious login activity detected!")

        col1, col2, col3 = st.columns(3)

        col1.metric("Detected IPs", len(threats))

        col2.metric(
            "High/Critical Threats",
            len(threats[
                threats["Severity"].isin(["High", "Critical"])
            ])
        )

        col3.metric(
            "Maximum Failed Attempts",
            int(threats["Failed Attempts"].max())
        )

        st.subheader("Threat Details")

        st.dataframe(
            threats,
            use_container_width=True
        )

        fig = px.bar(
            threats,
            x="IP Address",
            y="Failed Attempts",
            color="Severity",
            title="Failed Login Attempts by IP"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:

        st.success("No suspicious login activity detected.")

    st.info(
        "Detection threshold: 5 or more failed login "
        "attempts from one IP within 30 minutes."
    )

# ==========================================
# INCIDENT MANAGEMENT
# ==========================================

elif page == "Incident Management":

    st.title("🚨 Incident Management")

    incidents = load_incidents()

    if incidents.empty:

        st.success("No security incidents detected.")

    else:

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Incidents", len(incidents))

        col2.metric(
            "Open",
            len(incidents[incidents["status"] == "Open"])
        )

        col3.metric(
            "Resolved",
            len(incidents[incidents["status"] == "Resolved"])
        )

        st.subheader("Incident Register")

        st.dataframe(
            incidents,
            use_container_width=True
        )

        st.markdown("---")

        st.subheader("Update Incident Status")

        incident_ids = incidents["incident_id"].tolist()

        selected_id = st.selectbox(
            "Select Incident ID",
            incident_ids
        )

        current_status = incidents.loc[
            incidents["incident_id"] == selected_id,
            "status"
        ].iloc[0]

        new_status = st.selectbox(
            "New Status",
            ["Open", "Investigating", "Resolved"],
            index=[
                "Open",
                "Investigating",
                "Resolved"
            ].index(current_status)
        )

        if st.button("Update Incident"):

            with sqlite3.connect(DB_PATH) as conn:

                conn.execute("""
                    UPDATE incidents
                    SET status = ?
                    WHERE incident_id = ?
                """, (new_status, selected_id))

            st.success("Incident status updated!")

            st.rerun()

# ==========================================
# SECURITY REPORTS
# ==========================================

elif page == "Security Reports":

    st.title("📊 Security Reports")

    st.subheader("Login Statistics")

    total = len(df)

    successful = len(
        df[df["Status"] == "Success"]
    )

    failed = len(
        df[df["Status"] == "Failed"]
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Records", total)
    col2.metric("Successful", successful)
    col3.metric("Failed", failed)

    st.markdown("---")

    st.subheader("Download Reports")

    login_csv = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Login Report",
        login_csv,
        "cybershield_login_report.csv",
        "text/csv"
    )

    incident_data = load_incidents()

    incident_csv = incident_data.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Incident Report",
        incident_csv,
        "cybershield_incident_report.csv",
        "text/csv"
    )

    threat_csv = threats.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Threat Report",
        threat_csv,
        "cybershield_threat_report.csv",
        "text/csv"
    )

# ==========================================
# DATABASE OVERVIEW
# ==========================================

elif page == "Database Overview":

    st.title("🗄️ Database Overview")

    st.write(
        "CyberShield uses SQLite to store login records "
        "and detected security incidents."
    )

    with sqlite3.connect(DB_PATH) as conn:

        log_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM login_logs",
            conn
        ).iloc[0, 0]

        incident_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM incidents",
            conn
        ).iloc[0, 0]

    col1, col2 = st.columns(2)

    col1.metric("Stored Login Records", log_count)

    col2.metric("Stored Incidents", incident_count)

    st.success("SQLite database initialized successfully.")

    st.caption(
        "Database file: cybershield.db"
    )
