import streamlit as st
import pandas as pd
import plotly.express as px
import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime

# =====================================================
# PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="CyberShield | Security Monitoring",
    page_icon="🛡️",
    layout="wide"
)

BASE_DIR = Path(__file__).resolve().parent
CSV_FILE = BASE_DIR / "sample_login_logs.csv"
DB_FILE = BASE_DIR / "cybershield_v2.db"

# =====================================================
# CUSTOM DESIGN
# =====================================================

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

section[data-testid="stSidebar"] {
    background-color: #111827;
}

h1, h2, h3 {
    color: #38bdf8;
}

.metric-card {
    background-color: #172033;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #263449;
}

div[data-testid="stMetric"] {
    background-color: #172033;
    padding: 15px;
    border-radius: 10px;
    border: 1px solid #263449;
}

div[data-testid="stMetricLabel"] {
    color: #94a3b8;
}

div[data-testid="stMetricValue"] {
    color: #38bdf8;
}

.stButton button {
    background-color: #0284c7;
    color: white;
    border-radius: 8px;
}
</style>
""", unsafe_allow_html=True)


# =====================================================
# DATABASE CONNECTION
# =====================================================

def get_connection():
    return sqlite3.connect(DB_FILE)


def initialize_database():

    with get_connection() as conn:

        conn.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            log_id TEXT PRIMARY KEY,
            timestamp TEXT,
            username TEXT,
            ip_address TEXT,
            status TEXT
        )
        """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            signature TEXT UNIQUE,
            ip_address TEXT,
            failed_attempts INTEGER,
            severity TEXT,
            status TEXT DEFAULT 'Open',
            created_at TEXT
        )
        """)

        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_timestamp
        ON login_logs(timestamp)
        """)

        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_incident_status
        ON incidents(status)
        """)


initialize_database()


# =====================================================
# LOAD LOGIN DATA
# =====================================================

def load_data():

    if not CSV_FILE.exists():

        st.error(
            "sample_login_logs.csv was not found. "
            "Please upload it into the same folder as app.py."
        )

        st.stop()

    try:
        data = pd.read_csv(CSV_FILE)

    except Exception as error:

        st.error(f"Could not read CSV file: {error}")
        st.stop()

    required_columns = [
        "timestamp",
        "user",
        "ip_address",
        "status"
    ]

    missing_columns = [
        column for column in required_columns
        if column not in data.columns
    ]

    if missing_columns:

        st.error(
            f"CSV is missing these columns: {missing_columns}"
        )

        st.stop()

    data = data[required_columns].copy()

    data["timestamp"] = pd.to_datetime(
        data["timestamp"],
        errors="coerce"
    )

    data["user"] = data["user"].astype(str).str.strip()

    data["ip_address"] = (
        data["ip_address"].astype(str).str.strip()
    )

    data["status"] = (
        data["status"].astype(str).str.strip().str.title()
    )

    data["status"] = data["status"].replace({
        "Failure": "Failed",
        "Fail": "Failed",
        "Success": "Success"
    })

    data = data.dropna(
        subset=["timestamp", "ip_address"]
    )

    data = data[
        data["status"].isin(["Success", "Failed"])
    ]

    return data.sort_values("timestamp").reset_index(drop=True)


# =====================================================
# SAVE LOGIN RECORDS TO DATABASE
# =====================================================

def save_logs(data):

    records = []

    for row_number, (_, row) in enumerate(data.iterrows()):

        timestamp = row["timestamp"].isoformat()

        username = str(row["user"])
        ip_address = str(row["ip_address"])
        status = str(row["status"])

        raw_key = (
            f"{row_number}|{timestamp}|"
            f"{username}|{ip_address}|{status}"
        )

        log_id = hashlib.sha256(
            raw_key.encode()
        ).hexdigest()

        records.append((
            log_id,
            timestamp,
            username,
            ip_address,
            status
        ))

    with get_connection() as conn:

        conn.executemany("""
        INSERT OR IGNORE INTO login_logs
        (log_id, timestamp, username, ip_address, status)
        VALUES (?, ?, ?, ?, ?)
        """, records)


# =====================================================
# THREAT DETECTION
# =====================================================

def detect_threats(data):

    failed_logs = data[
        data["status"] == "Failed"
    ].copy()

    if failed_logs.empty:
        return pd.DataFrame()

    results = []

    for ip_address, group in failed_logs.groupby("ip_address"):

        group = group.sort_values("timestamp").copy()

        time_series = pd.Series(
            1,
            index=pd.DatetimeIndex(group["timestamp"])
        )

        rolling_counts = (
            time_series.rolling("30min").sum()
        )

        group["failed_attempts"] = (
            rolling_counts.to_numpy()
        )

        detected = group[
            group["failed_attempts"] >= 5
        ].copy()

        if not detected.empty:

            results.append(detected)

    if not results:
        return pd.DataFrame()

    threats = pd.concat(
        results,
        ignore_index=True
    )

    threats["severity"] = threats[
        "failed_attempts"
    ].apply(
        lambda count:
        "Critical" if count >= 10
        else "High" if count >= 7
        else "Medium"
    )

    return threats.sort_values(
        "failed_attempts",
        ascending=False
    ).reset_index(drop=True)


# =====================================================
# AUTOMATIC INCIDENT CREATION
# =====================================================

def create_incidents(threats):

    if threats.empty:
        return

    # Create one incident per IP address per day.
    incidents = threats.copy()

    incidents["date"] = (
        incidents["timestamp"].dt.strftime("%Y-%m-%d")
    )

    grouped = incidents.groupby(
        ["ip_address", "date"]
    )

    with get_connection() as conn:

        for (ip_address, date), group in grouped:

            failed_attempts = int(
                group["failed_attempts"].max()
            )

            if failed_attempts >= 10:
                severity = "Critical"

            elif failed_attempts >= 7:
                severity = "High"

            else:
                severity = "Medium"

            signature = hashlib.sha256(
                f"{ip_address}|{date}".encode()
            ).hexdigest()

            conn.execute("""
            INSERT OR IGNORE INTO incidents
            (
                signature,
                ip_address,
                failed_attempts,
                severity,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, 'Open', ?)
            """, (
                signature,
                ip_address,
                failed_attempts,
                severity,
                datetime.now().isoformat()
            ))


# =====================================================
# LOAD INCIDENTS
# =====================================================

def load_incidents():

    with get_connection() as conn:

        return pd.read_sql_query(
            """
            SELECT *
            FROM incidents
            ORDER BY id DESC
            """,
            conn
        )


# =====================================================
# INITIAL DATA PROCESSING
# =====================================================

data = load_data()

save_logs(data)

threats = detect_threats(data)

create_incidents(threats)


# =====================================================
# SIDEBAR NAVIGATION
# =====================================================

st.sidebar.title("🛡️ CyberShield")

st.sidebar.caption(
    "Enterprise Cybersecurity Monitoring"
)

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

st.sidebar.info(
    "Demonstration project using synthetic cybersecurity login data."
)


# =====================================================
# DASHBOARD
# =====================================================

if page == "Dashboard":

    st.title("🛡️ CyberShield Dashboard")

    st.caption(
        "Enterprise Login Security Monitoring & Threat Detection"
    )

    total_logs = len(data)

    successful = len(
        data[data["status"] == "Success"]
    )

    failed = len(
        data[data["status"] == "Failed"]
    )

    total_threats = len(threats)

    total_incidents = len(load_incidents())

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Logins", f"{total_logs:,}")

    col2.metric("Successful", f"{successful:,}")

    col3.metric("Failed", f"{failed:,}")

    col4.metric("Threat Events", f"{total_threats:,}")

    col5.metric("Incidents", f"{total_incidents:,}")

    st.markdown("---")

    left, right = st.columns(2)

    with left:

        st.subheader("Login Status Distribution")

        status_counts = (
            data["status"].value_counts().reset_index()
        )

        status_counts.columns = [
            "Status",
            "Count"
        ]

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.5
        )

        st.plotly_chart(
            fig,
            width="stretch"
        )

    with right:

        st.subheader("Login Activity")

        activity = (
            data.groupby(
                data["timestamp"].dt.date
            ).size().reset_index(name="Logins")
        )

        activity.columns = [
            "Date",
            "Logins"
        ]

        fig = px.line(
            activity,
            x="Date",
            y="Logins",
            markers=True
        )

        st.plotly_chart(
            fig,
            width="stretch"
        )

    st.markdown("---")

    st.subheader("Recent Login Activity")

    st.dataframe(
        data.sort_values(
            "timestamp",
            ascending=False
        ).head(10),
        width="stretch",
        hide_index=True
    )

    st.caption(
        "Threat detection identifies five or more failed login "
        "attempts from the same IP address within a rolling "
        "30-minute window."
    )


# =====================================================
# LOGIN MONITORING
# =====================================================

elif page == "Login Monitoring":

    st.title("Login Monitoring")

    st.write(
        "Monitor successful and failed login attempts."
    )

    col1, col2 = st.columns(2)

    with col1:

        selected_status = st.selectbox(
            "Filter by Status",
            [
                "All",
                "Success",
                "Failed"
            ]
        )

    with col2:

        ip_search = st.text_input(
            "Search IP Address"
        )

    filtered = data.copy()

    if selected_status != "All":

        filtered = filtered[
            filtered["status"] == selected_status
        ]

    if ip_search:

        filtered = filtered[
            filtered["ip_address"].str.contains(
                ip_search,
                case=False,
                na=False
            )
        ]

    st.metric(
        "Matching Records",
        len(filtered)
    )

    st.dataframe(
        filtered,
        width="stretch",
        hide_index=True
    )

    csv_data = filtered.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Login Logs",
        data=csv_data,
        file_name="cybershield_login_logs.csv",
        mime="text/csv"
    )


# =====================================================
# THREAT DETECTION
# =====================================================

elif page == "Threat Detection":

    st.title("Advanced Threat Detection")

    st.write(
        "Detect repeated failed login attempts from suspicious IP addresses."
    )

    st.info(
        "Detection rule: Five or more failed login attempts "
        "from the same IP address within a rolling 30-minute window."
    )

    if threats.empty:

        st.success(
            "No suspicious login patterns were detected "
            "in the current dataset."
        )

        st.caption(
            "The demonstration dataset is synthetic. "
            "It may not contain repeated failed-login sequences."
        )

    else:

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Detected Events",
            len(threats)
        )

        col2.metric(
            "Suspicious IPs",
            threats["ip_address"].nunique()
        )

        col3.metric(
            "Highest Failed Attempts",
            int(threats["failed_attempts"].max())
        )

        st.markdown("---")

        st.subheader("Threat Severity Distribution")

        severity_counts = (
            threats["severity"].value_counts().reset_index()
        )

        severity_counts.columns = [
            "Severity",
            "Count"
        ]

        fig = px.bar(
            severity_counts,
            x="Severity",
            y="Count",
            color="Severity",
            title="Detected Threat Events"
        )

        st.plotly_chart(
            fig,
            width="stretch"
        )

        st.subheader("Detected Suspicious Activity")

        st.dataframe(
            threats[
                [
                    "timestamp",
                    "user",
                    "ip_address",
                    "failed_attempts",
                    "severity"
                ]
            ],
            width="stretch",
            hide_index=True
        )


# =====================================================
# INCIDENT MANAGEMENT
# =====================================================

elif page == "Incident Management":

    st.title("Incident Management")

    st.write(
        "Review incidents and update their investigation status."
    )

    incidents = load_incidents()

    if incidents.empty:

        st.success(
            "No incidents have been created yet."
        )

    else:

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Total Incidents",
            len(incidents)
        )

        col2.metric(
            "Open Incidents",
            len(
                incidents[
                    incidents["status"] == "Open"
                ]
            )
        )

        col3.metric(
            "Resolved Incidents",
            len(
                incidents[
                    incidents["status"] == "Resolved"
                ]
            )
        )

        st.markdown("---")

        st.subheader("Incident Records")

        st.dataframe(
            incidents,
            width="stretch",
            hide_index=True
        )

        st.markdown("---")

        st.subheader("Update Incident Status")

        incident_options = incidents["id"].tolist()

        selected_id = st.selectbox(
            "Select Incident ID",
            incident_options
        )

        selected_incident = incidents[
            incidents["id"] == selected_id
        ].iloc[0]

        st.write(
            f"IP Address: {selected_incident['ip_address']}"
        )

        st.write(
            f"Severity: {selected_incident['severity']}"
        )

        new_status = st.selectbox(
            "New Status",
            [
                "Open",
                "Investigating",
                "Resolved"
            ],
            index=[
                "Open",
                "Investigating",
                "Resolved"
            ].index(selected_incident["status"])
        )

        if st.button("Update Incident"):

            with get_connection() as conn:

                conn.execute(
                    """
                    UPDATE incidents
                    SET status = ?
                    WHERE id = ?
                    """,
                    (new_status, selected_id)
                )

            st.success(
                "Incident status updated successfully."
            )

            st.rerun()


# =====================================================
# SECURITY REPORTS
# =====================================================

elif page == "Security Reports":

    st.title("Security Reports")

    st.write(
        "Download cybersecurity monitoring reports."
    )

    incidents = load_incidents()

    st.subheader("Login Activity Report")

    login_csv = data.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Login Activity CSV",
        login_csv,
        "login_activity_report.csv",
        "text/csv"
    )

    st.markdown("---")

    st.subheader("Threat Detection Report")

    if threats.empty:

        st.warning(
            "There are no detected threats to export."
        )

    else:

        threat_csv = threats.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "Download Threat Report",
            threat_csv,
            "threat_detection_report.csv",
            "text/csv"
        )

    st.markdown("---")

    st.subheader("Incident Report")

    if incidents.empty:

        st.warning(
            "There are no incidents to export."
        )

    else:

        incident_csv = incidents.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "Download Incident Report",
            incident_csv,
            "incident_report.csv",
            "text/csv"
        )


# =====================================================
# DATABASE OVERVIEW
# =====================================================

elif page == "Database Overview":

    st.title("Database Overview")

    st.write(
        "View the records stored in the CyberShield SQLite database."
    )

    with get_connection() as conn:

        login_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM login_logs",
            conn
        ).iloc[0]["total"]

        incident_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM incidents",
            conn
        ).iloc[0]["total"]

        recent_logs = pd.read_sql_query(
            """
            SELECT *
            FROM login_logs
            ORDER BY timestamp DESC
            LIMIT 20
            """,
            conn
        )

    col1, col2 = st.columns(2)

    col1.metric(
        "Stored Login Records",
        f"{login_count:,}"
    )

    col2.metric(
        "Stored Incidents",
        f"{incident_count:,}"
    )

    st.markdown("---")

    st.subheader("Recent Database Records")

    st.dataframe(
        recent_logs,
        width="stretch",
        hide_index=True
    )

    st.caption(
        "Database: cybershield_v2.db"
    )


# =====================================================
# FOOTER
# =====================================================

st.markdown("---")

st.markdown(
    """
    <div style="text-align:center; color:#64748b;">
        CyberShield | Cybersecurity Monitoring Portfolio Project
        <br>
        Built with Python, Streamlit, Pandas, Plotly and SQLite
    </div>
    """,
    unsafe_allow_html=True
)
