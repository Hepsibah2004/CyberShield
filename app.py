import streamlit as st
import pandas as pd
import plotly.express as px
import sqlite3
import hashlib
from datetime import datetime, timedelta
from pathlib import Path


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="CyberShield | Security Monitoring",
    page_icon="🛡️",
    layout="wide"
)


# --------------------------------------------------
# CUSTOM DESIGN
# --------------------------------------------------

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #ffffff;
}

[data-testid="stSidebar"] {
    background-color: #111827;
}

h1, h2, h3 {
    color: #38bdf8;
}

.metric-card {
    background-color: #1e293b;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #334155;
}

div[data-testid="stMetric"] {
    background-color: #1e293b;
    padding: 15px;
    border-radius: 10px;
}

</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# DATABASE SETUP
# --------------------------------------------------

DB_FILE = "cybershield.db"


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

        # Check existing database columns
        columns = [
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(login_logs)"
            ).fetchall()
        ]

        # Add missing log_id column to older databases
        if "log_id" not in columns:

            conn.execute("""
            ALTER TABLE login_logs
            ADD COLUMN log_id TEXT
            """)

            conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_login_logs_log_id
            ON login_logs(log_id)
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


initialize_database()

# --------------------------------------------------
# LOAD CSV DATASET
# --------------------------------------------------

@st.cache_data
def load_data():

    file_path = Path("sample_login_logs.csv")

    if not file_path.exists():
        return pd.DataFrame()

    df = pd.read_csv(file_path)

    required_columns = [
        "timestamp",
        "user",
        "ip_address",
        "status"
    ]

    if not all(column in df.columns for column in required_columns):
        return pd.DataFrame()

    df = df.rename(columns={
        "timestamp": "Timestamp",
        "user": "Username",
        "ip_address": "IP Address",
        "status": "Status"
    })

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        errors="coerce"
    )

    df["Username"] = df["Username"].astype(str)
    df["IP Address"] = df["IP Address"].astype(str)

    df["Status"] = (
        df["Status"]
        .astype(str)
        .str.strip()
        .str.capitalize()
    )

    df = df.dropna(subset=["Timestamp"])

    df = df[
        df["Status"].isin(["Success", "Failed"])
    ]

    return df


df = load_data()


if df.empty:

    st.error(
        "Dataset not found or invalid. "
        "Please check that sample_login_logs.csv "
        "is uploaded in the repository root."
    )

    st.stop()


# --------------------------------------------------
# SAVE LOGIN LOGS TO DATABASE
# --------------------------------------------------

def save_logs(data):

    with get_connection() as conn:

        for _, row in data.iterrows():

            raw_key = (
                str(row["Timestamp"])
                + str(row["Username"])
                + str(row["IP Address"])
                + str(row["Status"])
            )

            log_id = hashlib.sha256(
                raw_key.encode()
            ).hexdigest()

            conn.execute("""
            INSERT OR IGNORE INTO login_logs
            (log_id, timestamp, username, ip_address, status)
            VALUES (?, ?, ?, ?, ?)
            """, (
                log_id,
                str(row["Timestamp"]),
                row["Username"],
                row["IP Address"],
                row["Status"]
            ))


save_logs(df)


# --------------------------------------------------
# THREAT DETECTION ENGINE
# --------------------------------------------------

def detect_threats(data):

    failed = data[
        data["Status"] == "Failed"
    ].copy()

    threats = []

    for ip, group in failed.groupby("IP Address"):

        times = pd.to_datetime(
            group["Timestamp"],
            errors="coerce"
        ).dropna().sort_values()

        if times.empty:
            continue

        time_series = pd.Series(
            1,
            index=pd.DatetimeIndex(times)
        )

        rolling_counts = time_series.rolling(
            "30min"
        ).sum()

        max_attempts = int(
            rolling_counts.max()
        )

        if max_attempts >= 5:

            end_time = rolling_counts.idxmax()

            if max_attempts >= 10:
                severity = "Critical"

            elif max_attempts >= 7:
                severity = "High"

            else:
                severity = "Medium"

            start_time = (
                end_time - pd.Timedelta(minutes=30)
            )

            threats.append({
                "IP Address": ip,
                "Failed Attempts": max_attempts,
                "Severity": severity,
                "Window Start": start_time,
                "Window End": end_time
            })

    return pd.DataFrame(
        threats,
        columns=[
            "IP Address",
            "Failed Attempts",
            "Severity",
            "Window Start",
            "Window End"
        ]
    )


threats = detect_threats(df)


# --------------------------------------------------
# AUTOMATIC INCIDENT CREATION
# --------------------------------------------------

def create_incidents(threat_data):

    if threat_data.empty:
        return

    with get_connection() as conn:

        for _, row in threat_data.iterrows():

            signature = (
                str(row["IP Address"])
                + "|"
                + str(row["Window End"])
            )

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
            VALUES (?, ?, ?, ?, ?, ?)
            """, (
                signature,
                row["IP Address"],
                int(row["Failed Attempts"]),
                row["Severity"],
                "Open",
                datetime.now().isoformat()
            ))


create_incidents(threats)


# --------------------------------------------------
# SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.title("🛡️ CyberShield")

st.sidebar.caption(
    "Enterprise Security Monitoring Platform"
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

st.sidebar.success("System Status: Active")

st.sidebar.info(
    "Monitoring synthetic cybersecurity login data."
)


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

if page == "Dashboard":

    st.title("🛡️ CyberShield Dashboard")

    st.write(
        "Enterprise Cybersecurity Log Monitoring "
        "and Threat Detection System"
    )

    total_logs = len(df)

    successful = len(
        df[df["Status"] == "Success"]
    )

    failed = len(
        df[df["Status"] == "Failed"]
    )

    threat_count = len(threats)

    critical_count = (
        len(threats[threats["Severity"] == "Critical"])
        if not threats.empty else 0
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Login Events", f"{total_logs:,}")
    col2.metric("Successful Logins", f"{successful:,}")
    col3.metric("Failed Logins", f"{failed:,}")
    col4.metric("Detected Threats", threat_count)

    st.markdown("---")

    left, right = st.columns(2)

    with left:

        st.subheader("Login Activity Distribution")

        status_counts = df["Status"].value_counts().reset_index()

        status_counts.columns = [
            "Status",
            "Count"
        ]

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.5,
            title="Successful vs Failed Logins"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    with right:

        st.subheader("Threat Severity Distribution")

        if not threats.empty:

            severity_counts = (
                threats["Severity"]
                .value_counts()
                .reset_index()
            )

            severity_counts.columns = [
                "Severity",
                "Count"
            ]

            fig = px.bar(
                severity_counts,
                x="Severity",
                y="Count",
                title="Detected Threat Levels"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        else:

            st.info(
                "No suspicious IP activity detected "
                "in the current dataset."
            )

    st.markdown("---")

    st.subheader("Recent Login Activities")

    recent = df.sort_values(
        "Timestamp",
        ascending=False
    ).head(10)

    st.dataframe(
        recent,
        use_container_width=True,
        hide_index=True
    )


# --------------------------------------------------
# LOGIN MONITORING
# --------------------------------------------------

elif page == "Login Monitoring":

    st.title("Login Monitoring")

    st.write(
        "Search and filter authentication activity."
    )

    status_filter = st.selectbox(
        "Filter by Status",
        ["All", "Success", "Failed"]
    )

    search_ip = st.text_input(
        "Search IP Address"
    )

    filtered = df.copy()

    if status_filter != "All":

        filtered = filtered[
            filtered["Status"] == status_filter
        ]

    if search_ip:

        filtered = filtered[
            filtered["IP Address"].str.contains(
                search_ip,
                case=False,
                na=False
            )
        ]

    st.metric(
        "Matching Login Events",
        len(filtered)
    )

    st.dataframe(
        filtered.sort_values(
            "Timestamp",
            ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )


# --------------------------------------------------
# THREAT DETECTION
# --------------------------------------------------

elif page == "Threat Detection":

    st.title("Advanced Threat Detection")

    st.write(
        "Detects IP addresses with at least "
        "5 failed login attempts within a rolling "
        "30-minute window."
    )

    st.info(
        "Severity: Medium = 5–6 attempts | "
        "High = 7–9 attempts | "
        "Critical = 10 or more attempts."
    )

    if threats.empty:

        st.success(
            "No threats detected in the current dataset."
        )

        st.caption(
            "This does not prove that the environment "
            "is attack-free. The dataset contains "
            "synthetic login events."
        )

    else:

        st.metric(
            "Total Detected Threats",
            len(threats)
        )

        st.dataframe(
            threats.sort_values(
                "Failed Attempts",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Threat Severity")

        severity_counts = (
            threats["Severity"]
            .value_counts()
            .reset_index()
        )

        severity_counts.columns = [
            "Severity",
            "Count"
        ]

        fig = px.bar(
            severity_counts,
            x="Severity",
            y="Count",
            title="Threat Severity Analysis"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )


# --------------------------------------------------
# INCIDENT MANAGEMENT
# --------------------------------------------------

elif page == "Incident Management":

    st.title("Incident Management")

    st.write(
        "Review detected incidents and update "
        "their investigation status."
    )

    with get_connection() as conn:

        incidents = pd.read_sql_query(
            "SELECT * FROM incidents ORDER BY id DESC",
            conn
        )

    if incidents.empty:

        st.info(
            "No incidents have been created yet."
        )

    else:

        open_count = len(
            incidents[incidents["status"] == "Open"]
        )

        investigating_count = len(
            incidents[
                incidents["status"] == "Investigating"
            ]
        )

        resolved_count = len(
            incidents[
                incidents["status"] == "Resolved"
            ]
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Open", open_count)
        col2.metric("Investigating", investigating_count)
        col3.metric("Resolved", resolved_count)

        st.dataframe(
            incidents,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("---")

        st.subheader("Update Incident Status")

        incident_ids = incidents["id"].tolist()

        selected_id = st.selectbox(
            "Select Incident ID",
            incident_ids
        )

        new_status = st.selectbox(
            "New Status",
            [
                "Open",
                "Investigating",
                "Resolved"
            ]
        )

        if st.button("Update Incident"):

            with get_connection() as conn:

                conn.execute("""
                UPDATE incidents
                SET status = ?
                WHERE id = ?
                """, (
                    new_status,
                    selected_id
                ))

            st.success(
                "Incident status updated successfully."
            )

            st.rerun()


# --------------------------------------------------
# SECURITY REPORTS
# --------------------------------------------------

elif page == "Security Reports":

    st.title("Security Reports")

    st.write(
        "Download cybersecurity monitoring reports."
    )

    st.subheader("Login Activity Report")

    login_csv = df.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Login Logs CSV",
        login_csv,
        file_name="cybershield_login_logs.csv",
        mime="text/csv"
    )

    st.markdown("---")

    st.subheader("Threat Detection Report")

    threat_csv = threats.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Threat Report CSV",
        threat_csv,
        file_name="cybershield_threat_report.csv",
        mime="text/csv"
    )

    st.markdown("---")

    st.subheader("Incident Report")

    with get_connection() as conn:

        incident_data = pd.read_sql_query(
            "SELECT * FROM incidents",
            conn
        )

    incident_csv = incident_data.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "Download Incident Report CSV",
        incident_csv,
        file_name="cybershield_incident_report.csv",
        mime="text/csv"
    )


# --------------------------------------------------
# DATABASE OVERVIEW
# --------------------------------------------------

elif page == "Database Overview":

    st.title("Database Overview")

    st.write(
        "Overview of the SQLite database "
        "used by CyberShield."
    )

    with get_connection() as conn:

        log_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM login_logs",
            conn
        ).iloc[0]["total"]

        incident_count = pd.read_sql_query(
            "SELECT COUNT(*) AS total FROM incidents",
            conn
        ).iloc[0]["total"]

        recent_logs = pd.read_sql_query(
            """
            SELECT timestamp, username, ip_address, status
            FROM login_logs
            ORDER BY timestamp DESC
            LIMIT 10
            """,
            conn
        )

    col1, col2 = st.columns(2)

    col1.metric(
        "Stored Login Records",
        f"{log_count:,}"
    )

    col2.metric(
        "Stored Incidents",
        f"{incident_count:,}"
    )

    st.subheader("Recent Database Records")

    st.dataframe(
        recent_logs,
        use_container_width=True,
        hide_index=True
    )


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.markdown("---")

st.caption(
    "CyberShield | Educational Cybersecurity Portfolio Project "
    "| Uses synthetic demonstration data"
)
