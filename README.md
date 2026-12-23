# 🛡️ CyberShield – Enterprise Cybersecurity Log Monitoring & Threat Detection

CyberShield is a Python-based cybersecurity monitoring and threat detection application designed to analyze login activity, identify suspicious authentication patterns, and manage security incidents.

The project demonstrates how security teams can monitor login events and investigate potentially suspicious activities through an interactive dashboard.

## 🚀 Live Application

[Open CyberShield Dashboard](https://cybershield-inhg98mkw3m45vb6ueidvy.streamlit.app/)

## 📌 Project Overview

CyberShield analyzes login records and identifies potentially suspicious behavior using a rolling time-window detection approach.

It provides a centralized dashboard for monitoring authentication activity, detecting repeated failed login attempts, tracking incidents, and generating security reports.

**Note:** This is an educational portfolio project using synthetic demonstration data. It is not a production SIEM platform.

## ✨ Key Features

### 1. Security Dashboard
- Total login activity.
- Successful and failed login statistics.
- Detected threat events.
- Incident statistics.
- Login activity visualizations.

### 2. Login Monitoring
- Monitor successful login attempts.
- Track failed authentication attempts.
- Search and filter login records.
- Export login activity as CSV.

### 3. Threat Detection
- Identify repeated failed login attempts.
- Analyze authentication activity within a rolling 30-minute window.
- Identify suspicious IP addresses.
- Classify detected activity into Medium, High, and Critical severity levels.

### 4. Incident Management
- Automatically create security incidents.
- View incident records.
- Track incident severity.
- Update incident status:
  - Open
  - Investigating
  - Resolved

### 5. Security Reports
- Download login activity reports.
- Download threat detection reports.
- Download incident reports.

### 6. Database Management
- Store login records using SQLite.
- Store security incident information.
- View stored database records.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Interactive web application |
| Pandas | Data processing and analysis |
| Plotly | Data visualization |
| SQLite | Database management |
| CSV | Login event dataset |
| GitHub | Version control |
| Streamlit Community Cloud | Application deployment |

## 🏗️ System Architecture

The application follows this workflow:

```text
Synthetic Login Dataset
          |
          v
     Data Loading
          |
          v
   Data Processing
          |
          v
  Login Monitoring
          |
          v
   Threat Detection
          |
          v
  Incident Creation
          |
          v
   SQLite Database
          |
          v
  Security Dashboard
          |
          v
    CSV Reports
```

## 🔍 Threat Detection Methodology

CyberShield uses a rolling 30-minute time window to analyze failed login attempts.

**Detection rule:**

Five or more failed login attempts from the same IP address within a rolling 30-minute window are flagged as suspicious activity.

**Severity classification:**

| Failed Attempts | Severity |
|---|---|
| 5–6 | Medium |
| 7–9 | High |
| 10 or more | Critical |

The application groups detected activity by IP address and date when creating incidents.

These are demonstration detection rules and are not a complete brute-force detection solution.

## 📊 Demonstration Dataset

The project uses a synthetic login dataset containing 5,000 records.

Dataset fields:

- `timestamp` – Login event timestamp.
- `user` – Username associated with the event.
- `ip_address` – IP address associated with the event.
- `status` – Successful or failed login status.

The dataset is generated for educational demonstration and does not represent real user activity or actual cyberattacks.

## 📁 Project Structure

```text
CyberShield/
│
├── app.py
├── requirements.txt
├── sample_login_logs.csv
└── README.md
```

The SQLite database is created by the application when it runs.

## ⚙️ Installation and Setup

### Step 1: Clone the repository

```bash
git clone https://github.com/Hepsibah2004/CyberShield.git
```

### Step 2: Navigate to the project folder

```bash
cd CyberShield
```

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Run the application

```bash
streamlit run app.py
```

## 🎯 Project Objectives

- Understand cybersecurity log monitoring.
- Analyze authentication activity.
- Identify suspicious login patterns.
- Implement basic rule-based threat detection.
- Manage security incidents.
- Visualize security-related data.
- Generate downloadable security reports.

## ⚠️ Limitations

- Uses synthetic demonstration data.
- Detection is based on predefined rules.
- Does not perform real-time network monitoring.
- Does not connect to enterprise security infrastructure.
- Does not provide machine-learning-based attack prediction.
- SQLite storage on the deployment platform is not guaranteed to persist across application restarts or redeployments.

## 👩‍💻 Developer

Developed as a cybersecurity portfolio project using Python, Streamlit, Pandas, Plotly, and SQLite.

## 📜 License

This project is available for educational and portfolio demonstration purposes.
