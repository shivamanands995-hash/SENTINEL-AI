
import streamlit as st
import requests
import pandas as pd
from streamlit_autorefresh import st_autorefresh

API_URL = "http://127.0.0.1:8000"

def get_risk_level(item):
    if item.get("prediction") != "threat":
        return "Low"

    severity = item.get("severity_score", 1)
    failed_logins = item.get("failed_login_count", 0)
    unique_ips = item.get("unique_ip_count", 1)

    if severity == 4 or failed_logins >= 10 or unique_ips >= 6:
        return "Critical"
    elif severity == 3 or failed_logins >= 6 or unique_ips >= 4:
        return "High"
    elif severity == 2 or failed_logins >= 3 or unique_ips >= 2:
        return "Medium"
    else:
        return "Low"

# Refresh dashboard every 30 seconds
st_autorefresh(
    interval=30 * 1000,
    key="sentinel_dashboard_refresh"
)

st.set_page_config(
    page_title="SENTINEL AI | Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SENTINEL AI")
st.subheader("AI-Powered Security Monitoring Platform")

st.divider()

st.info("Connecting to SENTINEL AI backend...")


def get_api_data(endpoint):
    try:
        response = requests.get(
            f"{API_URL}{endpoint}",
            timeout=5
        )
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        return None


health = get_api_data("/health")

if health and health.get("status") == "healthy":
    st.success("Backend connected successfully")
else:
    st.error("Backend is offline. Start the FastAPI server.")

st.divider()

st.header("Security Overview")

predictions_data = get_api_data("/api/v1/predictions")
events_data = get_api_data("/api/v1/events")
ip_activity_data = get_api_data("/api/v1/ip-activity")

total_predictions = (
    predictions_data.get("total", 0)
    if predictions_data else 0
)

total_events = (
    events_data.get("total", 0)
    if events_data else 0
)

threats = 0

if predictions_data:
    threats = sum(
        1 for item in predictions_data.get("predictions", [])
        if item.get("prediction") == "threat"
    )

col1, col2, col3 = st.columns(3)

col1.metric("Total Security Events", total_events)
col2.metric("Total Predictions", total_predictions)
col3.metric("Threats Detected", threats)

st.divider()

st.header("Threat Analytics")

if predictions_data and predictions_data.get("predictions"):

    prediction_rows = predictions_data["predictions"]

    # Count benign and threat predictions
    benign_count = sum(
        1 for item in prediction_rows
        if item.get("prediction") == "benign"
    )

    threat_count = sum(
        1 for item in prediction_rows
        if item.get("prediction") == "threat"
    )

    # Prediction distribution chart
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Threat Distribution")

        threat_chart = pd.DataFrame(
            {"Count": [benign_count, threat_count]},
            index=["Benign", "Threat"]
        )

        st.bar_chart(threat_chart)

    # Severity distribution chart
    with chart_col2:
        st.subheader("Severity Distribution")

        severity_counts = (
            pd.Series([
                item.get("severity_score")
                for item in prediction_rows
            ])
            .value_counts()
            .reindex([1, 2, 3, 4], fill_value=0)
            .sort_index()
        )

        severity_chart = pd.DataFrame(
            {"Count": severity_counts.values},
            index=["Low (1)", "Medium (2)", "High (3)", "Critical (4)"]
        )

        st.bar_chart(severity_chart)

else:
    st.info("Not enough prediction data for analytics yet.")


st.divider()

st.divider()

st.divider()
st.header("🔍 Run Live Threat Analysis")

with st.form("threat_analysis_form"):
    st.write("Enter security activity details:")

    severity_score = st.selectbox(
        "Severity Score",
        [1, 2, 3, 4],
        format_func=lambda x: {
            1: "Low (1)",
            2: "Medium (2)",
            3: "High (3)",
            4: "Critical (4)"
        }[x]
    )

    failed_login_count = st.number_input(
        "Failed Login Attempts",
        min_value=0,
        max_value=1000,
        value=0
    )

    unique_ip_count = st.number_input(
        "Unique IP Addresses",
        min_value=1,
        max_value=1000,
        value=1
    )

    unusual_hour = st.selectbox(
        "Unusual Login Time?",
        [0, 1],
        format_func=lambda x: "Yes" if x == 1 else "No"
    )

    submitted = st.form_submit_button("Analyze Security Activity")

    if submitted:
        payload = {
            "severity_score": severity_score,
            "failed_login_count": failed_login_count,
            "unique_ip_count": unique_ip_count,
            "unusual_hour": unusual_hour
        }

        try:
            response = requests.post(
                f"{API_URL}/api/v1/predict",
                json=payload,
                timeout=10
            )

            response.raise_for_status()
            result = response.json()["result"]

            if result["prediction"] == "threat":
                st.error("🚨 THREAT DETECTED")
            else:
                st.success("✅ BENIGN ACTIVITY")

            st.metric(
                "Model Confidence",
                f"{result['confidence'] * 100:.2f}%"
            )

            st.write("Prediction ID:", result["prediction_id"])

        except requests.RequestException as error:
            st.error(f"Prediction failed: {error}")



st.divider()
st.header("🎯 Threat Severity Overview")

if predictions_data and predictions_data.get("predictions"):
    prediction_rows = predictions_data["predictions"]

    risk_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for item in prediction_rows:
        risk_level = get_risk_level(item)
        risk_counts[risk_level] += 1

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("🔴 Critical Risk", risk_counts["Critical"])
    col2.metric("🟠 High Risk", risk_counts["High"])
    col3.metric("🟡 Medium Risk", risk_counts["Medium"])
    col4.metric("🟢 Low Risk", risk_counts["Low"])

    st.subheader("Risk Classification Details")

    for item in prediction_rows[:10]:
        risk = get_risk_level(item)

        with st.expander(
            f"{risk} Risk — {item.get('timestamp', 'Unknown time')}"
        ):
            st.write("Prediction:", item.get("prediction"))
            st.write("Severity:", item.get("severity_score"))
            st.write("Failed Logins:", item.get("failed_login_count"))
            st.write("Unique IPs:", item.get("unique_ip_count"))

else:
    st.info("No prediction data available for risk classification.")

st.header("🚨 Security Alerts")

if predictions_data and predictions_data.get("predictions"):

    threat_predictions = [
        item for item in predictions_data["predictions"]
        if item.get("prediction") == "threat"
    ]

    if threat_predictions:
        st.error(
            f"⚠️ {len(threat_predictions)} threat prediction(s) "
            "flagged by the ML model."
        )

        for item in threat_predictions[:5]:
            with st.expander(
                f"Threat prediction — "
                f"{item.get('timestamp', 'Unknown time')}"
            ):
                st.write(
                    f"**Severity score:** "
                    f"{item.get('severity_score')}"
                )
                st.write(
                    f"**Failed login count:** "
                    f"{item.get('failed_login_count')}"
                )
                st.write(
                    f"**Unique IP count:** "
                    f"{item.get('unique_ip_count')}"
                )
                st.write(
                    f"**Unusual hour:** "
                    f"{item.get('unusual_hour')}"
                )
                st.write(
                    f"**Model confidence:** "
                    f"{item.get('confidence')}"
                )
                st.write(
                    f"**Prediction ID:** "
                    f"{item.get('prediction_id')}"
                )
    else:
        st.success("No threat predictions currently recorded.")

else:
    st.info("No prediction data available yet.")


st.header("Recent Threat Predictions")

if predictions_data and predictions_data.get("predictions"):
    st.dataframe(
        predictions_data["predictions"],
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No prediction history available yet.")

st.divider()

st.divider()
st.header("🌐 IP & Login Activity Monitoring")

if predictions_data and predictions_data.get("predictions"):

    activity_rows = predictions_data["predictions"]

    total_failed_logins = sum(
        item.get("failed_login_count", 0)
        for item in activity_rows
    )

    max_unique_ips = max(
        (item.get("unique_ip_count", 0) for item in activity_rows),
        default=0
    )

    unusual_login_count = sum(
        1 for item in activity_rows
        if item.get("unusual_hour") == 1
    )

    high_ip_activity = sum(
        1 for item in activity_rows
        if item.get("unique_ip_count", 0) >= 4
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Prediction Records", len(activity_rows))
    col2.metric("Failed Login Attempts", total_failed_logins)
    col3.metric("Highest IP Count", max_unique_ips)
    col4.metric("Unusual-Hour Records", unusual_login_count)

    st.subheader("Login Activity Details")

    activity_table = []

    for item in activity_rows:
        activity_table.append({
            "Timestamp": item.get("timestamp"),
            "Failed Logins": item.get("failed_login_count"),
            "Unique IP Count": item.get("unique_ip_count"),
            "Unusual Hour": (
                "Yes" if item.get("unusual_hour") == 1 else "No"
            ),
            "Prediction": item.get("prediction")
        })

    st.dataframe(
        activity_table,
        use_container_width=True,
        hide_index=True
    )

    if high_ip_activity > 0:
        st.warning(
            f"{high_ip_activity} prediction record(s) "
            "reported 4 or more unique IPs."
        )

else:
    st.info("No prediction records available for activity monitoring.")

st.divider()
st.header("🖥️ Recorded IP Address Activity")

if ip_activity_data and ip_activity_data.get("activities"):

    ip_rows = ip_activity_data["activities"]

    st.metric(
        "Total Recorded IP Activities",
        ip_activity_data.get("total", 0)
    )

    st.dataframe(
        [
            {
                "Source IP": item.get("source_ip"),
                "Event Type": item.get("event_type"),
                "Failed Logins": item.get("failed_login_count"),
                "Severity": item.get("severity", "").upper(),
                "Description": item.get("description"),
                "Timestamp": item.get("timestamp")
            }
            for item in ip_rows
        ],
        use_container_width=True,
        hide_index=True
    )

    suspicious_ips = {
        item.get("source_ip")
        for item in ip_rows
        if item.get("severity", "").lower() in ["high", "critical"]
    }

    st.metric("Unique High-Risk IP Addresses", len(suspicious_ips))

    st.divider()
    st.subheader("🔎 IP Investigation Panel")

    search_ip = st.text_input(
        "Search Source IP Address",
        placeholder="Example: 127.0.0.1"
    )

    severity_filter = st.selectbox(
        "Filter by Severity",
        ["All", "Low", "Medium", "High", "Critical"]
    )

    filtered_ips = ip_rows

    if search_ip.strip():
        filtered_ips = [
            item for item in filtered_ips
            if search_ip.strip() in item.get("source_ip", "")
        ]

    if severity_filter != "All":
        filtered_ips = [
            item for item in filtered_ips
            if item.get("severity", "").lower()
            == severity_filter.lower()
        ]

    st.metric("Matching Activity Records", len(filtered_ips))

    if filtered_ips:
        st.dataframe(
            [
                {
                    "Source IP": item.get("source_ip"),
                    "Event Type": item.get("event_type"),
                    "Failed Logins": item.get("failed_login_count"),
                    "Severity": item.get("severity", "").upper(),
                    "Timestamp": item.get("timestamp")
                }
                for item in filtered_ips
            ],
            use_container_width=True,
            hide_index=True
        )

        failed_logins_by_ip = {}

        for item in filtered_ips:
            ip = item.get("source_ip")
            failed_logins_by_ip[ip] = (
                failed_logins_by_ip.get(ip, 0)
                + item.get("failed_login_count", 0)
            )

        st.subheader("Failed Login Attempts by IP")

        st.bar_chart(
            {
                "Failed Login Attempts": failed_logins_by_ip
            }
        )

    else:
        st.info("No matching IP activity records found.")


else:
    st.info("No IP activity records have been recorded yet.")

st.header("🕒 Security Event Timeline")

if events_data and events_data.get("events"):

    timeline_events = sorted(
        events_data["events"],
        key=lambda event: event.get("timestamp", ""),
        reverse=True
    )

    st.caption("Latest security events appear first.")

    for event in timeline_events[:10]:

        severity = event.get("severity", "low").lower()

        if severity == "critical":
            st.error(f"🔴 CRITICAL — {event.get('event_type', 'Unknown event')}")
        elif severity == "high":
            st.warning(f"🟠 HIGH — {event.get('event_type', 'Unknown event')}")
        elif severity == "medium":
            st.info(f"🟡 MEDIUM — {event.get('event_type', 'Unknown event')}")
        else:
            st.success(f"🟢 LOW — {event.get('event_type', 'Unknown event')}")

        with st.expander(
            f"{event.get('source', 'Unknown source')} | "
            f"{event.get('timestamp', 'Unknown time')}"
        ):
            st.write("**Event ID:**", event.get("event_id"))
            st.write("**Event Type:**", event.get("event_type"))
            st.write("**Source:**", event.get("source"))
            st.write("**Severity:**", severity.upper())
            st.write("**Description:**", event.get("description"))
            st.write("**Timestamp:**", event.get("timestamp"))

else:
    st.info("No security events available for the timeline.")

st.header("Recent Security Events")

if events_data and events_data.get("events"):
    st.dataframe(
        events_data["events"],
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No security events available yet.")
