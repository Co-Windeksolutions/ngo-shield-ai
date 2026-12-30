#!/usr/bin/env python3
"""
Dashboard for NGO Shield AI
"""

import os
from collections import Counter
from datetime import datetime, timedelta, timezone

import pandas as pd
import streamlit as st
from ngo_shield.llm import OllamaProvider
from ngo_shield.parser import parse_log_line
from ngo_shield.redact import get_redactor
from ngo_shield.rules import get_rule_engine

# Explanations are kept per session so they survive Streamlit reruns
if 'explanations' not in st.session_state:
    st.session_state.explanations = {}

def model_alert_for_explanation(alert):
    """Restrict alert metadata passed to an LLM to non-log fields."""
    return {key: alert[key] for key in ("rule_id", "severity", "description")}


def model_evidence_for_alert(alert):
    """Return only redacted, structured evidence for the explanation model."""
    redactor = get_redactor()
    redactor.reset_placeholders()
    return [redactor.redact_log_data_for_model(record) for record in alert["evidence"]]


def _save_status(database_url, alert_key, shown_status, select_key):
    """Runs on click. shown_status is what the page displayed, not a fresh read."""
    from ngo_shield.incidents import change_status

    chosen = st.session_state[select_key]
    if chosen == shown_status:
        return
    try:
        if not change_status(database_url, alert_key, shown_status, chosen):
            st.session_state.status_notice = (
                "Not saved: this alert changed while you were looking at it.")
    except Exception:
        st.session_state.status_notice = "Not saved: the database is unavailable."


def _attempt_login(database_url):
    from ngo_shield.auth import verify_login

    username = st.session_state.get("login_username", "")
    password = st.session_state.get("login_password", "")
    try:
        if verify_login(database_url, username, password):
            st.session_state["user"] = username
            st.session_state.pop("login_error", None)
        else:
            st.session_state["login_error"] = True
    except Exception:
        st.session_state["login_database_error"] = True
    finally:
        st.session_state.pop("login_password", None)


def _show_login_form(database_url):
    """A centred sign-in card. Fixed text only, so nothing from a log appears here."""
    if st.session_state.pop("login_database_error", False):
        st.error("Database unavailable. Please try again later.")
        return
    _, middle, _ = st.columns([1, 1.1, 1])
    with middle:
        st.space("large")
        st.title(":material/shield_lock: NGO Shield", text_alignment="center")
        st.caption("Security monitoring for small nonprofits", text_alignment="center")
        if st.session_state.pop("login_error", False):
            st.error("Invalid username or password.", icon=":material/error:")
        with st.form("login_form"):
            st.subheader("Sign in")
            st.text_input("Username", key="login_username", icon=":material/person:",
                          autocomplete="username")
            st.text_input("Password", type="password", key="login_password",
                          icon=":material/lock:", autocomplete="current-password")
            st.form_submit_button("Log in", on_click=_attempt_login,
                                  args=(database_url,), type="primary", width="stretch")
        st.caption("No account? Ask whoever runs this server to create one.",
                   text_alignment="center")


STATUSES = ("new", "investigating", "resolved")
STATUS_LABELS = {"new": ":blue[New]", "investigating": ":orange[Investigating]",
                 "resolved": ":green[Resolved]"}
SEVERITY_LABELS = {"High": ":red[High]", "Medium": ":orange[Medium]"}
TIME_RANGES = {"24 hours": timedelta(hours=24), "7 days": timedelta(days=7), "All": None}
REFRESH_SECONDS = 10


def _alert_time(alert):
    """When the first evidence line was logged."""
    times = [record["timestamp"] for record in alert["evidence"]]
    return min(times).astimezone(timezone.utc) if times else alert["created_at"]


def _has_year(moment):
    return moment.year > 2000  # classic syslog has no year and is stored as 2000


def _time_label(moment):
    return moment.strftime("%d %b %H:%M" if _has_year(moment) else "%d %b %H:%M (no year)")


def _show_tiles(alerts):
    counts = Counter(alert["status"] for alert in alerts)
    high_open = sum(a["severity"] == "High" and a["status"] != "resolved" for a in alerts)
    values = (("New", counts["new"]), ("Investigating", counts["investigating"]),
              ("High severity open", high_open), ("Resolved", counts["resolved"]))
    for column, (label, value) in zip(st.columns(4), values):
        column.metric(label, value, border=True)


def _show_chart(alerts):
    times = [t for t in (_alert_time(a) for a in alerts) if _has_year(t)]
    if not times:
        return
    by_day = max(times) - min(times) > timedelta(days=2)
    buckets = Counter(
        t.replace(hour=0 if by_day else t.hour, minute=0, second=0, microsecond=0)
        for t in times)
    st.caption(f"Alerts per {'day' if by_day else 'hour'} (UTC)")
    st.bar_chart(pd.DataFrame({"Alerts": list(buckets.values())}, index=[t.replace(tzinfo=None) for t in buckets]),
                 height=160)


def _show_alert(alert, database_url):
    """Details of the selected alert. Log text is only ever shown with st.text."""
    st.markdown(f"### {alert['rule_id']} - {alert['severity']}")
    st.write(f"**Description:** {alert['description']}")
    st.markdown(f"**Status:** {STATUS_LABELS[alert['status']]}")

    st.write("**Evidence**")
    with st.container(border=True):
        for record in alert["evidence"]:
            st.text(f"Line {record['line_id']}: {record['raw_text']}")

    # The status is part of the key, so a change made elsewhere resets the box
    select_key = f"incident_status_{alert['alert_key']}_{alert['status']}"
    st.selectbox("Status", options=STATUSES, index=STATUSES.index(alert["status"]),
                 key=select_key)

    key = f"saved_{alert['alert_key']}"
    if st.button("Explain with AI", key=key):
        with st.spinner("Generating AI explanation..."):
            try:
                st.session_state.explanations[key] = OllamaProvider(
                    base_url=os.environ.get("OLLAMA_URL", "http://localhost:11434")
                ).generate_explanation(
                    model_alert_for_explanation(alert), model_evidence_for_alert(alert)
                )
            except Exception:
                st.warning("AI explanation unavailable")
    st.button("Save status", key=f"save_status_{alert['alert_key']}",
              on_click=_save_status,
              args=(database_url, alert["alert_key"], alert["status"], select_key))

    explanation = st.session_state.explanations.get(key)
    if explanation:  # kept in the session, so it survives a refresh
        st.markdown("**AI-generated by llama3.2:3b. Check it against the log lines.**")
        st.text(f"Summary: {explanation.summary}")
        st.text(f"Confidence: {explanation.confidence}")
        st.write("**Next Steps:**")
        for step in explanation.next_steps:
            st.text(f"- {step}")

    st.write("**Status history**")
    if not alert["history"]:
        st.caption("No status changes yet.")
    for change in alert["history"]:
        st.caption(f"{change['old_status']} → {change['new_status']} "
                   f"at {change['changed_at']:%d %b %H:%M:%S %Z}")


@st.fragment(run_every=REFRESH_SECONDS)
def _show_saved_alerts(database_url):
    """Reads the database again every few seconds without reloading the page."""
    if not st.session_state.get("user"):
        return
    from ngo_shield.storage import Storage

    try:
        alerts = Storage(database_url).list_alerts()
    except Exception:
        st.error("Database unavailable. Please try again later.")
        return

    notice = st.session_state.pop("status_notice", None)
    if notice:
        st.warning(notice)

    st.subheader("Saved Security Alerts")
    st.caption(f"Updated {datetime.now(timezone.utc):%H:%M:%S} UTC, "
               f"refreshes every {REFRESH_SECONDS} seconds")
    chosen_range = st.radio("Time range", list(TIME_RANGES), index=2,
                            horizontal=True, key="time_range")
    window = TIME_RANGES[chosen_range]
    if window:
        earliest = datetime.now(timezone.utc) - window
        undated = sum(not _has_year(_alert_time(a)) for a in alerts)
        alerts = [a for a in alerts if _alert_time(a) >= earliest]
        if undated:
            st.caption(f"{undated} alert(s) have no year in the log. Choose All to see them.")

    _show_tiles(alerts)
    _show_chart(alerts)

    visible = st.multiselect("Filter saved alerts by status", options=STATUSES,
                             default=("new", "investigating"),
                             key="saved_alert_status_filter")
    shown = {a["alert_key"]: a for a in
             sorted(alerts, key=_alert_time, reverse=True) if a["status"] in visible}
    if not shown:
        st.info("No saved alerts match the selected statuses and time range.")
        return

    def label(key):
        alert = shown[key]
        return (f"{SEVERITY_LABELS.get(alert['severity'], 'Other')} · {alert['rule_id']} · "
                f"{STATUS_LABELS[alert['status']]} · {_time_label(_alert_time(alert))}")

    list_column, detail_column = st.columns([2, 3])
    keys = list(shown)
    # Remember the choice, so a newly arrived alert does not move the selection
    previous = st.session_state.get("selected_key")
    with list_column:
        selected = st.radio("Alerts", keys, format_func=label, key="alert_pick",
                            index=keys.index(previous) if previous in keys else 0)
    st.session_state.selected_key = selected
    with detail_column:
        _show_alert(shown[selected], database_url)


def _log_out():
    for name in ("user", "login_username", "selected_key"):
        st.session_state.pop(name, None)
    st.session_state.explanations.clear()


# Main dashboard logic
def main():
    st.set_page_config(page_title="NGO Shield", layout="wide")
    database_url = os.environ.get("DATABASE_URL")
    if database_url:
        from ngo_shield.storage import Storage

        try:
            Storage(database_url).apply_migrations()
        except Exception:
            st.error("Database unavailable. Please try again later.")
            return

        if st.session_state.pop("login_database_error", False):
            st.error("Database unavailable. Please try again later.")
            return
        if not st.session_state.get("user"):
            _show_login_form(database_url)
            return

    st.title("NGO Shield")
    if not database_url:
        _show_upload()
        return

    with st.sidebar:
        st.caption("Signed in as")
        st.text(st.session_state["user"])
        st.button("Log out", key="logout", on_click=_log_out)
    alerts_tab, upload_tab = st.tabs(["Alerts", "Upload a log"])
    with alerts_tab:
        _show_saved_alerts(database_url)
    with upload_tab:
        _show_upload()


def _show_upload():
    uploaded_file = st.file_uploader("Upload log file", type=["log"])
    
    if uploaded_file is not None:
        # getvalue() reads the upload without consuming it, so reruns still see it
        content = uploaded_file.getvalue().decode("utf-8")
        lines = content.split('\n')
        
        # Parse log entries
        records = []
        for i, line in enumerate(lines, 1):
            if line.strip():
                record = parse_log_line(line, i)
                if record:
                    records.append(record)
        
        # Detect security events 
        rule_engine = get_rule_engine()
        alerts = rule_engine.detect_events(records)
        
        if alerts:
            st.subheader("Security Alerts")
            
            # Process each alert
            for alert in alerts:
                st.markdown(f"### {alert['rule_id']} - {alert['severity']}")
                st.write(f"**Description:** {alert['description']}")
                
                # Create unique key for each button
                button_key = f"explain_{alert['rule_id']}_{alert['evidence'][0]}"  
                
                # Check if we already have an explanation for this alert
                # Key format: rule_id_evidence_line_ids (as string)
                explanation_key = f"{alert['rule_id']}_{','.join(map(str, alert['evidence']))}"
                
                # Show stored explanation if it exists (survives reruns)
                if explanation_key in st.session_state.explanations:
                    explanation_data = st.session_state.explanations[explanation_key]
                    st.markdown("**AI-generated by llama3.2:3b. Check it against the log lines.**")
                    st.text(f"Summary: {explanation_data['summary']}")
                    st.text(f"Confidence: {explanation_data['confidence']}")
                    st.write("**Next Steps:**")
                    for step in explanation_data['next_steps']:
                        st.text(f"- {step}")
                
                # Show "Explain with AI" button for each alert
                if st.button(f"Explain with AI", key=button_key):
                    # Only call model after button click
                    with st.spinner("Generating AI explanation..."):
                        redacted_evidence = model_evidence_for_alert(
                            {"evidence": [record for record in records
                                          if record["line_id"] in alert["evidence"]]}
                        )
                        
                        # Ask the local model; OLLAMA_URL is set by Docker Compose
                        provider = OllamaProvider(base_url=os.environ.get("OLLAMA_URL", "http://localhost:11434"))
                        try:
                            explanation = provider.generate_explanation(alert, redacted_evidence)
                            
                            # Store explanation in session state for persistence across reruns
                            st.session_state.explanations[explanation_key] = {
                                'summary': explanation.summary,
                                'confidence': explanation.confidence,
                                'next_steps': explanation.next_steps
                            }
                            
                            # Display the explanation
                            st.markdown("**AI-generated by llama3.2:3b. Check it against the log lines.**")
                            st.text(f"Summary: {explanation.summary}")
                            st.text(f"Confidence: {explanation.confidence}")
                            st.write("**Next Steps:**")
                            for step in explanation.next_steps:
                                st.text(f"- {step}")
                                
                        except Exception as e:
                            st.warning("AI explanation unavailable")
                else:
                    # Button hasn't been clicked yet - model is not called
                    pass
                
                # Show evidence lines
                st.subheader("Evidence Lines")
                for line_id in alert['evidence']:
                    for record in records:
                        if record['line_id'] == line_id:
                            st.text(f"Line {line_id}: {record['raw_text']}")
                            break
        else:
            st.info("No security alerts detected in the uploaded log.")
    else:
        st.info("Please upload a log file to analyze.")

if __name__ == "__main__":
    main()