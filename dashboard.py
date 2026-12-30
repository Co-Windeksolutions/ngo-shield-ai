#!/usr/bin/env python3
"""
Dashboard for NGO Shield AI
"""

import os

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
    if st.session_state.pop("login_database_error", False):
        st.error("Database unavailable. Please try again later.")
        return
    if st.session_state.pop("login_error", False):
        st.error("Invalid username or password.")
    with st.form("login_form"):
        st.text_input("Username", key="login_username")
        st.text_input("Password", type="password", key="login_password")
        st.form_submit_button(
            "Log in", on_click=_attempt_login, args=(database_url,)
        )


def _show_saved_alerts(alerts):
    database_url = os.environ.get("DATABASE_URL")
    notice = st.session_state.pop("status_notice", None)
    if notice:
        st.warning(notice)

    visible_statuses = st.multiselect(
        "Filter saved alerts by status",
        options=("new", "investigating", "resolved"),
        default=("new", "investigating"),
        key="saved_alert_status_filter",
    )
    alerts = [alert for alert in alerts if alert["status"] in visible_statuses]
    if not alerts:
        st.info("No saved alerts match the selected statuses.")
        return

    st.subheader("Saved Security Alerts")
    for alert in alerts:
        st.markdown(f"### {alert['rule_id']} - {alert['severity']}")
        st.write(f"**Description:** {alert['description']}")
        st.write(f"**Status:** {alert['status']}")
        st.write("**Status history**")
        if alert["history"]:
            for transition in alert["history"]:
                st.caption(
                    f"{transition['old_status']} → {transition['new_status']} "
                    f"at {transition['changed_at'].isoformat()}"
                )
        else:
            st.caption("No status changes yet.")
        # The status is part of the key, so a change made elsewhere resets the box
        select_key = f"incident_status_{alert['alert_key']}_{alert['status']}"
        st.selectbox(
            "Status",
            options=("new", "investigating", "resolved"),
            index=("new", "investigating", "resolved").index(alert["status"]),
            key=select_key,
        )
        for record in alert["evidence"]:
            st.text(f"Line {record['line_id']}: {record['raw_text']}")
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
        explanation = st.session_state.explanations.get(key)
        if explanation:  # kept in the session, so it survives a page rerun
            st.markdown("**AI-generated by llama3.2:3b. Check it against the log lines.**")
            st.text(f"Summary: {explanation.summary}")
            st.text(f"Confidence: {explanation.confidence}")
            st.write("**Next Steps:**")
            for step in explanation.next_steps:
                st.text(f"- {step}")
        st.button(
            "Save status",
            key=f"save_status_{alert['alert_key']}",
            on_click=_save_status,
            args=(database_url, alert["alert_key"], alert["status"], select_key),
        )


# Main dashboard logic
def main():
    database_url = os.environ.get("DATABASE_URL")
    saved_alerts = None
    if database_url:
        from ngo_shield.storage import Storage

        storage = Storage(database_url)
        try:
            storage.apply_migrations()
        except Exception:
            st.error("Database unavailable. Please try again later.")
            return

        if st.session_state.pop("login_database_error", False):
            st.error("Database unavailable. Please try again later.")
            return
        if not st.session_state.get("user"):
            _show_login_form(database_url)
            return
        try:
            saved_alerts = storage.list_alerts()
        except Exception:
            st.error("Database unavailable. Please try again later.")
            return

    st.title("NGO Shield AI - Security Log Analysis Dashboard")
    if database_url:
        _show_saved_alerts(saved_alerts)
        if st.button("Log out", key="logout"):
            st.session_state.pop("user", None)
            st.session_state.pop("login_username", None)
            st.session_state.explanations.clear()
            st.rerun()
  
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