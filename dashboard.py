"""NGO Shield AI web page. Run: streamlit run dashboard.py --server.address localhost"""
import streamlit as st

from llm import FakeLLMProvider, create_model_prompt, validate_explanation
from parser import parse_log_line
from redact import get_redactor
from rules import get_rule_engine


def lines(start, user, ip, result, count):
    return [f"Jan 15 10:{start}:{i:02d} server sshd[{1000 + i}]: {result} password "
            f"for {user} from {ip} port {50000 + i} ssh2" for i in range(count)]


SAMPLES = {
    "Break-in after failed logins":
        lines("30", "john", "203.0.113.5", "Failed", 8)
        + lines("31", "john", "203.0.113.5", "Accepted", 1),
    "Normal day with one mistyped password":
        lines("00", "mary", "192.0.2.10", "Failed", 1)
        + lines("01", "mary", "192.0.2.10", "Accepted", 1),
    "User added to sudo":
        ["Jan 15 11:00:00 server usermod[900]: add 'temp' to group 'sudo'"],
}


def analyse(log_lines):
    records = [r for i, line in enumerate(log_lines, 1)
               if line.strip() and (r := parse_log_line(line, i))]
    skipped = sum(1 for line in log_lines if line.strip()) - len(records)
    redactor = get_redactor()
    redactor.reset_placeholders()
    safe = [redactor.redact_log_data_for_model(r) for r in records]

    results = []
    for alert in get_rule_engine().detect_events(records):
        evidence = [r for r in safe if r["line_id"] in alert["evidence"]]
        try:
            create_model_prompt(alert, evidence)
            explanation = FakeLLMProvider().generate_explanation(alert, evidence)
            if not validate_explanation(explanation, alert["evidence"]):
                explanation = None
        except Exception:
            explanation = None
        results.append((alert, explanation))
    results.sort(key=lambda item: item[0]["severity"] != "High")
    return records, skipped, results


st.set_page_config(page_title="NGO Shield AI")
st.title("NGO Shield AI")
st.caption("Finds suspicious activity in server logs. Early version.")

upload = st.file_uploader("Upload an auth.log file", type=["log", "txt"])
sample = st.selectbox("Or pick a sample (made-up data)", list(SAMPLES))
log_lines = (upload.getvalue().decode("utf-8", errors="replace").splitlines()
             if upload else SAMPLES[sample])

records, skipped, results = analyse(log_lines)
left, middle, right = st.columns(3)
left.metric("Lines read", len(records))
middle.metric("Lines skipped", skipped)
right.metric("Alerts", len(results))

if not results:
    st.success("No alerts from the three current rules. This does not prove the server is safe.")

for alert, explanation in results:
    box = st.error if alert["severity"] == "High" else st.warning
    box(f"{alert['severity'].upper()} · {alert['rule_id']} · {alert['description']}")
    with st.expander("Evidence and explanation"):
        st.text("Log lines")
        st.code("\n".join(f"{n}: {log_lines[n - 1]}" for n in alert["evidence"]), language=None)
        st.info("Placeholder explanation: no AI model is connected yet.")
        if explanation:
            st.text(explanation.summary)
            for step in explanation.next_steps:
                st.text(f"- {step}")
        else:
            st.text("Explanation unavailable.")
