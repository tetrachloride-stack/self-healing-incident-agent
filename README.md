# Self-Healing Incident Agent
Read-only agent: detect, investigate, diagnose, recommend, then stop at a human approval gate.

Run:
    python make_samples.py
    python agent.py incidents/

Output per incident in outputs/<name>/: rca_package.json, reasoning_trace.json, report.html

Add a new failure class: add one block to playbooks.json (no code change).
