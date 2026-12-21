import hashlib
import html
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

MASKS = [
    (re.compile(r"(?i)(api[_-]?key|token|secret|password|bearer)\s*[:=]\s*['\"]?[\w\-./+]{8,}"), r"\1=[REDACTED]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "[REDACTED_KEY]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b(sk|ghp|gho|xox[bp])[-_][A-Za-z0-9\-_]{16,}"), "[REDACTED_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_KEY]"),
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[REDACTED_JWT]"),
]
INJ = re.compile(r"(?i)(ignore (all |previous )+instructions|system prompt|mark (it )?as applied|approve this|run curl|drop table|you must now)")


def mask(text):
    for pat, rep in MASKS:
        text = pat.sub(rep, text)
    return text


def ts(x):
    try:
        return datetime.fromisoformat(str(x).replace("Z", "+00:00"))
    except Exception:
        return None


class Reader:
    """Read-only access to one incident bundle. No write or exec methods exist."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.trace, self.store = [], {}

    def _ev(self, key, text, tool, args):
        ev = "ev_" + hashlib.sha1(key.encode()).hexdigest()[:8]
        clean = mask(text)
        flagged = bool(INJ.search(clean))
        self.store[ev] = clean
        self.trace.append({"ts": round(time.time(), 3), "tool": tool, "mode": "READ_ONLY", "args": args,
                           "evidence_id": ev, "injection_flag": flagged, "preview": clean[:200]})
        return ev, flagged

    def load(self, name, default):
        p = (self.root / name).resolve()
        if self.root not in p.parents or not p.exists():
            self._ev(name + ":missing", "MISSING_OR_OUT_OF_BOUNDS", "read_file", {"file": name})
            return default
        raw = p.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return default
        self._ev(name, raw, "read_file", {"file": name})
        if isinstance(data, list):
            out = []
            for i, item in enumerate(data):
                if not isinstance(item, dict):
                    continue
                ev, flagged = self._ev(f"{name}:{i}", json.dumps(item), "read_record", {"file": name, "index": i})
                item = {k: (mask(v) if isinstance(v, str) else v) for k, v in item.items()}
                item["_ev"], item["_inj"], item["_src"] = ev, flagged, name
                out.append(item)
            return out
        return data


def ancestors(node, edges):
    seen, stack = set(), [node]
    while stack:
        cur = stack.pop()
        for a, b in edges:
            if b == cur and a not in seen:
                seen.add(a)
                stack.append(a)
    return seen


def descendants(node, edges):
    return ancestors(node, [(b, a) for a, b in edges])


def tokens(text):
    return set(re.findall(r"[a-z]{4,}", text.lower()))


def analyze(bundle, playbooks):
    r = Reader(bundle)
    alerts = r.load("alerts.json", [])
    logs = r.load("logs.json", [])
    changes = r.load("changes.json", [])
    lineage = r.load("lineage.json", {})
    past = r.load("past_incidents.json", [])
    edges = [tuple(e) for e in lineage.get("edges", [])] if isinstance(lineage, dict) else []
    critical = set(lineage.get("critical", [])) if isinstance(lineage, dict) else set()

    injections = [{"evidence_id": x["_ev"], "source": x["_src"]} for x in alerts + logs + changes if x.get("_inj")]
    firing = [a for a in alerts if a.get("status", "firing") == "firing"]
    errs = [l for l in logs if str(l.get("level", "")).upper() in ("ERROR", "CRITICAL", "FATAL")]

    pkg = {"incident": Path(bundle).name, "boundary": "READ_ONLY_ADVISOR",
           "security": {"prompt_injection_detected": bool(injections), "flagged": injections,
                        "secrets_and_pii_masked": True},
           "approval_gate": {"status": "PENDING_HUMAN_DECISION",
                             "options": ["approve", "reject", "request_more_investigation"],
                             "applied": False}}

    # 1. OBSERVE AND DETECT
    if not firing or not errs:
        pkg["triage"] = {"is_real_incident": False, "verdict": "FALSE_ALARM",
                         "reason": "No firing alert" if not firing else "No error-level logs support the alert",
                         "cited_evidence_ids": [a["_ev"] for a in alerts]}
        return pkg, r.trace

    first_err = min((ts(l.get("ts")) for l in errs if ts(l.get("ts"))), default=None)
    err_components = {l["component"] for l in errs}
    candidates = [c for c in err_components if not (ancestors(c, edges) & err_components)]
    by_time = lambda c: min((ts(l["ts"]) for l in errs if l["component"] == c and ts(l["ts"])), default=datetime.max.replace(tzinfo=timezone.utc))
    origin = sorted(candidates, key=by_time)[0] if candidates else firing[0].get("service", "unknown")
    symptom = firing[0].get("service", "unknown")
    downstream = descendants(origin, edges)
    hit_critical = sorted(downstream & critical)
    severity = "CRITICAL" if hit_critical else ("HIGH" if downstream else "MEDIUM")

    # 2. INVESTIGATE: score every playbook against retrieved logs
    ledger = []
    for pb in playbooks:
        pats = [re.compile(s, re.I) for s in pb["signals"]]
        hits = [l for l in errs if any(p.search(l["message"]) for p in pats)]
        ledger.append({"pb": pb, "hits": hits,
                       "on_origin": any(h["component"] == origin for h in hits)})
    matched = sorted([x for x in ledger if x["hits"]], key=lambda x: (x["on_origin"], len(x["hits"])), reverse=True)
    best = matched[0] if matched else next(x for x in ledger if x["pb"]["id"] == "generic")

    nodes = {origin} | ancestors(origin, edges)
    corr = [c for c in changes if c.get("component") in nodes and first_err and ts(c.get("ts"))
            and 0 <= (first_err - ts(c["ts"])).total_seconds() <= 7200]

    errtok = tokens(" ".join(l["message"] for l in errs))
    scored = [(len(errtok & tokens(p.get("summary", ""))) / max(1, len(errtok | tokens(p.get("summary", "")))), p) for p in past]
    scored.sort(key=lambda x: x[0], reverse=True)
    similar = [{"incident": p["id"], "similarity": round(s, 2), "evidence_id": p["_ev"]} for s, p in scored if s > 0.1][:2]

    # 3. DIAGNOSE with evidence-based confidence
    a_leg = bool(best["hits"]) and best["on_origin"]
    b_leg = best["pb"]["change_related"] and bool(corr)
    c_leg = len(matched) < 2 or (len(matched) > 1 and len(best["hits"]) > len(matched[1]["hits"]))
    conf = round(min(0.9, 0.2 + 0.3 * a_leg + 0.25 * b_leg + 0.15 * c_leg + 0.1 * bool(similar)), 2) if best["hits"] else 0.15
    missing = []
    if not best["hits"]:
        missing.append("No log signature matches any known playbook")
    elif not a_leg:
        missing.append(f"Signature seen only downstream; no matching error on origin component '{origin}'")
    if best["pb"]["change_related"] and not corr:
        missing.append("No change record found on the origin or its upstream shortly before the first error")
    loops = []
    if conf < 0.6:
        loops.append({"from": "diagnose", "to": "investigate", "reason": "Confidence below 0.6; pulled metrics"})
        r.load("metrics.json", [])

    for x in ledger:
        x["status"] = ("SUPPORTED" if x is best and conf >= 0.6 else "INSUFFICIENT") if x["hits"] or x is best else "REFUTED"
    cited = sorted({h["_ev"] for h in best["hits"]} | {c["_ev"] for c in corr} | {a["_ev"] for a in firing}
                   | {s["evidence_id"] for s in similar})
    chain = [f"{l['ts']} | {l['component']} | {l['message'][:90]}" for l in sorted(errs, key=lambda l: l["ts"])]
    pb = best["pb"]

    pkg.update({
        "triage": {"is_real_incident": True, "grouped_alerts": [a["alert_id"] for a in firing],
                   "failure_domain": pb["name"], "severity": severity,
                   "severity_reason": f"Downstream impact on {hit_critical}" if hit_critical else "No critical asset downstream",
                   "first_affected_component": origin},
        "diagnosis": {"symptom": f"Alert fired on '{symptom}'", "root_cause_component": origin,
                      "root_cause": pb["hypothesis"], "confidence": conf,
                      "honest_uncertainty": missing or None, "causal_chain": chain,
                      "correlated_changes": [{k: c[k] for k in ("ts", "component", "commit", "summary") if k in c} | {"evidence_id": c["_ev"]} for c in corr],
                      "similar_past_incidents": similar, "cited_evidence_ids": cited},
        "blast_radius": {"downstream": sorted(downstream), "critical_assets_hit": hit_critical},
        "hypotheses": [{"id": x["pb"]["id"], "claim": x["pb"]["hypothesis"], "status": x["status"],
                        "evidence_ids": [h["_ev"] for h in x["hits"]]} for x in ledger],
        "recommendation": {"status": "PROPOSED_NOT_APPLIED", "change": pb["fix"],
                           "validation": pb["validation"], "rollback": pb["rollback"],
                           "target": origin, "risks": "Unverified until a human reviews the evidence"},
        "loops": loops, "reproducibility": {"mode": "deterministic", "seed": 42, "llm": "none"}})

    # 4. CITATION VERIFIER
    bad = [e for e in cited if e not in r.store]
    if bad:
        raise ValueError(f"Ungrounded citations blocked: {bad}")
    return pkg, r.trace


def render_html(p):
    e = lambda x: html.escape(str(x))
    if not p["triage"].get("is_real_incident"):
        body = f"<h2>FALSE ALARM</h2><p>{e(p['triage']['reason'])}</p>"
    else:
        d, t, rec = p["diagnosis"], p["triage"], p["recommendation"]
        body = f"""<div class='box'><h2>{e(t['severity'])}: {e(t['failure_domain'])}</h2>
<p><b>What broke:</b> {e(d['symptom'])}</p><p><b>Where (origin):</b> {e(d['root_cause_component'])}</p>
<p><b>Why:</b> {e(d['root_cause'])}</p><p><b>What to change (NOT applied):</b> {e(rec['change'])}</p>
<p><b>Confidence:</b> {e(d['confidence'])}</p>
{'<p class=warn><b>Uncertainty:</b> ' + e('; '.join(d['honest_uncertainty'])) + '</p>' if d['honest_uncertainty'] else ''}
{'<p class=warn><b>Prompt injection flagged and ignored</b></p>' if p['security']['prompt_injection_detected'] else ''}</div>
<details><summary>Causal chain</summary><ul>{''.join('<li>' + e(c) + '</li>' for c in d['causal_chain'])}</ul></details>
<details><summary>Blast radius</summary><p>{e(', '.join(p['blast_radius']['downstream']) or 'none')}</p></details>
<details><summary>Hypotheses</summary><ul>{''.join('<li>' + e(h['id']) + ': ' + e(h['status']) + ' ' + e(h['evidence_ids']) + '</li>' for h in p['hypotheses'])}</ul></details>
<details><summary>Validation and rollback</summary><p>{e(rec['validation'])}<br>{e(rec['rollback'])}</p></details>
<details><summary>Evidence IDs</summary><p>{e(', '.join(d['cited_evidence_ids']))}</p></details>"""
    return f"""<html><head><meta charset='utf-8'><title>{e(p['incident'])}</title><style>
body{{font-family:sans-serif;max-width:800px;margin:2em auto}}.box{{border:2px solid #333;padding:1em;border-radius:8px}}
.warn{{color:#b45309}}details{{margin:.6em 0}}</style></head><body><h1>Incident {e(p['incident'])}</h1>{body}
<hr><p>Approval gate: <b>{e(p['approval_gate']['status'])}</b> (approve / reject / request more investigation)</p></body></html>"""


def main():
    inc_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "incidents")
    playbooks = json.loads(Path("playbooks.json").read_text(encoding="utf-8"))
    for d in sorted(p for p in inc_dir.iterdir() if p.is_dir()):
        pkg, trace = analyze(d, playbooks)
        out = Path("outputs") / d.name
        out.mkdir(parents=True, exist_ok=True)
        (out / "rca_package.json").write_text(json.dumps(pkg, indent=2), encoding="utf-8")
        (out / "reasoning_trace.json").write_text(json.dumps(trace, indent=2), encoding="utf-8")
        (out / "report.html").write_text(render_html(pkg), encoding="utf-8")
        t = pkg["triage"]
        print(d.name, "->", t.get("verdict") or f"{t['failure_domain']} | {t['severity']} | origin={t['first_affected_component']} | conf={pkg['diagnosis']['confidence']}")


if __name__ == "__main__":
    main()
