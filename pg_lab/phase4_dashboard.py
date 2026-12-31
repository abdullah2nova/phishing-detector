"""Render a private-data-free, offline validation dashboard from aggregate reports."""
from __future__ import annotations

import html
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "results"


def pct(value):
    if not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError("Invalid percentage")
    return f"{100*value:.1f}%"


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid count")
    return value


def render(external, calibration, candidate, gate, robustness):
    esc = html.escape
    ext = external["results"]
    old = candidate["metrics"]["test"]["candidate"]
    en, ar = ext["english"], ext["arabic"]
    def bar(label, value, cls=""):
        return f'<div class="bar-row"><span>{esc(label)}</span><div class="track"><div class="fill {cls}" style="width:{pct(value)}"></div></div><strong>{pct(value)}</strong></div>'
    def row(lang, rec):
        a, r, m = rec["audit"], rec["current_rules"], rec["candidate"]
        return (f"<tr><th scope='row'>{esc(lang)}</th><td>{count(a['retained'])}</td>"
                f"<td>{count(r['flagged'])} ({pct(r['reported_positive_flag_rate'])})</td>"
                f"<td>{count(m['flagged'])} ({pct(m['all_positive_flag_rate'])})</td>"
                f"<td>{count(m['covered'])}/{count(a['retained'])}</td></tr>")
    cal = calibration["results"]["test"]
    reasons = "".join("<li>"+esc(r.replace("_"," "))+"</li>" for r in gate["reasons"])
    format_rows = ""
    for cohort, d in (("Synthetic", robustness["results"]),
                      ("External reported positives", robustness.get("external_positive_formatting",{}).get("results",{}))):
        for lang, x in d.items():
            rules = sum(v["rules_decision_changed"] for v in x["variants"].values())
            ml = sum(v["candidate_decision_changed"] for v in x["variants"].values())
            paired = sum(v["candidate_both_supported"] for v in x["variants"].values())
            format_rows += f"<tr><td>{esc(cohort)}</td><td>{esc(lang)}</td><td>{count(x['n'])}</td><td>{count(rules)}</td><td>{str(count(ml)) + chr(47) + str(count(paired)) if paired else 'N/A'}</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phishing Guard | Validation &amp; release evidence</title>
<style>
:root{{color-scheme:dark;--bg:#0d1420;--panel:#142232;--line:#2b3d51;--text:#eaf0f8;--muted:#aabbd0;--accent:#57d1bc;--risk:#ffb76b}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,sans-serif}}main{{max-width:1120px;margin:auto;padding:36px 24px 48px}}header{{display:flex;justify-content:space-between;align-items:center;gap:16px;border-bottom:1px solid var(--line);padding-bottom:20px}}h1{{font-size:clamp(23px,3vw,34px);line-height:1.2;margin:0}}h2{{font-size:19px;margin:0 0 10px}}h3,p{{margin:0 0 12px}}.muted,small{{color:var(--muted)}}.hold{{color:var(--risk);border:1px solid var(--risk);padding:7px 12px;border-radius:5px;font-weight:700}}.intro{{margin:20px 0}}.cards{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}}section,.card{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:20px;margin:16px 0}}.card{{margin:0}}.big{{display:block;font-size:32px;color:var(--accent);font-weight:700;line-height:1.3}}.grid{{display:grid;grid-template-columns:1.3fr 1fr;gap:14px}}.bar-row{{display:grid;grid-template-columns:clamp(112px,24%,180px) 1fr 70px;align-items:center;gap:12px;margin:14px 0}}.track{{background:#26394e;height:12px;border-radius:3px;overflow:hidden}}.fill{{background:var(--accent);height:100%}}.fill.ext{{background:#ffb76b}}.table-scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;padding:10px 9px;border-bottom:1px solid var(--line);white-space:nowrap}}th{{color:var(--muted)}}li{{margin:.35em 0}}a{{color:var(--accent)}}footer{{color:var(--muted);font-size:13px}}.rtl{{direction:rtl;text-align:right}}@media(max-width:740px){{main{{padding:20px 14px}}.cards,.grid{{grid-template-columns:1fr}}header{{align-items:flex-start}}.bar-row{{grid-template-columns:110px 1fr 55px;font-size:13px}}}}
</style></head><body><main>
<header><div><h1>Phishing Guard</h1><div class="muted">Phase 4 · Independent validation</div></div><div class="hold">RELEASE HOLD</div></header>
<p class="intro">A frozen research candidate evaluated against newer reported smishing. External data contain positives only; these are flag rates, not production accuracy.</p>
<div class="cards"><div class="card"><div>English external flags</div><strong class="big">{pct(en['candidate']['all_positive_flag_rate'])}</strong><small>{count(en['candidate']['flagged'])} of {count(en['audit']['retained'])} reported positives</small></div>
<div class="card"><div>Arabic external rules</div><strong class="big">{pct(ar['current_rules']['reported_positive_flag_rate'])}</strong><small>{count(ar['current_rules']['flagged'])} of {count(ar['audit']['retained'])} reported positives</small></div>
<div class="card"><div>Arabic candidate coverage</div><strong class="big">{pct(ar['candidate']['coverage'])}</strong><small>{count(ar['candidate']['abstained'])} abstentions of {count(ar['audit']['retained'])}</small></div></div>
<div class="grid"><section><h2>Transfer evaluation</h2>
{bar("Prior held-out recall",old["recall"])}
{bar("2025 English flag rate",en["candidate"]["all_positive_flag_rate"],"ext")}
<p class="muted">Different source, redaction and sample composition; the comparison exposes a transfer gap rather than establishing a causal explanation.</p></section>
<section><h2>Calibration on prior holdout</h2><p>Unfitted sigmoid Brier: <strong>{cal['unfitted_sigmoid_reference_not_probability']['brier']:.4f}</strong><br>Fitted sigmoid Brier: <strong>{cal['fitted_sigmoid']['brier']:.4f}</strong></p><p class="muted">Fitted on earlier validation split; not calibrated on live traffic or independently approved for decisions.</p></section></div>
<section><h2>External reported smishing</h2><div class="table-scroll"><table><thead><tr><th>Source language</th><th>Retained</th><th>Rules flagged</th><th>Candidate flagged</th><th>Candidate covered</th></tr></thead><tbody>{row("English",en)}{row("Arabic",ar)}</tbody></table></div>
<p class="muted">Exact/near overlaps against the previous corpus removed. No verified negatives in IMC 2025 source; phishing precision/F1 are not available.</p></section>
<section><h2>Formatting stability</h2><div class="table-scroll"><table><thead><tr><th>Cohort</th><th>Language</th><th>Base messages</th><th>Rule changes</th><th>Candidate changes / supported pairs</th></tr></thead><tbody>{format_rows}</tbody></table></div><p class="muted">Counts across formatting variants; a test of stability, not adversarial robustness.</p></section>
<section><h2>Release decision</h2><ul>{reasons}</ul><p>No live shadow traffic was collected. Registry selection, analyst metadata review and local monitoring are available for fixture trials only.</p><p class="rtl" lang="ar">قرار المرحلة: تأجيل الإطلاق. الاختبار الخارجي كشف انخفاضًا في التعميم، والنموذج يحتاج بيانات مستقلة موثقة قبل اعتماده على رسائل حقيقية.</p></section>
<footer>Research data: <a href="https://doi.org/10.1145/3730567.3764431">Agarwal et al., IMC 2025</a> (CC BY 4.0). Aggregate offline reports only. No message content or live metrics included.</footer>
</main></body></html>"""


def main():
    data = [json.loads((ROOT / n).read_text(encoding="utf-8")) for n in
            ("external_imc25.json", "calibration.json", "candidate.json", "release_gate.json", "formatting_robustness.json")]
    (ROOT / "phase4_dashboard.html").write_text(render(*data), encoding="utf-8")


if __name__ == "__main__":
    main()
