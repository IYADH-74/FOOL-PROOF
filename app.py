"""FoolProof demo: AI attacker vs AI defender.   Run:  streamlit run app.py

Works offline from a fresh clone: models/ + demo/ (EMBER feature records, no binaries).
Typography is a system font stack on purpose (no Google Fonts / CDN): the whole point of
this demo is working at a venue with bad wifi, so it never depends on a network fetch.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st

from foolproof import config, explain, tamper
from foolproof.attack.search import Oracle, attack
from foolproof.model import Detector, baseline
from foolproof.vectors import vectorize, vectorize_bytes, vectorize_file

st.set_page_config(page_title="FoolProof", page_icon="🛡️", layout="wide")

BUDGET = dict(max_queries=300, max_ops=10)       # identical to the evaluation
OP_WORDS = {
    "overlay_append": "appended {nbytes} of benign-looking data after the end of the program",
    "overlay_random": "appended {nbytes} of random bytes after the end of the program",
    "add_section": "added an unused data section named `{name}` ({nbytes})",
    "add_imports": "added {n_funcs} harmless Windows API imports copied from a legit program",
    "inject_strings": "injected {nbytes} of readable text copied from a legit program",
    "edit_header": "copied timestamp / version / checksum fields from a legit program",
    "swap_richheader": "replaced the build fingerprint (Rich header) with a legit program's",
    "forge_signature": "attached a certificate table copied from a signed legit program (it would not verify)",
}

# --------------------------------------------------------------------------- theme
# Two full token sets, reusing the palette already validated (dataviz CVD/contrast
# checks) for the project's pitch deck, so the live demo, the plots and the README
# all read as one product. Every color elsewhere in this file is a var(--token)
# reference, so flipping the toggle below re-themes literally everything, live,
# with no re-render of data: the verdict badges, chart and history table included.
THEMES = {
    "dark": dict(bg="#0f1217", panel="#161b22", fg="#e7ebf1", muted="#9aa4b3", line="#29303b",
                 tint="#17253a", base="#4a90e2", fool="#dd6630", safe="#1f8a4c",
                 danger="#d1453f", caution="#b06f12", tint_safe="#142a1d", tint_danger="#2a1716",
                 tint_caution="#241c10", shadow="rgba(0,0,0,.45)"),
    "light": dict(bg="#f5f7fa", panel="#ffffff", fg="#141820", muted="#566070", line="#dde2ea",
                  tint="#eaf1fb", base="#2a78d6", fool="#eb6834", safe="#1f8a4c",
                  danger="#c7362f", caution="#b26b00", tint_safe="#e8f5ee", tint_danger="#fbeae8",
                  tint_caution="#fbf1df", shadow="rgba(20,24,32,.08)"),
}
st.session_state.setdefault("dark_mode", True)
TOK = THEMES["dark" if st.session_state["dark_mode"] else "light"]
RED, GREEN, AMBER = "var(--danger)", "var(--safe)", "var(--caution)"


def inject_theme(t: dict) -> None:
    st.markdown(f"""<style>
:root {{
  --bg:{t['bg']}; --panel:{t['panel']}; --fg:{t['fg']}; --muted:{t['muted']}; --line:{t['line']};
  --tint:{t['tint']}; --base:{t['base']}; --fool:{t['fool']}; --safe:{t['safe']};
  --danger:{t['danger']}; --caution:{t['caution']}; --tint-safe:{t['tint_safe']};
  --tint-danger:{t['tint_danger']}; --tint-caution:{t['tint_caution']}; --shadow:{t['shadow']};
}}
.stApp {{ background: var(--bg); }}
[data-testid="stMain"] .block-container {{ max-width: 1120px; padding-top: 2.2rem; }}
.stApp, .stApp p, .stApp li, .stApp label, [data-testid="stMarkdownContainer"] {{ color: var(--fg); }}
[data-testid="stHeading"] * {{
  font-family: -apple-system, "Segoe UI Semibold", "Segoe UI", system-ui, sans-serif;
  letter-spacing: -0.01em; font-weight: 700; color: var(--fg);
}}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * {{ color: var(--muted) !important; }}
hr, [data-testid="stDivider"] {{ border-color: var(--line) !important; background: var(--line) !important; }}

/* header toggle: Streamlit's toggle track is a plain div, no colour-bearing testid/class
   survives minification, but React Aria's own data-selected attribute on the <label> does. */
[data-testid="stCheckbox"] {{ display: flex; justify-content: flex-end; }}
[data-testid="stCheckbox"] label[data-selected="true"] > div:first-of-type {{ background: var(--fool) !important; }}
[data-testid="stCheckbox"] label[data-selected="false"] > div:first-of-type {{ background: var(--line) !important; }}
[data-testid="stWidgetLabel"] p {{ color: var(--muted) !important; font-size: .85rem; }}

/* tabs */
[data-testid="stTabs"] [role="tablist"] {{ gap: 2px; border-bottom: 1px solid var(--line); }}
[data-testid="stTabs"] [role="tab"] {{ color: var(--muted); font-weight: 600; }}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {{
  color: var(--fool); border-bottom: 2.5px solid var(--fool);
}}
[data-testid="stTabs"] [role="tab"] p {{ color: inherit !important; }}

/* metric tiles */
[data-testid="stMetric"] {{
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  padding: 14px 18px 10px; box-shadow: 0 1px 3px var(--shadow);
}}
[data-testid="stMetricLabel"] p {{ color: var(--muted) !important; font-size: .82rem; }}
[data-testid="stMetricValue"] {{ color: var(--fg); font-variant-numeric: tabular-nums; }}
[data-testid="stMetricDelta"] {{ font-variant-numeric: tabular-nums; }}

/* buttons */
[data-testid="stBaseButton-primary"] {{
  background: var(--fool); border: 1px solid var(--fool); color: #fff; border-radius: 8px; font-weight: 600;
}}
[data-testid="stBaseButton-primary"]:hover {{ filter: brightness(1.08); border-color: var(--fool); color: #fff; }}
[data-testid="stBaseButton-secondary"] {{
  background: var(--panel); border: 1px solid var(--line); color: var(--fg); border-radius: 8px;
}}
[data-testid="stBaseButton-secondary"]:hover {{ border-color: var(--fool); color: var(--fool); }}

/* alerts, tinted by severity */
[data-testid="stAlert"] {{ border-radius: 10px; border: 1px solid var(--line); }}
[data-testid="stAlertContentInfo"] {{ background: var(--tint); }}
[data-testid="stAlertContentWarning"] {{ background: var(--tint-caution); }}
[data-testid="stAlertContentError"] {{ background: var(--tint-danger); }}
[data-testid="stAlertContentSuccess"] {{ background: var(--tint-safe); }}

/* expander, inputs, uploader */
[data-testid="stExpander"] details {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }}
[data-testid="stExpander"] summary {{ background: var(--panel) !important; color: var(--fg); }}
[data-testid="stExpander"] summary:hover {{ color: var(--fool); }}
[data-testid="stExpanderDetails"] {{ background: var(--panel); }}
[data-testid="stTextInput"] input {{
  background: var(--panel); color: var(--fg); border-color: var(--line) !important; border-radius: 8px;
}}
[data-testid="stTextInput"] input:focus {{ border-color: var(--fool) !important; box-shadow: 0 0 0 1px var(--fool); }}
[data-testid="stFileUploaderDropzone"] {{ background: var(--panel); border: 1px dashed var(--line); border-radius: 10px; }}
[data-testid="stFileUploaderDropzone"] * {{ color: var(--muted); }}

/* chart image: this one PNG is pre-rendered on white, so frame it as a deliberate card
   instead of letting it float as a stray white rectangle in dark mode */
[data-testid="stImage"] {{
  background: #ffffff; border: 1px solid var(--line); border-radius: 12px; padding: 12px;
}}
[data-testid="stImage"] img {{ border-radius: 6px; }}

/* markdown tables (comparison.md) + our own history table */
.stApp table {{ border-collapse: collapse; width: 100%; font-size: .92rem; }}
.stApp table th, .stApp table td {{ border-bottom: 1px solid var(--line); padding: 7px 10px; text-align: left; }}
.stApp table th {{ color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .03em; }}
.fp-card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px 8px; }}
.fp-legend {{ display: flex; gap: 18px; font-size: 12px; color: var(--muted); margin-top: 6px; }}
.fp-legend i {{ display: inline-block; width: 12px; vertical-align: middle; margin-right: 5px; }}

::-webkit-scrollbar {{ width: 10px; height: 10px; }}
::-webkit-scrollbar-thumb {{ background: var(--line); border-radius: 6px; }}
</style>""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- data
@st.cache_resource
def models():
    return baseline(), Detector.load("foolproof"), tamper.Tamper()


@st.cache_data
def bundle():
    load = lambda p: [json.loads(l) for l in (config.REPO / "demo" / p).read_text(encoding="utf-8").splitlines() if l.strip()]  # noqa: E731
    return load("targets.jsonl"), load("donors.jsonl")


def kb(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < 1 << 20 else f"{n / (1 << 20):.1f} MB"


def op_text(op) -> str:
    p = dict(op.params)
    if "nbytes" in p:
        p["nbytes"] = kb(p["nbytes"])
    return OP_WORDS[op.name].format(**p)


def badge(text: str, color: str) -> str:
    return (f"<span style='background:{color};color:white;padding:6px 14px;border-radius:6px;"
            f"font-weight:700;font-size:1.05rem'>{text}</span>")


def verdict_badge(score: float, thr: float, who: str) -> str:
    mal = score >= thr
    return badge(f"{html.escape(who)}: {'MALICIOUS' if mal else 'BENIGN'}  ·  score {score:.3f}",
                 RED if mal else GREEN)


def reason_bars(e: dict, side: str, color: str, n: int = 5) -> str:
    rows = e[side][:n]
    if not rows:
        return "<p style='opacity:0.65'>nothing notable</p>"
    # one scale for BOTH sides, so a small benign push never looks as big as a large malicious one
    m = max(abs(r["log_odds"]) for s in ("pushes_malicious", "pushes_benign") for r in e[s][:n]) or 1
    rows_html = []
    for r in rows:
        w = int(100 * abs(r["log_odds"]) / m)
        ev = ""
        if r.get("evidence"):
            ev = f"<div style='opacity:0.65;font-size:0.8rem'>e.g. {html.escape(', '.join(r['evidence'][:3]))}</div>"
        rows_html.append(  # text inherits the theme colour so it reads in light and dark mode
            f"<div style='margin:6px 0'><div style='font-size:0.9rem'>{html.escape(r['reason'])} "
            f"<span style='opacity:0.65'>({r['log_odds']:+.2f})</span></div>"
            f"<div style='background:{color};height:8px;width:{w}%;border-radius:4px'></div>{ev}</div>")
    return "".join(rows_html)


def show_explanation(det: Detector, x: np.ndarray, raw: dict | None, who: str):
    e = explain.explain(det.boosters()[0], x, det.threshold, raw=raw)
    c1, c2 = st.columns(2)
    with c1:
        st.markdown(f"**Evidence pushing {who} toward _malicious_**")
        st.markdown(reason_bars(e, "pushes_malicious", RED), unsafe_allow_html=True)
    with c2:
        st.markdown(f"**Evidence pushing {who} toward _benign_**")
        st.markdown(reason_bars(e, "pushes_benign", GREEN), unsafe_allow_html=True)
    return e


def show_tamper(T: tamper.Tamper, x: np.ndarray):
    t = T.explain(x)
    if t["tampered"]:
        st.markdown(badge(f"⚠ TAMPER ALARM · {t['tamper_score']:.2f}", AMBER), unsafe_allow_html=True)
        st.markdown("This file shows traces of evasion edits: " + html.escape("; ".join(t["looks_like"])) + ".")
    else:
        st.markdown(f"Tamper signal: **{t['tamper_score']:.2f}** (alarm at {t['threshold']:.2f}): no sign of evasion edits.")
    return t


def trace_chart(res, thr: float) -> None:
    """Theme-reactive inline SVG (replaces st.line_chart): a native Vega chart bakes its
    background/axis colours in at render time from Streamlit's OWN static theme config, so
    it can't follow our session-state toggle. This draws it ourselves with var(--token)
    colours, which the browser re-resolves live the instant the toggle flips the CSS above --
    no data recompute, no rerender, just a repaint."""
    q = [0] + [a for a, _ in res.score_trace]
    s = [res.start_score] + [sc for _, sc in res.score_trace]
    W, H, L, R, Tp, B = 680, 220, 44, 14, 14, 30
    n = len(q)

    def x(i): return L + i * (W - L - R) / max(n - 1, 1)

    def y(v): return Tp + (1 - v) * (H - Tp - B)

    pts = " ".join(f"{x(i):.1f},{y(s[i]):.1f}" for i in range(n))
    grid = "".join(
        f'<line x1="{L}" x2="{W - R}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="var(--line)" stroke-width="1"/>'
        f'<text x="{L - 8}" y="{y(v) + 4:.1f}" text-anchor="end" font-size="11" fill="var(--muted)">{int(v * 100)}%</text>'
        for v in (0, .25, .5, .75, 1))
    step = max(1, n // 8)
    xlabels = "".join(
        f'<text x="{x(i):.1f}" y="{H - 8}" text-anchor="middle" font-size="10" fill="var(--muted)">{q[i]}</text>'
        for i in range(0, n, step))
    dots = "".join(f'<circle cx="{x(i):.1f}" cy="{y(s[i]):.1f}" r="3.2" fill="var(--base)"/>' for i in range(n))
    svg = f"""<div class="fp-card">
<svg viewBox="0 0 {W} {H}" style="width:100%;height:auto;display:block" role="img"
     aria-label="Baseline score versus attacker queries, threshold {thr:.3f}">
  {grid}
  <line x1="{L}" x2="{W - R}" y1="{y(thr):.1f}" y2="{y(thr):.1f}" stroke="var(--caution)"
        stroke-width="1.5" stroke-dasharray="4 3"/>
  <polyline points="{pts}" fill="none" stroke="var(--base)" stroke-width="2.2"
            stroke-linejoin="round" stroke-linecap="round"/>
  {dots}
  {xlabels}
</svg>
<div class="fp-legend">
  <span><i style="height:2px;background:var(--base)"></i>baseline score</span>
  <span><i style="border-top:1.5px dashed var(--caution)"></i>alarm threshold</span>
  <span style="margin-left:auto">attacker queries &rarr;</span>
</div>
</div>"""
    st.markdown(svg, unsafe_allow_html=True)


def history_table(hist: list[dict]) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(r['file'])}</td><td>{r['size']}</td>"
        f"<td style='font-variant-numeric:tabular-nums'>{r['baseline']:.3f}</td>"
        f"<td style='font-variant-numeric:tabular-nums'>{r['foolproof']:.3f}</td>"
        f"<td style='font-variant-numeric:tabular-nums'>{r['tamper']:.2f}</td>"
        f"<td>{html.escape(r['parse'])}</td></tr>" for r in hist)
    return (f'<table class="fp-table"><thead><tr><th>File</th><th>Size</th><th>Baseline</th>'
            f"<th>FoolProof</th><th>Tamper</th><th>Parse</th></tr></thead><tbody>{rows}</tbody></table>")


# --------------------------------------------------------------------------- page
inject_theme(TOK)
b, fp, T = models()
targets, donors = bundle()
cmp_path = config.RESULTS_DIR / "comparison.json"
cmp = json.loads(cmp_path.read_text()) if cmp_path.exists() else None

head_l, head_r = st.columns([6, 1])
with head_l:
    st.title("🛡️ FoolProof")
    st.markdown("**The malware detector that can't be fooled (easily).** An AI attacker disguises malware "
                "with edits that keep it working; FoolProof is trained to see through them, and explains every verdict.")
with head_r:
    st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
    st.toggle("🌙 Dark", key="dark_mode", help="Switch the whole page between dark and light -- everything "
                                               "re-themes live: badges, charts, history table included.")

if cmp:
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Under attack · Baseline", f"{100 * cmp['baseline']['attack']['detection_rate_under_attack']:.1f}%",
              help="Share of held-out test malware still detected after the AI attacker (300 queries, 10 edits)")
    m2.metric("Under attack · FoolProof", f"{100 * cmp['foolproof']['attack']['detection_rate_under_attack']:.1f}%",
              help="Same attacker, same budget, same seeds")
    m3.metric("False alarms · FoolProof", f"{100 * cmp['foolproof']['test']['fpr']:.2f}%",
              help="Legitimate test files wrongly flagged as malicious")
    m4.metric("No attack · FoolProof", f"{100 * cmp['foolproof']['test']['tpr']:.1f}%",
              help="Share of normal test malware detected")

tab1, tab2, tab3, tab4 = st.tabs(["① Threat in action", "② FoolProof catches it",
                                  "③ Legit file passes", "📊 Results & limits"])

# ---------------------------------------------------------------- 1. threat
with tab1:
    st.subheader("An AI attacker disguises real malware until the old detector says 'benign'")
    st.caption("Held-out Win64 test malware (never used for training). The attacker only sees the detector's score, "
               f"and may make at most {BUDGET['max_ops']} edits and {BUDGET['max_queries']} queries. Every edit is additive "
               "or touches metadata Windows ignores, so the program would still run. Simulated in EMBER feature space, no binaries.")
    labels = [f"{t.get('family') or 'unknown family'} · {t['sha256'][:12]}"
              + ("  (also fools FoolProof)" if t["story"] == "still_evades" else "") for t in targets]
    i = st.selectbox("Pick a malware sample", range(len(targets)), format_func=lambda k: labels[k])
    tgt = targets[i]
    x0 = vectorize(tgt)
    st.markdown(verdict_badge(float(b.predict(x0)[0]), b.threshold, "Baseline, original file"),
                unsafe_allow_html=True)
    if st.button("🚀 Run the AI attacker against the baseline", type="primary"):
        with st.spinner("Attacker is searching for a disguise..."):
            res = attack(tgt, Oracle(b.predict), b.threshold, donors, seed=tgt["demo_seed"], **BUDGET)
        st.session_state["atk"] = {"i": i, "res": res}
    atk = st.session_state.get("atk")
    if atk and atk["i"] == i:
        res = atk["res"]
        c1, c2, c3 = st.columns(3)
        c1.metric("Baseline score", f"{res.final_score:.3f}", f"{res.final_score - res.start_score:+.3f}", delta_color="normal")
        c2.metric("Queries used", res.queries)
        c3.metric("Edits applied", len(res.ops))
        trace_chart(res, b.threshold)
        st.markdown("**What the attacker did:**")
        for op in res.ops:
            st.markdown(f"- {op_text(op)}")
        x1 = vectorize(res.final_raw)
        st.markdown(verdict_badge(float(b.predict(x1)[0]), b.threshold, "Baseline, disguised file")
                    + ("&nbsp;&nbsp;❌ **fooled**" if res.evaded else "&nbsp;&nbsp;✅ held"), unsafe_allow_html=True)
        if res.evaded:
            st.info("Go to **② FoolProof catches it** to score the same disguised file with FoolProof.")

# ---------------------------------------------------------------- 2. foolproof
with tab2:
    atk = st.session_state.get("atk")
    if not atk:
        st.info("Run the attacker in **① Threat in action** first.")
    else:
        tgt, res = targets[atk["i"]], atk["res"]
        x1 = vectorize(res.final_raw)
        st.subheader("The same disguised file, scored by FoolProof")
        s1 = float(fp.predict(x1)[0])
        st.markdown(verdict_badge(s1, fp.threshold, "FoolProof") +
                    ("&nbsp;&nbsp;✅ **not fooled**" if s1 >= fp.threshold else "&nbsp;&nbsp;❌ fooled too"),
                    unsafe_allow_html=True)
        st.markdown("")
        show_tamper(T, x1)
        st.markdown("#### Why FoolProof decided this")
        show_explanation(fp, x1, res.final_raw, "FoolProof")
        with st.expander("Why was the baseline fooled? (its view of the same disguised file)"):
            e = explain.explain(b.boosters()[0], x1, b.threshold, raw=res.final_raw)
            st.markdown(reason_bars(e, "pushes_benign", GREEN), unsafe_allow_html=True)
            st.caption(f"{100 * e['benign_evidence_attacker_controllable_share']:.0f}% of the baseline's 'benign' "
                       "evidence comes from features an attacker can change for free.")
        st.divider()
        st.markdown("#### Fair fight: attack FoolProof directly, same budget")
        if st.button("⚔️ Run the AI attacker against FoolProof"):
            with st.spinner("Attacker is searching..."):
                r2 = attack(tgt, Oracle(fp.predict), fp.threshold, donors, seed=tgt["demo_seed"], **BUDGET)
            st.session_state["atk_fp"] = {"i": atk["i"], "res": r2}
        a2 = st.session_state.get("atk_fp")
        if a2 and a2["i"] == atk["i"]:
            r2 = a2["res"]
            st.markdown(f"Score {r2.start_score:.3f} → **{r2.final_score:.3f}** after {r2.queries} queries "
                        f"and {len(r2.ops)} edits (threshold {fp.threshold:.3f}).")
            st.markdown(verdict_badge(r2.final_score, fp.threshold, "FoolProof under direct attack")
                        + ("&nbsp;&nbsp;❌ evaded" if r2.evaded else "&nbsp;&nbsp;✅ held"), unsafe_allow_html=True)
            if r2.evaded:
                show_tamper(T, vectorize(r2.final_raw))

# ---------------------------------------------------------------- 3. legit
with tab3:
    st.subheader("A real, legitimate program from this computer")
    st.caption("The file is only read and parsed (thrember) in memory; nothing is ever written to disk, "
               "executed or modified. Use legitimate files only -- this demo is not a sandbox. "
               "Scan as many files as you like, one after another. Any file extension is accepted: "
               "a file with the wrong (or no) extension is just reported as 'not a Windows program', "
               "not rejected by the uploader.")
    path = st.text_input("Path to a Windows program (.exe / .dll)", r"C:\Windows\System32\notepad.exe")
    up = st.file_uploader(
        "...or upload a file",
        help="Any file is accepted, not just .exe/.dll. Real-world samples (and some legitimate "
             "files -- .sys drivers, .scr screensavers, .ocx/.cpl controls) often carry a different "
             "or missing extension; the parser (foolproof/vectors.py) doesn't need the extension to "
             "be right, it reports 'not a Windows program' itself for anything that isn't a valid PE.")
    name, bytez = None, None
    if up is not None:
        name, bytez = up.name, up.getvalue()          # kept in memory only; never written to disk
    elif path and Path(path).is_file():
        name, bytez = Path(path).name, Path(path).read_bytes()
    # Identifies the file currently loaded in the widgets above, so a stale scan from a
    # PREVIOUS file never lingers on screen looking current once a new one is loaded.
    cur_id = (name, len(bytez)) if name else None
    if name and st.button("🔎 Scan this file", type="primary"):
        try:
            x, raw, warnings = vectorize_bytes(bytez)
            st.session_state["scan"] = (cur_id, name, x, raw, warnings)
            hist = st.session_state.setdefault("scan_history", [])
            hist.insert(0, {
                "file": name, "size": kb(raw["general"]["size"]),
                "baseline": float(b.predict(x)[0]), "foolproof": float(fp.predict(x)[0]),
                "tamper": float(T.score(x)[0]), "parse": "clean" if not warnings else f"{len(warnings)} degraded",
            })
            del hist[15:]  # keep the demo snappy across many consecutive scans
        except ValueError as exc:  # only raised for an over-the-limit file; malformed PEs degrade instead
            st.error(f"Could not read {name}: {exc}")
    scan = st.session_state.get("scan")
    if scan and scan[0] != cur_id and cur_id is not None:
        st.info(f"📄 **{html.escape(name)}** is loaded but not scanned yet -- click **🔎 Scan this file** above.")
    elif scan:
        _, name, x, raw, warnings = scan
        st.markdown(f"**{html.escape(Path(name).name)}**, {kb(raw['general']['size'])}, "
                    f"{'signed' if (raw.get('authenticode') or {}).get('num_certs') else 'unsigned'}")
        if warnings:
            st.warning(f"⚠ Could not fully parse this file as a PE: {len(warnings)} feature group(s) "
                       f"degraded ({html.escape(', '.join(warnings))}). A file this malformed is itself suspicious -- "
                       "real malware often corrupts its own headers to break static-analysis tools -- "
                       "so the verdict below is still computed, on whatever structure did parse.")
        c1, c2 = st.columns(2)
        c1.markdown(verdict_badge(float(b.predict(x)[0]), b.threshold, "Baseline"), unsafe_allow_html=True)
        c2.markdown(verdict_badge(float(fp.predict(x)[0]), fp.threshold, "FoolProof"), unsafe_allow_html=True)
        st.markdown("")
        show_tamper(T, x)
        st.markdown("#### Why FoolProof decided this")
        show_explanation(fp, x, raw, "FoolProof")
    hist = st.session_state.get("scan_history")
    if hist:
        with st.expander(f"📋 Scanned this session ({len(hist)})", expanded=False):
            st.markdown(history_table(hist), unsafe_allow_html=True)
            if st.button("Clear history", key="clear_scan_history"):
                st.session_state["scan_history"] = []
                st.rerun()

# ---------------------------------------------------------------- 4. results
with tab4:
    st.subheader("Measured on unseen data (regenerate with scripts/m3_evaluate.py)")
    png = config.RESULTS_DIR / "attack_comparison.png"
    if png.exists():
        st.image(str(png), width=820)
    md = config.RESULTS_DIR / "comparison.md"
    if md.exists():
        st.markdown(md.read_text(encoding="utf-8").split("\n", 2)[2])
    tm = config.RESULTS_DIR / "tamper_metrics.json"
    if tm.exists():
        t = json.loads(tm.read_text())["test"]
        st.markdown(f"**Tamper alarm (test):** flags {100 * t['flagged_attacked_malware']:.1f}% of attacked malware, "
                    f"{100 * t['flagged_perturbed_benign']:.1f}% of edited goodware, false alarm on "
                    f"{100 * t['false_alarm_clean_test_benign_all']:.1f}% of untouched goodware (AUC {t['auc_clean_vs_tampered']:.3f}).")
    st.markdown("#### What still gets through (honest limits)")
    st.markdown(
        "- Attacks happen in **EMBER feature space**, an approximation of editing real binaries.\n"
        "- FoolProof is robust to the **attack family it was trained against**; a smarter attacker may do better.\n"
        "- Real-world evasive Win64 malware (EMBER2024 challenge set) is still mostly missed by both models.\n"
        "- Every false positive falsely accuses legitimate software: see `results/false_positives.md`.")
