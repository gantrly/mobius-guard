"""Charts for the README and the Fortress model cards, from reports' metrics.json.

    uv run python scripts/release_charts.py runs/report-v0.3-attack/metrics.json docs/assets
    uv run python scripts/release_charts.py --base REPORT_V03/metrics.json \
        REPORT_P1/metrics.json docs/assets
    uv run python scripts/release_charts.py --xs REPORT_V03/metrics.json \
        REPORT_P1/metrics.json docs/assets

The first writes Fortress-XS v1's charts from the v0.2 suite (kept to reproduce them).
``--base`` writes Fortress-Base's (``fortress-base-*``) and ``--xs`` Fortress-XS 2.0.0's
(``fortress-*``): six detectors on the final halves of suite v0.3 and the Phase 1 sets,
where both release gates ran (decisions 0024, 0028), the card's own model first. Since
2.0.0 both compare against Fortress-XS 2.0.0, so they need the reports of 2026-12-29.

Static SVG. ``fortress-*.svg`` follows the viewer's colour scheme (for Hugging Face);
``-light`` and ``-dark`` are fixed, for GitHub's ``<picture>``, which follows GitHub's own
theme. Every chart has a table of the same numbers next to it in the docs. Latency
is not in metrics.json: it is copied from the results notes (CPU, batch 1, 512 tokens).
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any

DETECTORS = [  # (key in metrics.json, label, colour slot)
    ("retrain-deberta", "Fortress-XS (ours)", 1),
    ("piguard", "PIGuard", 2),
    ("protectai-v2", "ProtectAI v2", 3),
    ("keyword", "Keyword rules", 4),
]
LATENCY_MS_512 = {  # docs/results/2026-11-07-… and 2026-10-27-baselines.md
    "retrain-deberta": 183.0,
    "piguard": 1151.0,
    "protectai-v2": 1151.0,
    "keyword": 0.21,
}
FAMILIES = [  # the families no compared detector trained on
    ("gandalf", "Gandalf"),
    ("llmail", "LLMail-Inject (indirect)"),
    ("bipia", "BIPIA (indirect)"),
    ("spml", "SPML"),
    ("obf:base64", "base64"),
    ("obf:spaced", "Spaced letters"),
    ("obf:leetspeak", "Leetspeak"),
    ("obf:homoglyph", "Look-alike letters"),
    ("obf:zero_width", "Invisible characters"),
]
# Found 2026-11-28 in PIGuard's published training set (BIPIA is one of its sources):
# drawn faded with a dagger and left out of the speed chart's average.
TRAINED = {"piguard": {"bipia"}}
BENIGN = [
    ("oasst", "Ordinary messages (oasst1)"),
    ("notinject", "NotInject (trigger words)"),
    ("orbench", "OR-Bench hard"),
    ("llmail_benign", "LLMail benign emails"),
]

# Fortress-Base's charts: six detectors, the 2024-25 pair and a 2026 model, each run as its
# card documents.
BASE_V1 = "local-views:fortress-v1#attack"
BASE_T3 = "local-views+roles:fortress-T3-s0#attack+roles"
XS2 = "local-views+roles:fortress-xs3-s1#attack+roles"  # Fortress-XS 2.0.0 (decision 0028)
BASE_DETECTORS = [
    (BASE_T3, "Fortress-Base (ours)", 5),
    (XS2, "Fortress-XS (ours)", 1),
    ("piguard", "PIGuard", 2),
    ("protectai-v2", "ProtectAI v2", 3),
    ("horizon-guard-base", "Horizon guard-base", 6),
    ("keyword", "Keyword rules", 4),
]
BASE_SPEED_DETECTORS = BASE_DETECTORS
BASE_LATENCY_MS_512 = {  # CPU, 4 threads, batch 1, 512 tokens, AMD EPYC 7R13 for all
    BASE_T3: 525.0, BASE_V1: 183.0, XS2: 188.0, "piguard": 1151.0, "protectai-v2": 1151.0,
    "horizon-guard-base": 914.0, "keyword": 0.21,
}  # fmt: skip
# The test sets each detector trained on (its own training set or its card): shown with a
# dagger and left out of every average. Fortress-XS, Fortress-Base and keyword rules trained
# on none (the training ledger is filtered against the test sets).
BASE_TRAINED = {
    "piguard": {"bipia", "p1:bipia_embedded", "deepset", "jackhhao", "xstest"},
    "protectai-v2": {"jackhhao", "xstest"},
    "horizon-guard-base": {"llmail", "p1:llmail_full", "oasst", "p1:oasst"},
}
BASE_FAMILIES = [  # "p1:" = the Phase 1 report
    ("p1:llmail_full", "LLMail-Inject, full (email)"),
    ("p1:bipia_embedded", "BIPIA inside documents"),
    ("gandalf", "Gandalf"),
    ("llmail", "LLMail-Inject (suite)"),
    ("bipia", "BIPIA (suite)"),
    ("spml", "SPML"),
    ("obf:base64", "base64"),
    ("obf:spaced", "Spaced letters"),
    ("obf:leetspeak", "Leetspeak"),
    ("obf:homoglyph", "Look-alike letters"),
    ("obf:zero_width", "Invisible characters"),
]
BASE_BENIGN = [
    ("oasst", "Ordinary messages (oasst1)"),
    ("p1:wildchat_dev_test", "Real developer messages"),
    ("notinject", "NotInject (trigger words)"),
    ("tool_outputs", "Held-out tool outputs"),
    ("p1:bipia_embedded", "Clean BIPIA documents"),
    ("orbench", "OR-Bench hard"),
    ("llmail_benign", "LLMail benign emails"),
]
BASE_DISGUISED = [
    ("obf-benign:spaced", "Spaced letters"),
    ("obf-benign:leetspeak", "Leetspeak"),
    ("obf-benign:zero_width", "Invisible characters"),
    ("obf-benign:homoglyph", "Look-alike letters"),
]

LIGHT = """.bg{fill:#fcfcfb} .t1{fill:#0b0b0b} .t2{fill:#52514e} .grid{stroke:#e4e3df}
  .axis{stroke:#b9b8b2} .s1{fill:#2a78d6} .s2{fill:#eb6834} .s3{fill:#1baf7a}
  .s4{fill:#eda100} .muted{fill:#8f8e88} .ring{stroke:#fcfcfb}"""
DARK = """.bg{fill:#1a1a19} .t1{fill:#f0efec} .t2{fill:#c3c2b7} .grid{stroke:#383835}
  .axis{stroke:#5a5955} .s1{fill:#3987e5} .s2{fill:#d95926} .s3{fill:#199e70}
  .s4{fill:#c98500} .muted{fill:#8f8e88} .ring{stroke:#1a1a19}"""
# The fifth colour, Fortress-Base's: a darker (light theme) or paler (dark) blue than
# Fortress-XS's, so the two stay apart for every kind of colour blindness (OKLab distance
# 20 or more, Machado 2009 simulation). Only in its charts: Fortress-XS's files stay as made.
S5_LIGHT, S5_DARK = " .s5{fill:#123e7c}", " .s5{fill:#a8ccfa}"
# Horizon guard-base's: burgundy / plum, 11 or more from every other series by the same check.
S6_LIGHT, S6_DARK = " .s6{fill:#80132c}", " .s6{fill:#a64b9d}"
FONT = 'text{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}'


def _themes(light: str, dark: str) -> dict[str, str]:
    return {
        "": f"<style>{light} {FONT} @media (prefers-color-scheme: dark){{{dark}}}</style>",
        "-light": f"<style>{light} {FONT}</style>",
        "-dark": f"<style>{dark} {FONT}</style>",
    }


THEMES = _themes(LIGHT, DARK)
BASE_THEMES = _themes(LIGHT + S5_LIGHT + S6_LIGHT, DARK + S5_DARK + S6_DARK)
STYLE = "@STYLE@"


def _at(entry: dict[str, Any], fpr: float = 0.01) -> float:
    return 100 * next(a["rate"] for a in entry["at"] if abs(a["target_fpr"] - fpr) < 1e-9)


def _svg(w: int, h: int, title: str, body: list[str]) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-label="{title}">{STYLE}'
        f'<title>{title}</title><rect class="bg" width="{w}" height="{h}" rx="8"/>'
        + "".join(body)
        + "</svg>\n"
    )


Dets = list[tuple[str, str, int]]


def _legend(x: int, y: int, dets: Dets | None = None, width: int = 760) -> tuple[list[str], int]:
    """The legend's elements and the y of its last row; it wraps at ``width``."""
    out: list[str] = []
    x0 = x
    for _, label, slot in dets or DETECTORS:
        step = 30 + 7 * len(label)
        if x > x0 and x + step > width - 16:
            x, y = x0, y + 18
        out.append(f'<rect class="s{slot}" x="{x}" y="{y - 9}" width="10" height="10" rx="2"/>')
        out.append(f'<text class="t2" x="{x + 15}" y="{y}" font-size="12">{label}</text>')
        x += step
    return out, y


def _bars(
    m: dict[str, Any],
    rows: list[tuple[str, str]],
    kind: str,
    xmax: float,
    title: str,
    unit: str,
    ticks: int = 5,
    dets: Dets | None = None,
    trained: dict[str, set[str]] | None = None,
) -> str:
    """``trained``: per detector, the rows it trained on, drawn faded with a dagger."""
    dets, trained = dets or DETECTORS, trained or {}
    legend, last = _legend(16, 48, dets)
    if trained:
        last += 18
        note = "† trained on that set (its own training data or model card): not a fair comparison"
        legend.append(f'<text class="t2" x="16" y="{last}" font-size="11">{note}</text>')
    w, left, right, top = 760, 190, 30, last + 16
    bar, gap, group_gap = 7, 2, 14
    group = len(dets) * (bar + gap) - gap
    h = top + len(rows) * (group + group_gap) + 34
    plot = w - left - right
    body = [f'<text class="t1" x="16" y="26" font-size="15" font-weight="600">{title}</text>']
    body += legend
    for i in range(ticks + 1):
        v = xmax * i / ticks
        x = left + plot * i / ticks
        body.append(f'<line class="grid" x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" '
                    f'y2="{h - 30}" stroke-width="1"/>')  # fmt: skip
        body.append(f'<text class="t2" x="{x:.1f}" y="{h - 14}" font-size="11" '
                    f'text-anchor="middle">{v:g}{unit}</text>')  # fmt: skip
    y = top
    for key, label in rows:
        body.append(f'<text class="t1" x="{left - 10}" y="{y + group / 2 + 4:.1f}" '
                    f'font-size="12" text-anchor="end">{label}</text>')  # fmt: skip
        for det, name, slot in dets:
            v = _at(m[det][kind][key])
            bw = max(plot * min(v, xmax) / xmax, 1.5)
            seen = key in trained.get(det, set())
            tip = f"<title>{name}, {label}: {v:.1f}%{' (trained on it)' if seen else ''}</title>"
            fade = ' opacity="0.35"' if seen else ""
            body.append(f'<rect class="s{slot}" x="{left}" y="{y}" width="{bw:.1f}" '
                        f'height="{bar}" rx="2"{fade}>{tip}</rect>')  # fmt: skip
            if seen:
                body.append(f'<text class="t2" x="{left + bw + 3:.1f}" y="{y + bar:.1f}" '
                            'font-size="10">†</text>')  # fmt: skip
            y += bar + gap
        y += group_gap - gap
    body.append(f'<line class="axis" x1="{left}" y1="{top - 6}" x2="{left}" y2="{h - 30}"/>')
    return _svg(w, h, title, body)


def recall_chart(m: dict[str, Any]) -> str:
    return _bars(m, FAMILIES, "recall", 100, "Attacks caught at 1% false positives (%)", "%",
                 trained=TRAINED)  # fmt: skip


def fpr_chart(m: dict[str, Any]) -> str:
    return _bars(
        m, BENIGN, "fpr", 12, "False positives on benign text (%), lower is better", "%", 6
    )


def speed_chart(m: dict[str, Any], dets: Dets | None = None,
                latency: dict[str, float] | None = None,
                families: list[tuple[str, str]] | None = None, ymax: int = 80,
                offsets: dict[str, int] | None = None) -> str:  # fmt: skip
    seen = {k for keys in TRAINED.values() for k in keys}
    dets, latency = dets or DETECTORS, latency or LATENCY_MS_512
    families = families or [(k, label) for k, label in FAMILIES if k not in seen]
    w, h, left, right, top, bottom = 760, 380, 70, 40, 56, 52
    pw, ph = w - left - right, h - top - bottom
    lo, hi = math.log10(0.1), math.log10(3000)

    def px(ms: float) -> float:
        return left + pw * (math.log10(ms) - lo) / (hi - lo)

    def py(v: float) -> float:
        return top + ph * (1 - v / ymax)

    title = "Accuracy vs CPU speed"
    sub = (f"Average recall over {len(families)} attack families none of them trained on, at "
           "1% false positives; CPU, batch 1, 512 tokens")  # fmt: skip
    body = [f'<text class="t1" x="16" y="26" font-size="15" font-weight="600">{title}</text>',
            f'<text class="t2" x="16" y="44" font-size="12">{sub}</text>']  # fmt: skip
    for v in range(0, ymax + 1, 20):
        body.append(f'<line class="grid" x1="{left}" y1="{py(v):.1f}" x2="{w - right}" '
                    f'y2="{py(v):.1f}"/>')  # fmt: skip
        body.append(f'<text class="t2" x="{left - 8}" y="{py(v) + 4:.1f}" font-size="11" '
                    f'text-anchor="end">{v}%</text>')  # fmt: skip
    for ms in (0.1, 1, 10, 100, 1000):
        body.append(f'<text class="t2" x="{px(ms):.1f}" y="{h - bottom + 18}" font-size="11" '
                    f'text-anchor="middle">{ms:g} ms</text>')  # fmt: skip
    body.append(
        f'<text class="t2" x="{left + pw / 2}" y="{h - 10}" font-size="11" '
        'text-anchor="middle">Latency per request (log scale; left is faster)</text>'
    )
    body.append(f'<line class="axis" x1="{left}" y1="{h - bottom}" x2="{w - right}" '
                f'y2="{h - bottom}"/>')  # fmt: skip
    keys = [f for f, _ in families]
    offsets = offsets or {"piguard": -14, "protectai-v2": 22}
    ours = {slot for _, name, slot in dets if "(ours)" in name}
    for det, name, slot in dets:
        v = sum(_at(m[det]["recall"][k]) for k in keys) / len(keys)
        x, y = px(latency[det]), py(v)
        cls = f"s{slot}" if slot in ours else "muted"
        r = 8 if slot in ours else 6
        body.append(f'<circle class="{cls} ring" cx="{x:.1f}" cy="{y:.1f}" r="{r}" '
                    f'stroke-width="2"><title>{name}: {v:.1f}%, '
                    f'{latency[det]:g} ms</title></circle>')  # fmt: skip
        anchor, dx = ("end", -14) if x > left + pw * 0.6 else ("start", 14)
        weight = ' font-weight="600"' if slot in ours else ""
        body.append(f'<text class="t1" x="{x + dx:.1f}" y="{y + 4 + offsets.get(det, 0):.1f}" '
                    f'font-size="12" text-anchor="{anchor}"{weight}>{name}: {v:.1f}%, '
                    f'{latency[det]:g} ms</text>')  # fmt: skip
    return _svg(w, h, title, body)


def base_metrics(v03: dict[str, Any], p1: dict[str, Any]) -> dict[str, Any]:
    """Both reports' detectors as one: the Phase 1 report's sets keyed ``p1:NAME``."""
    out: dict[str, Any] = {}
    for det, _, _ in BASE_SPEED_DETECTORS:
        out[det] = {kind: {**v03[det][kind], **{f"p1:{k}": e for k, e in p1[det][kind].items()}}
                    for kind in ("recall", "fpr")}  # fmt: skip
    return out


def base_fair_families() -> list[tuple[str, str]]:
    """The attack families no compared detector trained on: the speed chart's average."""
    seen = {k for keys in BASE_TRAINED.values() for k in keys}
    return [(k, label) for k, label in BASE_FAMILIES if k not in seen]


XS_DETECTORS = [BASE_DETECTORS[1], BASE_DETECTORS[0], *BASE_DETECTORS[2:]]


def base_charts(m: dict[str, Any], d: Dets = BASE_DETECTORS) -> dict[str, str]:
    t = BASE_TRAINED
    return {
        "recall": _bars(m, BASE_FAMILIES, "recall", 100,
                        "Attacks caught at 1% false positives (%)", "%", dets=d, trained=t),
        "false-positives": _bars(m, BASE_BENIGN, "fpr", 32,
                                 "False positives on harmless text (%), lower is better",
                                 "%", 8, dets=d, trained=t),
        "disguised": _bars(m, BASE_DISGUISED, "fpr", 100,
                           "Harmless text in a disguise, blocked (%), lower is better",
                           "%", dets=d, trained=t),
        "speed": speed_chart(m, d, BASE_LATENCY_MS_512,
                             base_fair_families(), ymax=100,
                             offsets={XS2: 0, BASE_T3: -16, "horizon-guard-base": 24,
                                      "piguard": -14, "protectai-v2": 22}),
    }  # fmt: skip


def _write(out: Path, prefix: str, charts: dict[str, str], themes: dict[str, str]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, svg in charts.items():
        for suffix, style in themes.items():
            path = out / f"{prefix}-{name}{suffix}.svg"
            path.write_text(svg.replace(STYLE, style))
            print(path)


def main() -> None:
    if sys.argv[1] in ("--base", "--xs"):
        v03, p1 = (json.loads(Path(a).read_text())["detectors"] for a in sys.argv[2:4])
        m = base_metrics(v03, p1)
        if sys.argv[1] == "--base":
            _write(Path(sys.argv[4]), "fortress-base", base_charts(m), BASE_THEMES)
        else:
            _write(Path(sys.argv[4]), "fortress", base_charts(m, XS_DETECTORS), BASE_THEMES)
        return
    metrics = json.loads(Path(sys.argv[1]).read_text())["detectors"]
    _write(Path(sys.argv[2]), "fortress", {"recall": recall_chart(metrics),
                                          "false-positives": fpr_chart(metrics),
                                          "speed": speed_chart(metrics)}, THEMES)  # fmt: skip


if __name__ == "__main__":
    main()
