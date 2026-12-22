"""Writes the report of a scan as an HTML page, a JSON file or a PDF."""

import html
import json
import os
from datetime import datetime
from utils.logger import get_logger

SEVERITIES = ["critical", "high", "medium", "low", "info"]
NOTICE = "Only for systems you own or have written permission to test."

STYLE = """
:root {
  --ground: #faf7fb; --panel: #ffffff; --line: #dfd5e4; --ink: #251430; --soft: #64546d; --accent: #3d1f4a;
  --critical: #a11235; --high: #9a4600; --medium: #725500; --low: #3a673a; --info: #2c5c82;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 16px/1.6 system-ui, -apple-system, 'Segoe UI', sans-serif; }
h1, h2, p, dl, dd, ul { margin: 0; }
h1 { font-size: 1.75rem; line-height: 1.25; }
h2 { font-size: 1.25rem; line-height: 1.35; }
code { font: .9375em ui-monospace, Menlo, Consolas, 'DejaVu Sans Mono', monospace; overflow-wrap: anywhere; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 0 24px; }
header { background: var(--accent); color: #fff; padding: 32px 0; }
header code { display: block; margin-top: 4px; font-size: 1.0625rem; }
header dl { display: flex; flex-wrap: wrap; gap: 8px 40px; margin-top: 20px; }
header dt { color: #d8c8df; font-size: .875rem; }
.sum { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: 32px 64px; align-items: center; padding: 36px 0; }
.score { display: flex; align-items: baseline; gap: 12px; }
.score b { font-size: 3.5rem; line-height: 1; }
.sum p + p { margin-top: 8px; color: var(--soft); }
.counts { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--line); border-radius: 6px; background: var(--panel); }
.counts div { display: flex; flex-direction: column-reverse; padding: 16px 20px; border-left: 1px solid var(--line); }
.counts div:first-child { border-left: 0; }
.counts dd { font-size: 1.75rem; font-weight: 600; line-height: 1.2; }
.counts dt { color: var(--soft); }
section { padding-bottom: 40px; }
section > p { margin-top: 6px; color: var(--soft); }
table { width: 100%; margin-top: 14px; border-collapse: collapse; }
th, td { padding: 12px 20px 12px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--soft); font-weight: 400; font-size: .875rem; }
td > b { display: block; }
.findings td:nth-child(2) { width: 36%; }
td ul { padding-left: 1.1em; }
.critical { color: var(--critical); } .high { color: var(--high); } .medium { color: var(--medium); } .low { color: var(--low); } .info { color: var(--info); }
.sev { width: 6.5em; font-weight: 600; }
.site { display: grid; grid-template-columns: 12em minmax(0, 1fr); margin-top: 14px; }
.site dt, .site dd { padding: 12px 0; border-bottom: 1px solid var(--line); }
.site dt { color: var(--soft); }
footer { padding: 24px 0 40px; border-top: 1px solid var(--line); color: var(--soft); font-size: .9375rem; }
@media (max-width: 760px) {
  .sum { grid-template-columns: minmax(0, 1fr); }
  .counts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .counts div:nth-child(3) { border-left: 0; }
  .counts div:nth-child(n+3) { border-top: 1px solid var(--line); }
  thead { display: none; }
  tr { display: block; padding: 12px 0; border-bottom: 1px solid var(--line); }
  td, .sev, .findings td:nth-child(2) { display: block; width: auto; padding: 2px 0; border: 0; }
  .site { grid-template-columns: minmax(0, 1fr); }
  .site dt { padding-bottom: 0; border: 0; }
  .site dd { padding-top: 0; }
}
@media print { body { background: #fff; } tr { break-inside: avoid; } header { color: var(--ink); background: none; } header dt { color: var(--soft); } }
"""


def esc(value) -> str:
    """What a scanned host sends back is only ever printed as text."""
    return html.escape(str("" if value is None else value), quote=True)


def when(stamp: str) -> str:
    return str(stamp)[:16].replace("T", " ") if stamp else "unknown"


def score_word(score: float) -> str:
    return "Critical" if score >= 70 else "High" if score >= 50 else "Medium" if score >= 30 else "Low"


def table(name: str, heads: list, rows: list) -> str:
    if not rows:
        return ""
    head = "".join(f"<th>{h}</th>" for h in heads)
    return f'<table class="{name}"><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table>'


def section(title: str, body: str, note: str = "") -> str:
    if not body:
        return ""
    return f"<section><h2>{title}</h2>{f'<p>{note}</p>' if note else ''}{body}</section>"


class ReportGenerator:
    def __init__(self, results: dict, output_dir: str = "reports"):
        self.results = results
        self.output_dir = output_dir
        self.logger = get_logger()
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.target_slug = results.get("target", "target").replace("https://", "").replace("http://", "").replace("/", "_")[:40]

    def generate(self, fmt: str = "html") -> str:
        os.makedirs(self.output_dir, exist_ok=True)
        if fmt == "html":
            return self._generate_html()
        elif fmt == "json":
            return self._generate_json()
        elif fmt == "pdf":
            return self._generate_pdf()
        else:
            raise ValueError(f"Unknown format: {fmt}")

    def _path(self, ending: str) -> str:
        return os.path.join(self.output_dir, f"report_{self.target_slug}_{self.timestamp}.{ending}")

    def _by_severity(self, items: list) -> list:
        order = {s: i for i, s in enumerate(SEVERITIES)}
        return sorted(items, key=lambda v: order.get(str(v.get("severity", "info")).lower(), len(order)))

    # HTML

    def _generate_html(self) -> str:
        r = self.results
        vulns = self._by_severity(r.get("vulnerabilities", []))
        recon = r.get("recon", {})
        score = r.get("risk_score", 0)
        counts = {s: sum(1 for v in vulns if str(v.get("severity", "info")).lower() == s) for s in SEVERITIES}
        word = score_word(score)
        figures = "".join(f"<div><dt>{s.capitalize()}</dt><dd class=\"{s}\">{counts[s]}</dd></div>" for s in SEVERITIES[:4])

        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scan report: {esc(r.get('target', ''))}</title>
<style>{STYLE}</style>
</head>
<body>
<header><div class="wrap">
  <h1>Scan report</h1>
  <code>{esc(r.get('target', ''))}</code>
  <dl>
    <div><dt>Mode</dt><dd>{esc(r.get('mode', ''))}</dd></div>
    <div><dt>Started</dt><dd>{esc(when(r.get('scan_start', '')))}</dd></div>
    <div><dt>Finished</dt><dd>{esc(when(r.get('scan_end', '')))}</dd></div>
  </dl>
</div></header>
<main class="wrap">
  <div class="sum">
    <div>
      <p class="score {word.lower()}"><b>{esc(score)}</b> {word} risk</p>
      <p>Points for each finding and each likely problem, added up to 100 at most. It helps to order the work, and it does not replace reading the findings.</p>
    </div>
    <dl class="counts">{figures}</dl>
  </div>
  {self._findings(vulns)}
  {self._likely(r.get('ml_predictions', []))}
  {self._ports(r.get('ports', {}))}
  {self._site(recon)}
</main>
<footer><div class="wrap">VulnScan Framework, by Ali AlEnezi. {NOTICE}</div></footer>
</body>
</html>
"""
        path = self._path("html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(page)
        return path

    def _findings(self, vulns: list) -> str:
        rows = []
        for v in vulns:
            sev = str(v.get("severity", "info")).lower()
            where = f"<code>{esc(v.get('url', ''))}</code>"
            if v.get("parameter") not in (None, "", "N/A"):
                where += f"<br>in <code>{esc(v['parameter'])}</code>"
            rows.append(
                f"<tr><td class=\"sev {sev if sev in SEVERITIES else 'info'}\">{esc(sev.capitalize())}</td>"
                f"<td><b>{esc(v.get('type', ''))}</b>{where}</td>"
                f"<td>{esc(v.get('description', ''))}</td><td>{esc(v.get('remediation', ''))}</td></tr>"
            )
        body = table("findings", ["Level", "Finding", "What it means", "How to fix it"], rows)
        return section("Findings", body or "<p>The tests that ran found nothing. That does not prove that nothing is there.</p>")

    def _likely(self, preds: list) -> str:
        rows = []
        for p in preds[:10]:
            sev = str(p.get("severity", "medium")).lower()
            checks = "".join(f"<li>{esc(x)}</li>" for x in p.get("predicted_vulns", []))
            refs = ", ".join(p.get("cve_refs", []))
            rows.append(
                f"<tr><td class=\"sev {sev if sev in SEVERITIES else 'info'}\">{esc(sev.capitalize())}</td>"
                f"<td><b>{esc(p.get('name', ''))}</b>{esc(p.get('confidence_pct', ''))}</td>"
                f"<td><ul>{checks}</ul></td><td>{esc(refs)}</td></tr>"
            )
        return section("Likely problems", table("likely", ["Level", "Seen, and how likely", "Check for", "CVE"], rows),
                       "Guesses from what is open and what the site runs. None of these was tested.")

    def _ports(self, ports: dict) -> str:
        rows = []
        for port, d in sorted(((int(p), d) for p, d in ports.items() if isinstance(d, dict) and d.get("state") == "open"), key=lambda x: x[0]):
            rows.append(
                f"<tr><td><b>{port}</b></td><td>{esc(d.get('service', ''))}</td>"
                f"<td><code>{esc(d.get('version') or str(d.get('banner', ''))[:60])}</code></td>"
                f"<td>{esc(d.get('vulnerability', {}).get('issue', ''))}</td></tr>"
            )
        return section("Open ports", table("ports", ["Port", "Service", "Version or banner", "Note"], rows))

    def _site(self, recon: dict) -> str:
        if not recon:
            return ""
        facts = []
        if recon.get("technologies"):
            facts.append(("Technologies", esc(", ".join(sorted(recon["technologies"])))))
        cert = recon.get("ssl_cert") or {}
        if cert.get("valid"):
            facts.append(("Certificate", f"Valid, from {esc(cert.get('issuer', {}).get('organizationName', 'an unnamed issuer'))}, "
                                         f"{esc(cert.get('days_remaining', '?'))} days left, {len(cert.get('alt_names', []))} names"))
        elif cert:
            facts.append(("Certificate", esc("; ".join(i.get("issue", "") for i in cert.get("issues", [])) or "Not read")))
        waf = recon.get("waf") or {}
        facts.append(("Application firewall", f"{esc(waf.get('name'))}, {esc(waf.get('confidence', 0))}% sure" if waf.get("detected") else "None seen"))
        if recon.get("subdomains"):
            facts.append(("Subdomains", "<br>".join(f"<code>{esc(s.get('subdomain', ''))}</code> {esc(s.get('ip', ''))}" for s in recon["subdomains"])))
        if recon.get("open_paths"):
            facts.append(("Paths that answer", "<br>".join(f"<code>{esc(p.get('path', ''))}</code> {esc(p.get('status', ''))}" for p in recon["open_paths"])))
        return section("What the site shows", "<dl class=\"site\">" + "".join(f"<dt>{t}</dt><dd>{d}</dd>" for t, d in facts) + "</dl>")

    # JSON

    def _generate_json(self) -> str:
        path = self._path("json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, default=str)
        return path

    # PDF, with reportlab

    def _generate_pdf(self) -> str:
        path = self._path("pdf")
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib import colors
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.units import cm
        except ImportError:
            path = self._path("txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("reportlab is not installed, so this is the report as text. pip install reportlab\n\n")
                f.write(json.dumps(self.results, indent=2, default=str))
            return path

        r = self.results
        vulns = self._by_severity(r.get("vulnerabilities", []))
        score = r.get("risk_score", 0)
        ink, soft, line, accent = (colors.HexColor(c) for c in ("#251430", "#64546d", "#dfd5e4", "#3d1f4a"))
        base = getSampleStyleSheet()
        title = ParagraphStyle("title", parent=base["Heading1"], fontSize=20, textColor=ink, spaceAfter=4)
        lead = ParagraphStyle("lead", parent=base["Normal"], fontSize=10, textColor=soft, spaceAfter=16)
        h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, textColor=ink, spaceAfter=6)
        cell = ParagraphStyle("cell", parent=base["Normal"], fontSize=8.5, leading=11, textColor=ink, wordWrap="CJK")
        head = ParagraphStyle("head", parent=cell, textColor=colors.white)
        look = TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), accent),
            ("LINEBELOW", (0, 1), (-1, -1), 0.5, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])

        def grid(rows, widths):
            cells = [[Paragraph(esc(x), head if i == 0 else cell) for x in row] for i, row in enumerate(rows)]
            t = Table(cells, colWidths=[w * cm for w in widths], repeatRows=1)
            t.setStyle(look)
            return t

        def count(level):
            return str(sum(1 for v in vulns if str(v.get("severity", "")).lower() == level))

        story = [
            Paragraph("Scan report", title),
            Paragraph(esc(f"{r.get('target', '')}, mode {r.get('mode', '')}, finished {when(r.get('scan_end', ''))}"), lead),
            Paragraph("Summary", h2),
            grid([["What", "Result"], ["Risk score", f"{score} of 100, {score_word(score).lower()}"], ["Critical", count("critical")],
                  ["High", count("high")], ["Medium", count("medium")], ["Low", count("low")],
                  ["Likely problems", str(len(r.get("ml_predictions", [])))]], [6, 11]),
            Spacer(1, 0.6 * cm),
        ]
        if vulns:
            story += [Paragraph("Findings", h2), grid([["Level", "Finding", "Address", "Parameter"]] + [
                [str(v.get("severity", "")).capitalize(), v.get("type", ""), v.get("url", ""), v.get("parameter", "")] for v in vulns], [2, 5, 6.5, 3.5]), Spacer(1, 0.6 * cm)]
        story.append(Paragraph(f"VulnScan Framework, by Ali AlEnezi. {NOTICE}", ParagraphStyle("foot", parent=base["Normal"], fontSize=8, textColor=soft)))
        SimpleDocTemplate(path, pagesize=A4, rightMargin=2 * cm, leftMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm).build(story)
        return path
