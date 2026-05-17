import json
from datetime import datetime
from core import Finding

# ─── HTML Report ──────────────────────────────────────────

SEVERITY_COLORS = {
    Finding.CRITICAL: "#ff0000",
    Finding.HIGH:     "#ff4444",
    Finding.MEDIUM:   "#ff8800",
    Finding.LOW:      "#ffcc00",
    Finding.INFO:     "#4488ff",
}

SEVERITY_ORDER = {
    Finding.CRITICAL: 0,
    Finding.HIGH:     1,
    Finding.MEDIUM:   2,
    Finding.LOW:      3,
    Finding.INFO:     4,
}

def generate_html_report(target_info, findings, output_file):
    findings_sorted = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.get(f.severity, 5)
    )

    counts = {
        Finding.CRITICAL: 0,
        Finding.HIGH:     0,
        Finding.MEDIUM:   0,
        Finding.LOW:      0,
        Finding.INFO:     0,
    }
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    findings_html = ""
    for f in findings_sorted:
        color = SEVERITY_COLORS.get(f.severity, "#ffffff")
        findings_html += f"""
        <div class="finding">
            <div class="finding-header" style="border-left: 5px solid {color}">
                <span class="severity-badge" 
                      style="background:{color}">{f.severity}</span>
                <h3>{f.title}</h3>
            </div>
            <div class="finding-body">
                <table>
                    <tr><td><b>Type</b></td>
                        <td>{f.vuln_type}</td></tr>
                    <tr><td><b>URL</b></td>
                        <td><code>{f.url}</code></td></tr>
                    <tr><td><b>Description</b></td>
                        <td>{f.description}</td></tr>
                    <tr><td><b>Evidence</b></td>
                        <td><code>{f.evidence}</code></td></tr>
                    <tr><td><b>Remediation</b></td>
                        <td style="color:#00cc44">{f.remediation}</td></tr>
                    <tr><td><b>Found at</b></td>
                        <td>{f.timestamp}</td></tr>
                </table>
            </div>
        </div>
        """

    tech_list = ", ".join(target_info.get("technologies", [])) or "None detected"
    missing = ", ".join(target_info.get("missing_headers", [])) or "None"

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>VulnScan Report — {target_info.get('url', '')}</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ 
    font-family: 'Segoe UI', Arial, sans-serif;
    background: #0f0f1a; color: #e0e0e0; padding: 20px;
}}
.header {{
    background: linear-gradient(135deg, #1a1a2e, #16213e);
    padding: 30px; border-radius: 10px;
    border: 1px solid #ff4444; margin-bottom: 20px;
}}
.header h1 {{ color: #ff4444; font-size: 28px; }}
.header p {{ color: #a0a0a0; margin-top: 5px; }}
.summary {{
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 10px; margin-bottom: 20px;
}}
.summary-card {{
    padding: 15px; border-radius: 8px;
    text-align: center; background: #1a1a2e;
    border: 1px solid #333;
}}
.summary-card .count {{
    font-size: 32px; font-weight: bold;
}}
.summary-card .label {{
    font-size: 12px; margin-top: 5px; color: #a0a0a0;
}}
.target-info {{
    background: #1a1a2e; padding: 20px;
    border-radius: 8px; margin-bottom: 20px;
    border: 1px solid #333;
}}
.target-info h2 {{ color: #4488ff; margin-bottom: 10px; }}
.target-info table {{ width: 100%; }}
.target-info td {{ padding: 5px 10px; }}
.target-info td:first-child {{
    color: #a0a0a0; width: 200px;
}}
.findings-section h2 {{
    color: #ff4444; margin-bottom: 15px;
    font-size: 20px;
}}
.finding {{
    background: #1a1a2e; border-radius: 8px;
    margin-bottom: 15px; overflow: hidden;
    border: 1px solid #333;
}}
.finding-header {{
    padding: 15px 20px; display: flex;
    align-items: center; gap: 15px;
    background: #16213e;
}}
.finding-header h3 {{ color: #e0e0e0; font-size: 16px; }}
.severity-badge {{
    padding: 3px 10px; border-radius: 4px;
    font-size: 11px; font-weight: bold;
    color: white; white-space: nowrap;
}}
.finding-body {{ padding: 15px 20px; }}
.finding-body table {{ width: 100%; }}
.finding-body td {{
    padding: 6px 10px; vertical-align: top;
    border-bottom: 1px solid #2a2a3e;
}}
.finding-body td:first-child {{
    color: #a0a0a0; width: 130px;
}}
code {{
    background: #0f0f1a; padding: 2px 6px;
    border-radius: 3px; font-size: 13px;
    color: #ff8800; word-break: break-all;
}}
.footer {{
    text-align: center; margin-top: 30px;
    color: #555; font-size: 12px;
}}
</style>
</head>
<body>
<div class="header">
    <h1>🔍 VulnScan — Security Assessment Report</h1>
    <p>Target: {target_info.get('url', 'Unknown')}</p>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <p>Total Findings: {len(findings)}</p>
</div>

<div class="summary">
    <div class="summary-card">
        <div class="count" style="color:#ff0000">
            {counts[Finding.CRITICAL]}
        </div>
        <div class="label">CRITICAL</div>
    </div>
    <div class="summary-card">
        <div class="count" style="color:#ff4444">
            {counts[Finding.HIGH]}
        </div>
        <div class="label">HIGH</div>
    </div>
    <div class="summary-card">
        <div class="count" style="color:#ff8800">
            {counts[Finding.MEDIUM]}
        </div>
        <div class="label">MEDIUM</div>
    </div>
    <div class="summary-card">
        <div class="count" style="color:#ffcc00">
            {counts[Finding.LOW]}
        </div>
        <div class="label">LOW</div>
    </div>
    <div class="summary-card">
        <div class="count" style="color:#4488ff">
            {counts[Finding.INFO]}
        </div>
        <div class="label">INFO</div>
    </div>
</div>

<div class="target-info">
    <h2>Target Information</h2>
    <table>
        <tr><td>URL</td>
            <td>{target_info.get('url', '')}</td></tr>
        <tr><td>Status Code</td>
            <td>{target_info.get('status_code', '')}</td></tr>
        <tr><td>Server</td>
            <td>{target_info.get('server', 'Unknown')}</td></tr>
        <tr><td>Technologies</td>
            <td>{tech_list}</td></tr>
        <tr><td>Missing Headers</td>
            <td>{missing}</td></tr>
        <tr><td>Content Length</td>
            <td>{target_info.get('content_length', 0)} bytes</td></tr>
    </table>
</div>

<div class="findings-section">
    <h2>Findings ({len(findings)} total)</h2>
    {findings_html if findings_html else 
     '<p style="color:#00cc44">No vulnerabilities found.</p>'}
</div>

<div class="footer">
    <p>Generated by VulnScan — For authorized testing only</p>
    <p>Built by ashardrach</p>
</div>
</body>
</html>"""

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html)
    print("\n[+] HTML report saved: " + output_file)
    return output_file

def generate_json_report(target_info, findings, output_file):
    report = {
        "scan_info": {
            "target": target_info.get("url"),
            "timestamp": str(datetime.now()),
            "total_findings": len(findings)
        },
        "target_info": target_info,
        "findings": [f.to_dict() for f in findings]
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print("[+] JSON report saved: " + output_file)

def print_summary(findings):
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print("\n" + "=" * 50)
    print("SCAN SUMMARY")
    print("=" * 50)
    print("Total findings: " + str(len(findings)))
    print("-" * 30)
    for severity in [Finding.CRITICAL, Finding.HIGH,
                     Finding.MEDIUM, Finding.LOW, Finding.INFO]:
        count = counts.get(severity, 0)
        if count > 0:
            print(severity + ": " + str(count))
    print("=" * 50)