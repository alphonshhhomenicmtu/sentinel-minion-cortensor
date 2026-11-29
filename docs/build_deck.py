#!/usr/bin/env python3
"""Build the 6-slide 16:9 Sentinel Minion (Cortensor #5) architecture PDF deck."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
ROOT = Path(__file__).resolve().parent.parent
OUT_PDF = ROOT / "docs" / "sentinel-minion-deck.pdf"
PREVIEW_DIR = Path("/tmp")


def build_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Sentinel Minion — Cortensor #5 Architecture Deck</title>
<style>
  @page { size: 13.333in 7.5in; margin: 0; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 13.333in;
    background: #070b14;
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .slide {
    width: 13.333in;
    height: 7.5in;
    padding: 0.44in 0.54in 0.40in 0.54in;
    overflow: hidden;
    page-break-after: always;
    break-after: page;
    background:
      radial-gradient(circle at 86% 14%, rgba(56, 189, 248, 0.14), transparent 40%),
      radial-gradient(circle at 14% 86%, rgba(16, 185, 129, 0.10), transparent 42%),
      linear-gradient(160deg, #070b14 0%, #0b1322 55%, #08101c 100%);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .slide:last-child { page-break-after: auto; break-after: auto; }
  .topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid rgba(148, 163, 184, 0.18);
    padding-bottom: 10px;
    margin-bottom: 14px;
  }
  .tag {
    font-size: 11px; font-weight: 700; letter-spacing: 0.10em; text-transform: uppercase;
    color: #38bdf8; background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35);
    padding: 4px 10px; border-radius: 999px;
  }
  .tag-emerald { color: #34d399; background: rgba(16, 185, 129, 0.12); border-color: rgba(52, 211, 153, 0.35); }
  .tag-amber { color: #fbbf24; background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.35); }
  .slide-num { font-size: 11px; color: #94a3b8; font-family: monospace; }
  h1 { font-size: 40px; line-height: 1.12; font-weight: 800; letter-spacing: -0.02em; color: #f8fafc; }
  h2 { font-size: 26px; line-height: 1.18; font-weight: 750; color: #f8fafc; margin-bottom: 6px; }
  .subtitle { font-size: 14.5px; line-height: 1.45; color: #94a3b8; }
  .lead { font-size: 17px; line-height: 1.5; color: #cbd5e1; max-width: 9.8in; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; flex: 1; min-height: 0; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; flex: 1; min-height: 0; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
  .card {
    background: rgba(15, 23, 42, 0.80); border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 12px; padding: 16px 18px; display: flex; flex-direction: column;
  }
  .card-emerald { border-color: rgba(52, 211, 153, 0.35); background: linear-gradient(180deg, rgba(16, 185, 129, 0.08), rgba(15, 23, 42, 0.85)); }
  .card-cyan { border-color: rgba(56, 189, 248, 0.35); background: linear-gradient(180deg, rgba(56, 189, 248, 0.08), rgba(15, 23, 42, 0.85)); }
  .card-rose { border-color: rgba(251, 113, 133, 0.35); background: linear-gradient(180deg, rgba(251, 113, 133, 0.08), rgba(15, 23, 42, 0.85)); }
  .card-title { font-size: 14.5px; font-weight: 700; color: #f1f5f9; margin-bottom: 9px; }
  .kpi-val { font-size: 28px; font-weight: 800; color: #38bdf8; font-family: monospace; line-height: 1.1; margin-bottom: 5px; }
  .kpi-val.emerald { color: #34d399; }
  .kpi-val.amber { color: #fbbf24; }
  .kpi-label { font-size: 11.5px; color: #94a3b8; line-height: 1.35; }
  ul.clean { list-style: none; display: flex; flex-direction: column; gap: 8px; }
  ul.clean li { font-size: 12.8px; line-height: 1.44; color: #cbd5e1; padding-left: 14px; position: relative; }
  ul.clean li::before { content: ""; position: absolute; left: 0; top: 6px; width: 6px; height: 6px; border-radius: 50%; background: #38bdf8; }
  ul.clean.emerald li::before { background: #34d399; }
  ul.clean.rose li::before { background: #fb7185; }
  code, .mono {
    font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px; color: #7dd3fc; background: rgba(15, 23, 42, 0.92);
    padding: 1px 5px; border-radius: 4px; border: 1px solid rgba(56, 189, 248, 0.22);
  }
  .flow-row { display: flex; align-items: stretch; gap: 10px; margin: 12px 0; }
  .flow-box { flex: 1; background: rgba(15, 23, 42, 0.85); border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 10px; padding: 12px 13px; }
  .flow-arrow { display: flex; align-items: center; color: #34d399; font-weight: 800; font-size: 18px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.14); vertical-align: top; }
  th { color: #94a3b8; font-weight: 700; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; background: rgba(15, 23, 42, 0.6); }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; text-transform: uppercase; color: #34d399; background: rgba(16, 185, 129, 0.16); border: 1px solid rgba(52, 211, 153, 0.35); }
  .footer { display: flex; justify-content: space-between; align-items: center; border-top: 1px solid rgba(148, 163, 184, 0.15); padding-top: 8px; margin-top: 12px; font-size: 10.5px; color: #64748b; }
</style>
</head>
<body>

<!-- SLIDE 1: COVER -->
<section class="slide">
  <div class="topbar">
    <span class="tag">DoraHacks Cortensor Hackathon #5 · OpenMinion 0.1 Agent</span>
    <span class="slide-num">01 / 06</span>
  </div>
  <div style="display:flex; flex-direction:column; gap:18px;">
    <div style="display:flex; gap:10px;">
      <span class="tag tag-emerald">Zero-Dependency Python</span>
      <span class="tag tag-amber">3 Verified Upstream Bugfix Patches</span>
    </div>
    <h1>Sentinel Minion</h1>
    <p class="lead">
      Verifiable Proof-of-Inference (PoI) Audit &amp; Deterministic Secret Redaction Guard for the
      <strong style="color:#f8fafc;">Cortensor</strong> decentralized inference network, built on OpenMinion 0.1 patterns.
    </p>
    <div class="grid-4">
      <div class="card card-emerald">
        <div class="kpi-val emerald">41 / 41</div>
        <div class="kpi-label"><code>pytest -v</code> passing (<code>tests/test_sentinel_minion.py</code>)</div>
      </div>
      <div class="card card-cyan">
        <div class="kpi-val">3 Patches</div>
        <div class="kpi-label">Local verified OpenMinion &amp; installer diffs + reproducers</div>
      </div>
      <div class="card">
        <div class="kpi-val emerald">Pre + Post</div>
        <div class="kpi-label">Deterministic secret redaction before miner egress &amp; JSONL export</div>
      </div>
      <div class="card">
        <div class="kpi-val amber">SHA-256</div>
        <div class="kpi-label">Byzantine-resilient N-node PoI consensus &amp; <code>poi_digest</code></div>
      </div>
    </div>
    <div class="card" style="padding:12px 16px; display:grid; grid-template-columns: 1fr 1fr 1fr; gap:14px;">
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">Live Web Inspector</div>
        <div class="mono" style="margin-top:4px; font-size:11px;">https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/</div>
      </div>
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">GitHub Repository</div>
        <div class="mono" style="margin-top:4px; font-size:11px;">https://github.com/alphonshhhomenicmtu/sentinel-minion-cortensor</div>
      </div>
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">Demo Video (1080p)</div>
        <div class="mono" style="margin-top:4px; font-size:11px;">https://www.youtube.com/watch?v=uKIHzoATPuA</div>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>Sentinel Minion · OpenMinion 0.1 + Cortensor Decentralized Inference</span>
    <span>Zero External Runtime Dependencies</span>
  </div>
</section>

<!-- SLIDE 2: PROBLEM -->
<section class="slide">
  <div class="topbar">
    <span class="tag">02 · The Problem</span>
    <span class="slide-num">02 / 06</span>
  </div>
  <div>
    <h2>Decentralized Inference Needs Egress Redaction &amp; Quorum Verification</h2>
    <p class="subtitle">Sending raw agent prompts to untrusted miner nodes without redaction or consensus exposes secrets and accepts silent hallucinations.</p>
  </div>
  <div class="grid-2" style="margin-top:14px;">
    <div class="card card-rose">
      <div class="card-title" style="color:#fda4af;">Risks in Naive Decentralized Agent Pipelines</div>
      <ul class="clean rose">
        <li><strong>Credential Leakage to Miners:</strong> Prompts and tool outputs often contain JSON-quoted API keys, <code>ghp_</code>/<code>hf_</code>/<code>xoxb-</code> tokens, or base64 <code>Bearer</code> headers.</li>
        <li><strong>Single-Miner Hallucination &amp; Byzantine Drift:</strong> Trusting one inference node gives zero protection against corrupted weights or stale outputs.</li>
        <li><strong>Unbounded Latency &amp; Cost Spikes:</strong> No session-level SLA enforcement for <code>p95_latency_ms</code> or <code>total_cost_usd</code>.</li>
        <li><strong>Fragile Upstream Tooling:</strong> Real bugs in OpenMinion's upgrader, installer <code>pkill</code> race, and redaction regexes caused silent failures.</li>
      </ul>
    </div>
    <div class="card card-emerald">
      <div class="card-title" style="color:#6ee7b7;">Sentinel Minion Security &amp; Audit Guarantees</div>
      <ul class="clean emerald">
        <li><strong>Pre-Flight &amp; Post-Flight Scrubbing:</strong> Redacts secrets before prompts leave the host and again before writing JSONL audit dossiers.</li>
        <li><strong>Multi-Node PoI Quorum:</strong> Queries <code>N</code> Cortensor miners, normalizes text, isolates Byzantine outliers, and emits a SHA-256 <code>poi_digest</code>.</li>
        <li><strong>Hard SLA Telemetry Gate:</strong> Evaluates per-node and session latency/cost budgets against explicit thresholds.</li>
        <li><strong>3 Reproducible Upstream Patches:</strong> Root-caused, patched, and regression-tested directly against OpenMinion 0.1 patterns.</li>
      </ul>
    </div>
  </div>
  <div class="footer">
    <span>Defense in Depth: Scrub egress, verify N-node quorum, enforce SLA, and log tamper-evident JSONL</span>
    <span>Cortensor Hackathon #5</span>
  </div>
</section>

<!-- SLIDE 3: POI QUORUM & REDACTION ARCHITECTURE -->
<section class="slide">
  <div class="topbar">
    <span class="tag tag-emerald">03 · PoI Quorum &amp; Redaction Architecture</span>
    <span class="slide-num">03 / 06</span>
  </div>
  <div>
    <h2>Four-Stage Verifiable Inference Pipeline (<code>src/sentinel_minion/</code>)</h2>
    <p class="subtitle">Every module is pure Python with zero external runtime dependencies for deterministic execution and auditability.</p>
  </div>
  <div class="flow-row">
    <div class="flow-box">
      <div class="card-title" style="color:#38bdf8;">1. <code>redaction.py</code></div>
      <ul class="clean">
        <li>Scrubs JSON-quoted <code>api_key</code> fields</li>
        <li>Matches <code>ghp_</code>, <code>github_pat_</code>, <code>hf_</code>, <code>xox*-</code>, <code>sk-</code></li>
        <li>Handles base64/OAuth2 <code>Bearer</code> (<code>+/=</code>)</li>
      </ul>
    </div>
    <div class="flow-arrow">&rarr;</div>
    <div class="flow-box">
      <div class="card-title" style="color:#34d399;">2. <code>poi.py</code></div>
      <ul class="clean emerald">
        <li>Queries <code>N</code> Cortensor miner nodes</li>
        <li>Normalizes outputs &amp; computes quorum</li>
        <li>Flags outliers &amp; emits SHA-256 <code>poi_digest</code></li>
      </ul>
    </div>
    <div class="flow-arrow">&rarr;</div>
    <div class="flow-box">
      <div class="card-title" style="color:#fbbf24;">3. <code>telemetry.py</code></div>
      <ul class="clean">
        <li>Checks <code>p95_latency_ms &lt;= max_latency_ms</code></li>
        <li>Enforces <code>total_cost_usd &lt;= max_cost_usd</code></li>
        <li>Tracks quorum availability SLA</li>
      </ul>
    </div>
    <div class="flow-arrow">&rarr;</div>
    <div class="flow-box">
      <div class="card-title" style="color:#38bdf8;">4. <code>minion.py</code></div>
      <ul class="clean">
        <li>Runs post-flight secret redaction</li>
        <li>Writes tamper-evident JSONL dossier</li>
        <li>Ready for OpenMinion handoff/replay</li>
      </ul>
    </div>
  </div>
  <div class="card" style="padding:12px 16px;">
    <div class="card-title">Audit Dossier Guarantees</div>
    <ul class="clean emerald">
      <li><strong>Deterministic Digest:</strong> Identical normalized quorum responses always produce the exact same SHA-256 <code>poi_digest</code> across machines.</li>
      <li><strong>Zero Secret Persistence:</strong> Even if a Cortensor miner echoes sensitive text, post-flight redaction scrubs it prior to disk persistence.</li>
    </ul>
  </div>
  <div class="footer">
    <span>Modules: redaction.py · poi.py · telemetry.py · minion.py</span>
    <span>100% Pure Python Standard Library</span>
  </div>
</section>

<!-- SLIDE 4: 3 VERIFIED UPSTREAM BUG PATCHES -->
<section class="slide">
  <div class="topbar">
    <span class="tag tag-amber">04 · Upstream Engineering Contributions</span>
    <span class="slide-num">04 / 06</span>
  </div>
  <div>
    <h2>Three Local Upstream Bugfix Patches (<code>upstream_patches/</code>)</h2>
    <p class="subtitle">Each bug was isolated locally with a standalone reproducer and patch diff ready for upstream PR submission (not yet merged upstream).</p>
  </div>
  <div class="card" style="padding:12px 16px; margin-top:12px; flex:1;">
    <table>
      <thead>
        <tr>
          <th>Patch ID</th>
          <th>Root Cause Identified</th>
          <th>Reproduction Artifact</th>
          <th>Fix &amp; Status</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>Patch 0001</strong></td>
          <td>Upgrade script cross-user <code>$HOME</code> mismatch &amp; unchecked <code>cp</code> silently failed or overwrote wrong paths.</td>
          <td><code>repro_01_upgrade_home_mismatch.sh</code></td>
          <td><span class="pill">Verified</span> Resolved target user home explicitly &amp; added strict copy checks.</td>
        </tr>
        <tr>
          <td><strong>Patch 0002</strong></td>
          <td>Installer clobbered existing <code>.env</code> secrets and triggered a <code>pkill</code> self-kill race during restart.</td>
          <td><code>repro_02_env_overwrite_pkill.sh</code></td>
          <td><span class="pill">Verified</span> Preserved existing <code>.env</code> safely &amp; scoped PID termination.</td>
        </tr>
        <tr>
          <td><strong>Patch 0003</strong></td>
          <td>OpenMinion redaction missed JSON-quoted keys, <code>github_pat_</code>/<code>hf_</code>/<code>xox*-</code> prefixes, and base64 <code>Bearer</code> tails (<code>+/=</code>).</td>
          <td><code>test_repro_03_openminion_redaction.py</code></td>
          <td><span class="pill">Verified</span> Hardened regexes &amp; added unit test coverage.</td>
        </tr>
      </tbody>
    </table>
  </div>
  <div class="footer">
    <span>Upstream contributions strengthen the entire OpenMinion + Cortensor developer ecosystem</span>
    <span>3/3 Reproducible &amp; Verified</span>
  </div>
</section>

<!-- SLIDE 5: 41/41 PYTEST & LOCAL WEB SIMULATOR -->
<section class="slide">
  <div class="topbar">
    <span class="tag tag-emerald">05 · Verification &amp; Live Web Inspector</span>
    <span class="slide-num">05 / 06</span>
  </div>
  <div>
    <h2>41/41 Pytest Pass &amp; Deterministic Local PoI Simulator</h2>
    <p class="subtitle">Full local adversarial test coverage paired with an interactive static GitHub Pages inspector for judges.</p>
  </div>
  <div class="grid-2" style="margin-top:14px;">
    <div class="card card-emerald">
      <div class="card-title" style="color:#6ee7b7;">Pytest Verification (<code>uv run --with pytest pytest -v</code>)</div>
      <div class="kpi-val emerald" style="margin:6px 0 10px 0;">41 / 41 PASSED (0.04s)</div>
      <ul class="clean emerald">
        <li>Validates pre/post-flight redaction across multi-word JSON keys, numeric secrets, GitHub/HF/<code>xox[a-z]-</code>/OpenAI tokens, and OAuth2 Bearer tails.</li>
        <li>Verifies Sybil duplicate-ID rejection, tie-split rejection, Byzantine outlier isolation, and tamper-evident SHA-256 <code>poi_digest</code> receipts.</li>
        <li>Confirms <code>RouterFailoverClient</code> circuit breakers, bounded <code>429</code>/<code>5xx</code> backoff, and <code>NaN</code>/<code>Inf</code> SLA rejection.</li>
      </ul>
    </div>
    <div class="card card-cyan">
      <div class="card-title" style="color:#7dd3fc;">Live Static Web Inspector (<code>web/index.html</code>)</div>
      <ul class="clean">
        <li><strong>Secret Redaction Tester:</strong> Paste raw prompts/JSON payloads in-browser using the same <code>xox[a-z]-</code> pattern as Python.</li>
        <li><strong>PoI Quorum Simulator (LOCAL FIXTURE):</strong> Hardcoded 4-miner local fixture demonstrating outlier isolation &amp; SHA-256 digests (not a live Cortensor receipt).</li>
        <li><strong>SLA Telemetry &amp; Patch Cards:</strong> Latency/cost threshold checks plus all 3 local reproducer patch cards (<code>upstream_patches/</code>).</li>
        <li>Deployed on GitHub Pages with zero build step and zero console errors.</li>
      </ul>
    </div>
  </div>
  <div class="footer">
    <span>Live Inspector: https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/</span>
    <span>41/41 Pytest Verified</span>
  </div>
</section>

<!-- SLIDE 6: ROADMAP -->
<section class="slide">
  <div class="topbar">
    <span class="tag">06 · Roadmap &amp; Ecosystem Integration</span>
    <span class="slide-num">06 / 06</span>
  </div>
  <div>
    <h2>Scaling Sentinel Minion Across the Cortensor Network</h2>
    <p class="subtitle">Ready for immediate OpenMinion 0.1 adoption and decentralized inference SLA enforcement.</p>
  </div>
  <div class="grid-3" style="margin-top:14px;">
    <div class="card card-emerald">
      <div class="card-title" style="color:#6ee7b7;">Phase 1 · Upstream Merge</div>
      <ul class="clean emerald">
        <li>Submit Patches <code>0001&ndash;0003</code> directly to OpenMinion upstream.</li>
        <li>Package <code>sentinel-minion</code> as a drop-in pre/post-flight middleware plugin.</li>
      </ul>
    </div>
    <div class="card card-cyan">
      <div class="card-title" style="color:#7dd3fc;">Phase 2 · Live Miner Routing</div>
      <ul class="clean">
        <li>Connect N-node PoI quorum directly to live Cortensor router endpoints.</li>
        <li>Weight miner selection dynamically by historical quorum agreement &amp; p95 latency.</li>
      </ul>
    </div>
    <div class="card">
      <div class="card-title" style="color:#fbbf24;">Phase 3 · On-Chain Attestation</div>
      <ul class="clean">
        <li>Anchor periodic SHA-256 <code>poi_digest</code> Merkle roots on-chain for verifiable inference SLA proofs.</li>
        <li>Export CI/CD compliance bundles from JSONL audit dossiers.</li>
      </ul>
    </div>
  </div>
  <div class="card" style="margin-top:14px; padding:12px 16px; flex:0 0 auto;">
    <div style="display:grid; grid-template-columns: 1fr 1fr 1fr; gap:14px;">
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">Live Web Inspector</div>
        <div class="mono" style="margin-top:4px;">https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/</div>
      </div>
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">GitHub Repository</div>
        <div class="mono" style="margin-top:4px;">https://github.com/alphonshhhomenicmtu/sentinel-minion-cortensor</div>
      </div>
      <div>
        <div style="font-size:10.5px; color:#94a3b8; text-transform:uppercase; font-weight:700;">Demo Video</div>
        <div class="mono" style="margin-top:4px;">https://www.youtube.com/watch?v=uKIHzoATPuA</div>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>DoraHacks Cortensor Hackathon #5 · Sentinel Minion</span>
    <span>100% Open-Source · 41/41 Tests Passing</span>
  </div>
</section>

</body>
</html>
"""


def main() -> None:
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    html = build_html()
    html_path = PREVIEW_DIR / "sentinel_minion_deck.html"
    html_path.write_text(html, encoding="utf-8")

    subprocess.run(
        [
            CHROME,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--user-data-dir=/tmp/chrome_sm_pdf",
            "--no-pdf-header-footer",
            f"--print-to-pdf={OUT_PDF}",
            html_path.as_uri(),
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not OUT_PDF.exists() or OUT_PDF.stat().st_size < 10000:
        raise RuntimeError(f"Failed to generate {OUT_PDF}")

    head_end = html.index("<body>") + len("<body>")
    head = html[:head_end]
    slides = re.findall(r"(<section class=\"slide\">.*?</section>)", html, flags=re.S)
    for idx, name in [(0, "sentinel_slide1.png"), (2, "sentinel_slide3.png")]:
        single_html = PREVIEW_DIR / f"_tmp_sm_{idx}.html"
        single_html.write_text(head + slides[idx] + "</body></html>", encoding="utf-8")
        out_png = PREVIEW_DIR / name
        subprocess.run(
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                f"--user-data-dir=/tmp/chrome_sm_png_{idx}",
                "--window-size=1280,720",
                f"--screenshot={out_png}",
                single_html.as_uri(),
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not out_png.exists() or out_png.stat().st_size < 1000:
            raise RuntimeError(f"Failed to generate {out_png}")

    print(f"PDF_BUILT: {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
