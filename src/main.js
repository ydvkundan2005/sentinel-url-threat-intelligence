import { analyzeUrl, severityLabel } from "./analyzer.js";
import { runEnrichment } from "./intel.js";
import { copyBrief, exportCsv, exportJson } from "./report.js";
import {
  renderAnalysis, renderRdap, renderDns, renderIp, renderTimeline, renderReputationLinks,
  renderHistory, updateMetrics, updateClock, setStatus, setBusy, showResults,
  setEnrichmentState, showEnrichmentSkipped
} from "./ui.js";

const $ = (id) => document.getElementById(id);
const state = { history: [], activeCaseId: null, counter: 0 };

function makeCaseId() {
  state.counter += 1;
  const stamp = new Date().toISOString().replace(/[-:TZ.]/g, "").slice(2, 12);
  return `SNT-${stamp}-${String(state.counter).padStart(2, "0")}`;
}
function activeItem() { return state.history.find((item) => item.caseId === state.activeCaseId) || null; }
function refreshHistory() { renderHistory(state.history, openCase); updateMetrics(state.history); }

function openCase(caseId) {
  const item = state.history.find((entry) => entry.caseId === caseId);
  if (!item) return;
  state.activeCaseId = caseId;
  renderAnalysis(item.analysis, item.caseId);
  if (item.enrichment) {
    renderRdap(item.enrichment.rdap); renderDns(item.enrichment.dns); renderIp(item.enrichment.ip);
    renderTimeline(item.analysis, item.enrichment); renderReputationLinks(item.analysis, item.enrichment);
    setEnrichmentState("ENRICHMENT RESTORED FROM SESSION");
  } else showEnrichmentSkipped(item.analysis);
  showResults(); setStatus(`Restored ${item.caseId} from in-memory session history.`);
}

async function investigate(raw) {
  let analysis;
  try { analysis = analyzeUrl(raw); }
  catch (error) { setStatus(error.message, true); return; }

  const item = { caseId: makeCaseId(), analysis, enrichment: null };
  state.activeCaseId = item.caseId;
  state.history.unshift(item); state.history = state.history.slice(0, 8);
  renderAnalysis(analysis, item.caseId); refreshHistory(); showResults();
  setStatus(`Local analysis complete. ${analysis.indicators.length} observable indicator(s) evaluated.`);

  if (!$('enrichmentToggle').checked) {
    showEnrichmentSkipped(analysis);
    setStatus(`Local-only analysis complete for ${item.caseId}. No external provider was contacted.`);
    return;
  }

  setEnrichmentState("LIVE ENRICHMENT RUNNING");
  setStatus("Local checks complete. Querying public DNS, RDAP and IP metadata providers…");
  try {
    const enrichment = await runEnrichment(analysis, (source, status) => setStatus(`${source.toUpperCase()} intelligence: ${status.toUpperCase()}…`));
    item.enrichment = enrichment;
    renderRdap(enrichment.rdap); renderDns(enrichment.dns); renderIp(enrichment.ip);
    renderTimeline(analysis, enrichment); renderReputationLinks(analysis, enrichment);
    setEnrichmentState("LIVE ENRICHMENT FINISHED");

    const ageDays = enrichment.rdap.data?.ageDays;
    if (Number.isInteger(ageDays) && ageDays < 180 && !analysis.indicators.some((indicator) => indicator.code === "RECENT_DOMAIN_REGISTRATION")) {
      const points = ageDays < 30 ? 14 : 8;
      analysis.indicators.push({
        points, severity: "medium", code: "RECENT_DOMAIN_REGISTRATION", title: "Recently registered domain",
        evidence: `RDAP registration date indicates approximately ${ageDays} day(s) of age`,
        explanation: "New domains are common in phishing campaigns but also in legitimate launches. Treat domain age as supporting context, not a standalone verdict."
      });
      analysis.riskScore = Math.min(100, analysis.riskScore + points);
      analysis.severity = analysis.riskScore >= 70 ? "critical" : analysis.riskScore >= 45 ? "high" : analysis.riskScore >= 20 ? "guarded" : "low";
      renderAnalysis(analysis, item.caseId, { preserveNotes: true });
      renderRdap(enrichment.rdap); renderDns(enrichment.dns); renderIp(enrichment.ip);
      renderTimeline(analysis, enrichment); renderReputationLinks(analysis, enrichment);
      setEnrichmentState("LIVE ENRICHMENT FINISHED");
    }
    refreshHistory();
    setStatus(`Investigation ${item.caseId} completed. Review the evidence and validate independently before making a disposition.`);
  } catch (error) {
    setEnrichmentState("ENRICHMENT INTERRUPTED");
    renderRdap({ status: "error", error: error.message });
    renderDns({ status: "error", records: [], error: error.message });
    renderIp({ status: "error", error: error.message });
    renderTimeline(analysis, null, "Local analysis preserved; enrichment unavailable");
    item.enrichment = null; refreshHistory();
    setStatus(`Local analysis is preserved. Live enrichment was unavailable: ${error.message}`, true);
  }
}

$('scanForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const raw = $('urlInput').value.trim();
  if (!raw) { setStatus("Enter a URL or domain to investigate.", true); $('urlInput').focus(); return; }
  setBusy(true);
  try { await investigate(raw); } finally { setBusy(false); }
});
document.querySelectorAll('[data-sample]').forEach((button) => button.addEventListener('click', () => {
  $('urlInput').value = button.dataset.sample; $('urlInput').focus();
  setStatus("Quick test indicator loaded. Press INITIATE SCAN to analyze it.");
}));
$('clearBtn').addEventListener('click', () => {
  $('results').hidden = true; $('urlInput').value = ""; state.activeCaseId = null;
  setStatus("Active case cleared. Session history remains available until the page is closed.");
  window.scrollTo({ top: 0, behavior: "smooth" });
});
$('jsonBtn').addEventListener('click', () => {
  const item = activeItem(); if (!item) return setStatus("There is no active case to export.", true);
  exportJson(item, $('analystNotes').value); setStatus(`JSON report exported for ${item.caseId}. Review its contents before sharing.`);
});
$('csvBtn').addEventListener('click', () => {
  const item = activeItem(); if (!item) return setStatus("There is no active case to export.", true);
  exportCsv(item, $('analystNotes').value); setStatus(`CSV evidence summary exported for ${item.caseId}.`);
});
$('copyReportBtn').addEventListener('click', async () => {
  const item = activeItem(); if (!item) return setStatus("There is no active case to copy.", true);
  try { await copyBrief(item, $('analystNotes').value); setStatus(`Analyst brief for ${item.caseId} copied to clipboard.`); }
  catch (error) { setStatus(error.message, true); }
});
$('themeToggle').addEventListener('click', () => document.body.classList.toggle('light-theme'));
$('enrichmentToggle').addEventListener('change', (event) => setStatus(event.target.checked
  ? "Live enrichment is enabled. The hostname may be queried against public DNS and RDAP services, and a resolved public IP against ipwho.is."
  : "Local-only mode selected. No external provider will receive the indicator during automated analysis."));
updateClock(); setInterval(updateClock, 1000); refreshHistory();