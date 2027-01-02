"use client";
import { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  Terminal, Code2, Layers,
  Activity, DollarSign, ArrowRight,
  CheckCircle2, Cloud, Globe, ShieldAlert,
  Building, CreditCard, Download, Copy, Check, AlertCircle,
  History, Trash2, Upload, Cpu, ShieldCheck
} from "lucide-react";

const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "https://stratox.onrender.com";
const STORAGE_KEY = "stratox_scan_history_v1";
const MAX_HISTORY_ITEMS = 10;

type AnalysisMode = "design" | "iac_scan" | "zombie_hunter" | "multi_cloud" | "security";

type StorageBackend = "postgres" | "sqlite" | "local";

interface ParsedResource {
  type: string;
  name: string;
  sku: string;
  label?: string;
  monthly_cost: number;
  region?: string;
  region_multiplier?: number;
  pricing_source?: string;
}

interface SecurityFlag {
  severity: string;
  rule: string;
  detail: string;
}

interface StaticAudit {
  parsed_resources: ParsedResource[];
  security_flags: SecurityFlag[];
  deterministic_baseline_cost: number;
  budget_status: "PASS" | "EXCEEDED" | "UNSET";
  region?: string;
  region_multiplier?: number;
  pricing_source?: string;
  pricing_as_of?: string | null;
  pricing_basis?: string;
}

interface AnalysisResult {
  pillar_addressed: string;
  model_used?: string;
  routing_node?: string;
  analysis_output: string;
  initial_cost: number;
  optimized_cost: number;
  savings: number;
  total_savings: number;
  status: string;
  latency_ms?: number;
  deterministic_hits?: number;
  static_audit?: StaticAudit;
  scan_id?: string | null;
  persisted?: boolean;
}

interface PersistedScanRecord {
  id: string;
  created_at: string;
  analysis_mode: AnalysisMode;
  prompt_preview: string;
  initial_cost: number;
  optimized_cost: number;
  savings: number;
  model_used?: string;
  routing_node?: string;
  status?: string;
  latency_ms?: number;
  deterministic_hits?: number;
  static_audit?: StaticAudit;
  analysis_output?: string;
}

interface ScanHistoryEntry {
  id: string;
  timestamp: string;
  mode: AnalysisMode;
  prompt: string;
  promptSnippet: string;
  savings: number;
  model_used: string;
  latency_ms?: number;
  deterministic_hits?: number;
  result: AnalysisResult;
}

const MODE_LABELS: Record<AnalysisMode, string> = {
  design: "Architecture",
  iac_scan: "IaC Scan",
  zombie_hunter: "Idle Waste",
  multi_cloud: "Multi-Cloud",
  security: "Security",
};

const STORAGE_BADGE_LABELS: Record<StorageBackend, string> = {
  postgres: "Cloud DB",
  sqlite: "SQLite",
  local: "Local Cache",
};

function formatLatency(ms?: number): string {
  if (typeof ms !== "number" || Number.isNaN(ms) || ms < 0) return "—";
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
}

function formatShortTime(isoTimestamp?: string): string {
  if (!isoTimestamp) return "";
  const dt = new Date(isoTimestamp);
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function toHistoryEntry(item: PersistedScanRecord): ScanHistoryEntry {
  const promptText = item.prompt_preview || "";
  const snippet = promptText.length > 72 ? `${promptText.slice(0, 72)}...` : promptText;
  const savingsVal = Number(item.savings ?? 0);
  const initialVal = Number(item.initial_cost ?? 0);
  const optimizedVal = Number(item.optimized_cost ?? 0);
  const modelName = item.routing_node || item.model_used || "Primary Node";
  return {
    id: item.id,
    timestamp: formatShortTime(item.created_at),
    mode: item.analysis_mode || "design",
    prompt: promptText,
    promptSnippet: snippet,
    savings: savingsVal,
    model_used: modelName,
    latency_ms: typeof item.latency_ms === "number" ? item.latency_ms : undefined,
    deterministic_hits: typeof item.deterministic_hits === "number" ? item.deterministic_hits : undefined,
    result: {
      pillar_addressed: item.status || MODE_LABELS[item.analysis_mode] || "Stratox Audit",
      model_used: item.model_used || modelName,
      routing_node: modelName,
      analysis_output: item.analysis_output || "",
      initial_cost: initialVal,
      optimized_cost: optimizedVal,
      savings: savingsVal,
      total_savings: savingsVal,
      status: item.status || "Success",
      latency_ms: typeof item.latency_ms === "number" ? item.latency_ms : undefined,
      deterministic_hits: typeof item.deterministic_hits === "number" ? item.deterministic_hits : undefined,
      static_audit: item.static_audit,
    },
  };
}

export default function StratoxCommandCenter() {
  const [prompt, setPrompt] = useState("");
  const [budgetLimit, setBudgetLimit] = useState("");
  const [analysisMode, setAnalysisMode] = useState<AnalysisMode>("design");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [totalMonitoredSpend, setTotalMonitoredSpend] = useState(0);
  const [totalSavings, setTotalSavings] = useState(0);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [storageBackend, setStorageBackend] = useState<StorageBackend>("local");
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policySaved, setPolicySaved] = useState(false);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const persistLocalState = (nextHistory: ScanHistoryEntry[], nextSpend: number, nextSavings: number) => {
    try {
      window.localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          history: nextHistory,
          totalMonitoredSpend: nextSpend,
          totalSavings: nextSavings,
        })
      );
    } catch {
      // Ignore storage quota / private-browsing write errors.
    }
  };

  useEffect(() => {
    let active = true;

    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed?.history)) {
          setHistory(parsed.history.slice(0, MAX_HISTORY_ITEMS));
        }
        if (typeof parsed?.totalMonitoredSpend === "number") {
          setTotalMonitoredSpend(parsed.totalMonitoredSpend);
        }
        if (typeof parsed?.totalSavings === "number") {
          setTotalSavings(parsed.totalSavings);
        }
      }
    } catch {
      // Ignore corrupted localStorage payloads cleanly.
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);

    (async () => {
      try {
        const [scansRes, policyRes] = await Promise.allSettled([
          fetch(`${BACKEND_URL}/scans?limit=${MAX_HISTORY_ITEMS}`, { signal: controller.signal }),
          fetch(`${BACKEND_URL}/policy`, { signal: controller.signal }),
        ]);

        if (!active) return;

        if (scansRes.status === "fulfilled" && scansRes.value.ok) {
          const scansData = await scansRes.value.json();
          const backendType: StorageBackend =
            scansData?.backend === "postgres" ? "postgres" : scansData?.backend === "sqlite" ? "sqlite" : "local";
          setStorageBackend(backendType);
          if (Array.isArray(scansData?.scans)) {
            const hydrated = scansData.scans.slice(0, MAX_HISTORY_ITEMS).map(toHistoryEntry);
            const spend = Number(scansData.total_spend ?? 0);
            const saved = Number(scansData.total_savings ?? 0);
            setHistory(hydrated);
            setTotalMonitoredSpend(spend);
            setTotalSavings(saved);
            persistLocalState(hydrated, spend, saved);
          }
        }

        if (policyRes.status === "fulfilled" && policyRes.value.ok) {
          const policyData = await policyRes.value.json();
          if (typeof policyData?.monthly_budget_usd === "number" && Number.isFinite(policyData.monthly_budget_usd)) {
            setBudgetLimit(String(policyData.monthly_budget_usd));
          }
        }
      } catch {
        // Keep localStorage cache intact when backend is unavailable or warming up.
      } finally {
        clearTimeout(timer);
      }
    })();

    return () => {
      active = false;
      clearTimeout(timer);
      controller.abort();
    };
  }, []);

  const handleModeChange = (mode: AnalysisMode) => {
    setAnalysisMode(mode);
    setError(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const content = await file.text();
      if (!content.trim()) {
        setError(`Uploaded file "${file.name}" is empty.`);
        return;
      }
      setError(null);
      setPrompt(content);
    } catch {
      setError(`Unable to read "${file.name}".`);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPrompt = prompt.trim();
    if (!trimmedPrompt || loading) return;

    if (trimmedPrompt.length < 5) {
      setError("Prompt must be at least 5 characters.");
      return;
    }
    if (trimmedPrompt.length > 4000) {
      setError("Prompt must not exceed 4000 characters.");
      return;
    }

    let parsedBudget: number | null = null;
    if (budgetLimit.trim() !== "") {
      const candidate = Number(budgetLimit);
      if (!Number.isFinite(candidate) || candidate < 0) {
        setError("Monthly budget cap must be a valid non-negative number.");
        return;
      }
      parsedBudget = candidate;
    }

    setLoading(true);
    setResult(null);
    setError(null);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 60000);

    try {
      const payload: {
        prompt: string;
        analysis_mode: AnalysisMode;
        budget_limit?: number;
      } = {
        prompt: trimmedPrompt,
        analysis_mode: analysisMode,
      };
      if (parsedBudget !== null) {
        payload.budget_limit = parsedBudget;
      }

      const res = await fetch(`${BACKEND_URL}/analyze-infrastructure`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      if (!res.ok) {
        let detail = `Request failed with status ${res.status}.`;
        try {
          const errBody = await res.json();
          if (typeof errBody?.detail === "string") {
            detail = errBody.detail;
          } else if (Array.isArray(errBody?.detail) && errBody.detail[0]?.msg) {
            detail = String(errBody.detail[0].msg);
          }
        } catch {
          // Preserve HTTP status fallback if response is not JSON.
        }
        throw new Error(detail);
      }

      const data = await res.json();
      if (data?.status === "Failed") {
        throw new Error("AI analysis service temporarily unavailable.");
      }

      const parsedInitial = Number(data.initial_cost ?? 0);
      const parsedSavings = Number(data.total_savings ?? data.savings ?? 0);
      const normalizedResult: AnalysisResult = {
        ...data,
        initial_cost: parsedInitial,
        optimized_cost: Number(data.optimized_cost ?? 0),
        total_savings: parsedSavings,
        savings: parsedSavings,
        latency_ms: typeof data.latency_ms === "number" ? data.latency_ms : undefined,
        deterministic_hits: typeof data.deterministic_hits === "number" ? data.deterministic_hits : undefined,
      };

      const nextSpend = totalMonitoredSpend + parsedInitial;
      const nextSavings = totalSavings + parsedSavings;
      const snippet = trimmedPrompt.length > 72 ? `${trimmedPrompt.slice(0, 72)}...` : trimmedPrompt;
      const entry: ScanHistoryEntry = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: analysisMode,
        prompt: trimmedPrompt,
        promptSnippet: snippet,
        savings: parsedSavings,
        model_used: normalizedResult.routing_node || normalizedResult.model_used || "Primary Node",
        latency_ms: normalizedResult.latency_ms,
        deterministic_hits: normalizedResult.deterministic_hits,
        result: normalizedResult,
      };
      const nextHistory = [entry, ...history].slice(0, MAX_HISTORY_ITEMS);

      setResult(normalizedResult);
      setTotalMonitoredSpend(nextSpend);
      setTotalSavings(nextSavings);
      setHistory(nextHistory);
      persistLocalState(nextHistory, nextSpend, nextSavings);

      if (data?.persisted) {
        try {
          const syncRes = await fetch(`${BACKEND_URL}/scans?limit=${MAX_HISTORY_ITEMS}`);
          if (syncRes.ok) {
            const syncData = await syncRes.json();
            if (syncData?.backend === "postgres" || syncData?.backend === "sqlite") {
              setStorageBackend(syncData.backend);
            }
            if (Array.isArray(syncData?.scans)) {
              const syncedHistory = syncData.scans.slice(0, MAX_HISTORY_ITEMS).map(toHistoryEntry);
              const syncedSpend = Number(syncData.total_spend ?? nextSpend);
              const syncedSavings = Number(syncData.total_savings ?? nextSavings);
              setHistory(syncedHistory);
              setTotalMonitoredSpend(syncedSpend);
              setTotalSavings(syncedSavings);
              persistLocalState(syncedHistory, syncedSpend, syncedSavings);
            }
          }
        } catch {
          // Keep optimistic local state if follow-up refresh fails.
        }
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") {
        setError("Analysis timed out after 60 seconds. Please shorten your prompt or try again.");
      } else if (err instanceof Error) {
        setError(err.message || "Unable to complete infrastructure analysis.");
      } else {
        setError("Unable to complete infrastructure analysis.");
      }
    } finally {
      clearTimeout(timeoutId);
      setLoading(false);
    }
  };

  const handleLoadHistory = (item: ScanHistoryEntry) => {
    setAnalysisMode(item.mode);
    setPrompt(item.prompt);
    setResult(item.result);
    setError(null);
  };

  const handleClearHistory = async () => {
    setHistory([]);
    setTotalMonitoredSpend(0);
    setTotalSavings(0);
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
    try {
      await fetch(`${BACKEND_URL}/scans`, { method: "DELETE" });
    } catch {
      // Best-effort server cleanup when backend is reachable.
    }
  };

  const parsedBudgetCandidate = budgetLimit.trim() !== "" ? Number(budgetLimit) : Number.NaN;
  const canSaveBudgetCap = Number.isFinite(parsedBudgetCandidate) && parsedBudgetCandidate >= 0;

  const handleSaveDefaultCap = async () => {
    if (!canSaveBudgetCap || savingPolicy) return;
    setSavingPolicy(true);
    setPolicySaved(false);
    setError(null);
    try {
      const res = await fetch(`${BACKEND_URL}/policy`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ monthly_budget_usd: parsedBudgetCandidate }),
      });
      if (!res.ok) {
        throw new Error(`Unable to save default budget cap (HTTP ${res.status}).`);
      }
      const saved = await res.json();
      if (saved?.backend === "postgres" || saved?.backend === "sqlite") {
        setStorageBackend(saved.backend);
      }
      setPolicySaved(true);
      setTimeout(() => setPolicySaved(false), 2500);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to save default budget cap.");
    } finally {
      setSavingPolicy(false);
    }
  };

  const getPlaceholder = () => {
    if (analysisMode === "iac_scan") return "Paste Terraform (.tf) or CloudFormation code here...";
    if (analysisMode === "zombie_hunter") return "Paste AWS CLI output or resource JSON export...";
    if (analysisMode === "multi_cloud") return "Describe your workload to compare costs across AWS, GCP, and Azure...";
    if (analysisMode === "security") return "Paste architecture specs or code to scan for IAM risks, open ports, and vulnerabilities...";
    return "Describe cloud architecture requirements (e.g., 'K8s backend for 100k users')...";
  };

  const handleCopy = () => {
    if (!result) return;
    navigator.clipboard.writeText(result.analysis_output);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    if (!result) return;
    const dateStr = new Date().toISOString().split('T')[0];
    const runSavings = Number(result.total_savings ?? result.savings ?? 0);
    const reportContent = `# Stratox FinOps Intelligence Report\n\n**Analysis Mode:** ${analysisMode.toUpperCase()}\n**Timestamp:** ${new Date().toLocaleString()}\n**Routing Node:** ${result.pillar_addressed}\n**Model Used:** ${result.routing_node || result.model_used || "Unknown"}\n\n### FinOps Telemetry\n- **Initial Projected Cost:** $${Number(result.initial_cost ?? 0).toFixed(2)}/mo\n- **Optimized Cost:** $${Number(result.optimized_cost ?? 0).toFixed(2)}/mo\n- **Total Savings Realized:** $${runSavings.toFixed(2)}/mo\n\n---\n\n## Architecture & Remediation Details\n\n${result.analysis_output}`;
    const blob = new Blob([reportContent], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Stratox-Report-${analysisMode}-${dateStr}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const resultSavings = Number(result?.total_savings ?? result?.savings ?? 0);
  const staticAudit = result?.static_audit;

  return (
    <div className="min-h-screen bg-[#0e0e11] text-[#a1a1aa] font-sans selection:bg-amber-500/20">

      <header className="h-16 border-b border-[#27272a] bg-[#0e0e11]/80 backdrop-blur-md flex items-center justify-between px-8 sticky top-0 z-50">
        <div className="flex items-center gap-3">
          <div className="bg-[#18181b] p-1.5 rounded-md border border-[#27272a] shadow-sm">
            <Cloud className="w-4 h-4 text-amber-500" />
          </div>
          <span className="font-semibold text-[15px] tracking-wide text-[#ededed]">Stratox</span>
          <div className="h-4 w-px bg-[#27272a] mx-3"></div>
          <span className="text-xs font-medium text-amber-500/90 flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse"></div> FinOps Engine Live
          </span>
        </div>
        <div className="flex items-center gap-3 px-3 py-1.5 rounded-lg border border-transparent">
          <div className="text-right hidden md:block">
            <p className="text-[13px] font-medium text-[#ededed]">Production Org</p>
            <p className="text-[11px] text-[#71717a]">Admin Workspace</p>
          </div>
          <div className="w-8 h-8 rounded-md bg-[#18181b] border border-[#27272a] flex items-center justify-center shadow-inner">
            <Building className="w-4 h-4 text-amber-500/80" />
          </div>
        </div>
      </header>

      <main className="max-w-4xl mx-auto p-6 md:p-10 space-y-8">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-6 pb-8 border-b border-[#27272a]">
          <div>
            <h1 className="text-3xl font-semibold text-[#ededed] tracking-tight mb-2">Infrastructure Intelligence</h1>
            <p className="text-[15px] text-[#71717a]">Scan IaC, analyze cost leaks, compare cloud pricing, and enforce security.</p>
          </div>
          <div className="w-full md:w-auto grid grid-cols-1 sm:grid-cols-3 gap-4 sm:gap-6 bg-[#18181b] px-5 py-4 rounded-xl border border-[#27272a] shadow-sm">
            <div className="min-w-0">
              <p className="text-[11px] text-[#71717a] uppercase tracking-widest font-semibold mb-1.5">Monitored Spend</p>
              <p className="text-xl font-mono text-[#ededed] flex items-center gap-1.5 leading-none">
                <CreditCard className="w-4 h-4 text-[#71717a] shrink-0"/>
                ${totalMonitoredSpend.toFixed(2)}
              </p>
            </div>
            <div className="min-w-0 border-t sm:border-t-0 sm:border-l border-[#27272a] pt-3 sm:pt-0 sm:pl-6">
              <p className="text-[11px] text-[#71717a] uppercase tracking-widest font-semibold mb-1.5">Total Savings</p>
              <p className="text-xl font-mono text-[#ededed] flex items-center gap-1.5 leading-none">
                <DollarSign className="w-4 h-4 text-amber-500 shrink-0"/>
                ${totalSavings.toFixed(2)}
              </p>
            </div>
            <div className="min-w-0 border-t sm:border-t-0 sm:border-l border-[#27272a] pt-3 sm:pt-0 sm:pl-6">
              <p className="text-[11px] text-[#71717a] uppercase tracking-widest font-semibold mb-1.5">Routing Node</p>
              <p className="text-[14px] font-medium text-[#ededed] flex items-center gap-2 break-all">
                <Activity className="w-3.5 h-3.5 text-amber-500 shrink-0"/>
                {result ? (result.routing_node || result.model_used || (result.status?.includes("Failover") ? "HA Pool" : "Primary Node")) : "Standby"}
              </p>
              {result && (result.latency_ms !== undefined || result.deterministic_hits !== undefined) && (
                <p className="text-[11px] font-mono text-[#71717a] mt-1">
                  {formatLatency(result.latency_ms)} · {result.deterministic_hits ?? 0}{" "}
                  {result.deterministic_hits === 1 ? "hit" : "hits"}
                </p>
              )}
            </div>
          </div>
        </div>

        <div className="border border-[#27272a] bg-[#18181b] rounded-xl shadow-sm overflow-hidden">
          <div className="flex border-b border-[#27272a] bg-[#0e0e11]/50 px-2 pt-2 gap-2 overflow-x-auto custom-scrollbar">
            <button type="button" onClick={() => handleModeChange("design")} className={`flex shrink-0 items-center gap-2 px-4 py-2.5 text-[13px] font-medium transition-all rounded-t-lg ${analysisMode === "design" ? "text-[#ededed] bg-[#18181b] border-t border-l border-r border-[#27272a]" : "text-[#71717a] hover:text-[#a1a1aa] border-t border-l border-r border-transparent"}`}>
              <Layers className="w-4 h-4"/> Architecture
            </button>
            <button type="button" onClick={() => handleModeChange("iac_scan")} className={`flex shrink-0 items-center gap-2 px-4 py-2.5 text-[13px] font-medium transition-all rounded-t-lg ${analysisMode === "iac_scan" ? "text-[#ededed] bg-[#18181b] border-t border-l border-r border-[#27272a]" : "text-[#71717a] hover:text-[#a1a1aa] border-t border-l border-r border-transparent"}`}>
              <Code2 className="w-4 h-4"/> IaC Scan
            </button>
            <button type="button" onClick={() => handleModeChange("zombie_hunter")} className={`flex shrink-0 items-center gap-2 px-4 py-2.5 text-[13px] font-medium transition-all rounded-t-lg ${analysisMode === "zombie_hunter" ? "text-[#ededed] bg-[#18181b] border-t border-l border-r border-[#27272a]" : "text-[#71717a] hover:text-[#a1a1aa] border-t border-l border-r border-transparent"}`}>
              <Terminal className="w-4 h-4"/> Idle Waste
            </button>
            <button type="button" onClick={() => handleModeChange("multi_cloud")} className={`flex shrink-0 items-center gap-2 px-4 py-2.5 text-[13px] font-medium transition-all rounded-t-lg ${analysisMode === "multi_cloud" ? "text-[#ededed] bg-[#18181b] border-t border-l border-r border-[#27272a]" : "text-[#71717a] hover:text-[#a1a1aa] border-t border-l border-r border-transparent"}`}>
              <Globe className="w-4 h-4"/> Multi-Cloud Compare
            </button>
            <button type="button" onClick={() => handleModeChange("security")} className={`flex shrink-0 items-center gap-2 px-4 py-2.5 text-[13px] font-medium transition-all rounded-t-lg ${analysisMode === "security" ? "text-[#ededed] bg-[#18181b] border-t border-l border-r border-[#27272a]" : "text-[#71717a] hover:text-[#a1a1aa] border-t border-l border-r border-transparent"}`}>
              <ShieldAlert className="w-4 h-4"/> Security Check
            </button>
          </div>

          <form onSubmit={handleSubmit} className="p-5">
            <textarea
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                className="w-full h-36 bg-[#0e0e11] border border-[#27272a] rounded-lg px-4 py-3 text-[#ededed] focus:border-amber-500/50 focus:ring-1 focus:ring-amber-500/50 focus:outline-none resize-none font-mono text-[13px] placeholder:text-[#52525b] leading-relaxed transition-all shadow-inner"
                placeholder={getPlaceholder()}
            />
            <div className="flex flex-wrap items-center justify-between gap-3 mt-5">
              <div className="flex items-center gap-3">
                {analysisMode === "iac_scan" && (
                  <>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".tf,.hcl,.txt"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="flex items-center gap-2 px-3.5 py-2 text-[12px] font-medium text-[#d4d4d8] bg-[#0e0e11] hover:bg-[#27272a] border border-[#27272a] rounded-lg transition-colors"
                    >
                      <Upload className="w-3.5 h-3.5 text-amber-500" /> Upload .tf File
                    </button>
                  </>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-3 ml-auto">
                <div className="flex items-center bg-[#0e0e11] border border-[#27272a] rounded-lg px-3 py-2 focus-within:border-amber-500/50 focus-within:ring-1 focus-within:ring-amber-500/50 transition-all">
                  <DollarSign className="w-3.5 h-3.5 text-[#71717a] mr-1 shrink-0" />
                  <input
                    type="number"
                    min="0"
                    step="any"
                    aria-label="Monthly Budget Cap ($)"
                    value={budgetLimit}
                    onChange={(e) => {
                      setBudgetLimit(e.target.value);
                      setPolicySaved(false);
                    }}
                    placeholder="Budget cap ($/mo)"
                    className="w-36 bg-transparent text-[12.5px] font-mono text-[#ededed] placeholder:text-[#52525b] focus:outline-none"
                  />
                </div>
                {canSaveBudgetCap && (
                  <button
                    type="button"
                    onClick={handleSaveDefaultCap}
                    disabled={savingPolicy}
                    className="text-[12px] font-medium text-[#a1a1aa] hover:text-amber-400 px-2.5 py-2 rounded-lg border border-[#27272a] bg-[#0e0e11] hover:bg-[#27272a]/50 transition-colors disabled:opacity-50"
                  >
                    {policySaved ? "Cap Saved" : savingPolicy ? "Saving..." : "Save Default Cap"}
                  </button>
                )}
                <button
                    type="submit"
                    disabled={loading || !prompt.trim()}
                    className="bg-[#ededed] hover:bg-white text-[#0e0e11] px-6 py-2.5 rounded-lg font-semibold text-[13px] disabled:opacity-50 transition-colors flex items-center gap-2 shadow-sm"
                >
                    {loading ? (
                      <span className="flex items-center gap-2"><Activity className="w-4 h-4 animate-spin"/> Processing...</span>
                    ) : (
                      <span className="flex items-center gap-2">Execute Analysis <ArrowRight className="w-4 h-4"/></span>
                    )}
                </button>
              </div>
            </div>
          </form>
        </div>

        {error && !loading && (
          <div role="alert" className="border border-red-500/40 bg-red-950/30 rounded-xl px-5 py-4 flex items-start gap-3 text-red-200 shadow-sm">
            <AlertCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            <div>
              <p className="text-[13px] font-semibold text-red-300">Analysis Failed</p>
              <p className="text-[13px] text-red-200/90 mt-1">{error}</p>
            </div>
          </div>
        )}

        {result && !loading && (
          <div className="space-y-6 animate-in fade-in duration-500">
            <section className="border border-[#27272a] bg-[#18181b] rounded-xl overflow-hidden shadow-sm">
              <div className="bg-[#0e0e11]/50 px-5 py-3.5 border-b border-[#27272a] flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-amber-500 shrink-0" />
                  <span className="text-[13px] font-semibold text-[#ededed] tracking-wide">
                    Static Engine Audit (Deterministic Python)
                  </span>
                </div>
                <div className="flex items-center gap-2.5">
                  {staticAudit && (
                    <span className="text-[12px] font-mono text-[#a1a1aa] bg-[#0e0e11] border border-[#27272a] px-2.5 py-1 rounded-md">
                      Baseline: ${Number(staticAudit.deterministic_baseline_cost ?? 0).toFixed(2)}/mo
                    </span>
                  )}
                  {staticAudit?.budget_status === "PASS" && (
                    <span className="text-[11px] font-mono font-semibold uppercase tracking-wide text-emerald-300 bg-emerald-950/60 border border-emerald-500/40 px-2.5 py-1 rounded-md">
                      PASS
                    </span>
                  )}
                  {staticAudit?.budget_status === "EXCEEDED" && (
                    <span className="text-[11px] font-mono font-semibold uppercase tracking-wide text-red-300 bg-red-950/60 border border-red-500/40 px-2.5 py-1 rounded-md">
                      BUDGET EXCEEDED
                    </span>
                  )}
                </div>
              </div>

              <div className="p-5 space-y-4">
                {!staticAudit || (staticAudit.parsed_resources.length === 0 && staticAudit.security_flags.length === 0) ? (
                  <p className="text-[13px] text-[#71717a]">
                    No Terraform HCL resource blocks or deterministic static rule violations detected.
                  </p>
                ) : (
                  <>
                    {staticAudit.parsed_resources.length > 0 && (
                      <div className="space-y-2">
                        <p className="text-[11px] text-[#71717a] uppercase tracking-widest font-semibold">
                          Parsed HCL Resources
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                          {staticAudit.parsed_resources.map((res, idx) => (
                            <div
                              key={`${res.type}-${res.name}-${idx}`}
                              className="flex items-center justify-between gap-3 bg-[#0e0e11] border border-[#27272a] rounded-lg px-3.5 py-2.5"
                            >
                              <div className="flex items-center gap-2.5 min-w-0">
                                <Cpu className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                                <div className="min-w-0">
                                  <p className="text-[12.5px] font-mono text-[#ededed] truncate">
                                    {res.type}.{res.name}
                                  </p>
                                  <p className="text-[11px] font-mono text-[#71717a] truncate">
                                    {res.label || (res.type === "aws_s3_bucket" || res.sku === "standard" || res.sku === "public-read" || res.sku === "public-read-write" ? "Config" : "SKU")}: {res.sku}
                                  </p>
                                </div>
                              </div>
                              <span className="text-[12px] font-mono text-[#d4d4d8] bg-[#18181b] border border-[#27272a] px-2 py-0.5 rounded shrink-0">
                                ${Number(res.monthly_cost ?? 0).toFixed(2)}/mo
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {staticAudit.security_flags.length > 0 && (
                      <div className="space-y-2">
                        <p className="text-[11px] text-[#71717a] uppercase tracking-widest font-semibold">
                          Security Flags
                        </p>
                        <div className="flex flex-col gap-2">
                          {staticAudit.security_flags.map((flag, idx) => {
                            const isHigh = flag.severity === "CRITICAL" || flag.severity === "HIGH";
                            return (
                              <div
                                key={`${flag.rule}-${idx}`}
                                className={`flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg border text-[12.5px] ${
                                  isHigh
                                    ? "border-red-500/40 bg-red-950/30 text-red-200"
                                    : "border-amber-500/40 bg-amber-950/30 text-amber-200"
                                }`}
                              >
                                <span
                                  className={`text-[10px] font-mono font-semibold uppercase px-1.5 py-0.5 rounded shrink-0 mt-0.5 ${
                                    isHigh
                                      ? "bg-red-500/20 text-red-300 border border-red-500/30"
                                      : "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                                  }`}
                                >
                                  {flag.severity}
                                </span>
                                <div className="min-w-0">
                                  <span className="font-semibold text-[#ededed]">{flag.rule}:</span>{" "}
                                  <span className="font-mono text-[12px]">{flag.detail}</span>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            </section>

            <section className="border border-[#27272a] bg-[#18181b] rounded-xl overflow-hidden shadow-sm">
              <div className="bg-[#0e0e11]/50 px-5 py-3.5 border-b border-[#27272a] flex flex-col xl:flex-row justify-between items-start xl:items-center gap-4">
                <div className="flex items-center gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-amber-500 shrink-0" />
                  <span className="text-[13px] font-semibold text-[#ededed] tracking-wide truncate">
                    AI Optimization Plan
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-3 w-full xl:w-auto">
                  <div className="flex items-center bg-[#0e0e11] border border-[#27272a] rounded-lg p-1 mr-2">
                    <span className="text-[12px] font-mono text-[#71717a] px-2" title="Initial Projected Cost">
                      Before: ${Number(result.initial_cost ?? 0).toFixed(2)}
                    </span>
                    {resultSavings > 0 && (
                      <>
                        <ArrowRight className="w-3 h-3 text-[#52525b]" />
                        <span className="text-[12px] font-mono text-emerald-400 px-2" title="Cost after Stratox Optimization">
                          After: ${Number(result.optimized_cost ?? 0).toFixed(2)}
                        </span>
                        <div className="w-px h-4 bg-[#27272a] mx-1"></div>
                        <span className="text-[12px] font-mono font-medium text-[#0e0e11] bg-amber-500 px-2 py-0.5 rounded-md">
                          Saved: ${resultSavings.toFixed(2)}
                        </span>
                      </>
                    )}
                  </div>
                  <button type="button" aria-label="Copy analysis output" onClick={handleCopy} className="p-1.5 text-[#71717a] hover:text-[#ededed] bg-[#18181b] hover:bg-[#27272a] border border-[#27272a] rounded-md transition-colors flex items-center gap-1.5">
                    {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
                    {copied && <span className="text-[11px] font-medium text-emerald-500">Copied!</span>}
                  </button>
                  <button type="button" onClick={handleDownload} className="flex items-center gap-1.5 px-3 py-1.5 text-[12px] font-medium text-[#ededed] bg-[#27272a] hover:bg-[#3f3f46] rounded-md transition-colors">
                    <Download className="w-3.5 h-3.5" /> Export
                  </button>
                </div>
              </div>
              <div className="p-6 md:p-8 overflow-x-auto text-[14.5px] text-[#d4d4d8] leading-relaxed space-y-4">
                <ReactMarkdown
                  remarkPlugins={[remarkGfm]}
                  components={{
                    h1: ({ children }) => <h1 className="text-xl font-semibold text-[#ededed] mt-5 mb-2 border-b border-[#27272a] pb-2">{children}</h1>,
                    h2: ({ children }) => <h2 className="text-lg font-semibold text-[#ededed] mt-5 mb-2">{children}</h2>,
                    h3: ({ children }) => <h3 className="text-base font-semibold text-[#ededed] mt-4 mb-1.5">{children}</h3>,
                    p: ({ children }) => <p className="text-[#d4d4d8] leading-relaxed my-2.5">{children}</p>,
                    strong: ({ children }) => <strong className="font-semibold text-[#ededed]">{children}</strong>,
                    ul: ({ children }) => <ul className="list-disc pl-5 space-y-1.5 my-2.5">{children}</ul>,
                    ol: ({ children }) => <ol className="list-decimal pl-5 space-y-1.5 my-2.5">{children}</ol>,
                    li: ({ children }) => <li className="text-[#d4d4d8]">{children}</li>,
                    blockquote: ({ children }) => <blockquote className="border-l-2 border-amber-500/60 pl-4 italic text-[#a1a1aa] my-3">{children}</blockquote>,
                    code: ({ className, children }) => {
                      const isBlock = Boolean(className);
                      if (isBlock) {
                        return <code className="block font-mono text-[12.5px] text-[#ededed]">{children}</code>;
                      }
                      return <code className="font-mono text-[12.5px] bg-[#0e0e11] border border-[#27272a] px-1.5 py-0.5 rounded text-amber-300">{children}</code>;
                    },
                    pre: ({ children }) => <pre className="bg-[#0e0e11] border border-[#27272a] rounded-lg p-4 overflow-x-auto my-3 font-mono text-[12.5px]">{children}</pre>,
                    table: ({ children }) => (
                      <div className="overflow-x-auto my-4 border border-[#27272a] rounded-lg">
                        <table className="w-full text-left border-collapse text-[13px]">{children}</table>
                      </div>
                    ),
                    thead: ({ children }) => <thead className="bg-[#0e0e11] text-[#ededed] border-b border-[#27272a]">{children}</thead>,
                    th: ({ children }) => <th className="px-3.5 py-2.5 font-semibold border-r border-[#27272a] last:border-r-0">{children}</th>,
                    td: ({ children }) => <td className="px-3.5 py-2.5 border-t border-r border-[#27272a] last:border-r-0 text-[#d4d4d8]">{children}</td>,
                  }}
                >
                  {result.analysis_output}
                </ReactMarkdown>
              </div>
            </section>
          </div>
        )}

        {history.length > 0 && (
          <section className="border border-[#27272a] bg-[#18181b] rounded-xl overflow-hidden shadow-sm">
            <div className="bg-[#0e0e11]/50 px-5 py-3 border-b border-[#27272a] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-amber-500" />
                <span className="text-[13px] font-semibold text-[#ededed]">Recent Scans</span>
                <span className="text-[11px] font-mono text-[#71717a] bg-[#0e0e11] border border-[#27272a] px-2 py-0.5 rounded-full">
                  {history.length}
                </span>
                <span
                  title="Active persistence backend"
                  className="text-[11px] font-mono text-[#a1a1aa] bg-[#0e0e11] border border-[#27272a] px-2 py-0.5 rounded-full"
                >
                  {STORAGE_BADGE_LABELS[storageBackend]}
                </span>
              </div>
              <button
                type="button"
                onClick={handleClearHistory}
                className="flex items-center gap-1.5 text-[12px] text-[#71717a] hover:text-red-300 transition-colors px-2.5 py-1 rounded-md hover:bg-[#27272a]/50"
              >
                <Trash2 className="w-3.5 h-3.5" /> Clear History
              </button>
            </div>
            <div className="divide-y divide-[#27272a]">
              {history.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleLoadHistory(item)}
                  className="w-full text-left px-5 py-3 hover:bg-[#0e0e11]/60 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="text-[11px] font-mono uppercase tracking-wide px-2 py-0.5 rounded bg-[#0e0e11] border border-[#27272a] text-amber-400 shrink-0">
                      {MODE_LABELS[item.mode] ?? item.mode}
                    </span>
                    <span className="text-[13px] text-[#d4d4d8] truncate font-mono">
                      {item.promptSnippet}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 text-[11px] font-mono text-[#71717a] shrink-0">
                    <span>{item.model_used}</span>
                    {item.latency_ms !== undefined && <span>{formatLatency(item.latency_ms)}</span>}
                    <span className="text-emerald-400">Saved ${Number(item.savings ?? 0).toFixed(2)}</span>
                    <span>{item.timestamp}</span>
                  </div>
                </button>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
