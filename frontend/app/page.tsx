"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  Database,
  HardDrive,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import { SENTINEL_API_URL, supabase } from "@/lib/supabase";

interface MetricPoint {
  ts: string;
  healthy: boolean;
  status_code: number;
  cpu_percent: number;
  memory_mb: number;
  memory_percent: number;
  latency_ms: number;
  anomaly_score: number;
  is_anomaly?: boolean;
  version?: string;
}

interface Incident {
  id: string;
  title: string;
  severity: string;
  status: string;
  root_cause: string;
  recommended_action: string;
  requires_approval: boolean;
  confidence: number;
  ai_engine: string;
  resolution_notes: string;
  timeline: Array<{ ts: string; stage: string; message: string }>;
}

interface SecurityFinding {
  id: string;
  tool: string;
  package_or_rule: string;
  cve_or_rule_id: string;
  severity: string;
  title: string;
  remediation: string;
}

interface AuditEntry {
  id: string;
  actor: string;
  action: string;
  outcome: string;
}

interface TargetLogEntry {
  level: string;
  component: string;
  message: string;
}

interface StatusInfo {
  target_mode?: string;
  full_autopilot?: boolean;
}

interface CrowdSecResult {
  ip: string;
  verdict: string;
  overall_score?: number;
  summary: string;
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  HIGH: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  MEDIUM: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
};

const STATUS_STYLE: Record<string, string> = {
  RESOLVED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  AWAITING_APPROVAL: "bg-amber-500/20 text-amber-300 border-amber-400/50",
  REMEDIATING: "bg-sky-500/20 text-sky-300 border-sky-400/50",
  VERIFYING: "bg-violet-500/20 text-violet-300 border-violet-400/50",
  ANALYZING: "bg-violet-500/20 text-violet-300 border-violet-400/50",
  ESCALATED: "bg-rose-500/20 text-rose-300 border-rose-400/50",
  REJECTED: "bg-slate-500/20 text-slate-300 border-slate-500/40",
};

export default function SentinelDashboardPage() {
  const [statusInfo, setStatusInfo] = useState<StatusInfo | null>(null);
  const [metrics, setMetrics] = useState<MetricPoint[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [targetLogs, setTargetLogs] = useState<TargetLogEntry[]>([]);
  const [streamLabel, setStreamLabel] = useState<string>("Syncing");
  const [autopilot, setAutopilot] = useState<boolean>(false);
  const [busyKey, setBusyKey] = useState<string>("");
  const [notice, setNotice] = useState<string>("");
  const [lookupIp, setLookupIp] = useState<string>("185.220.101.47");
  const [crowdsecRes, setCrowdsecRes] = useState<CrowdSecResult | null>(null);
  const [subTab, setSubTab] = useState<"logs" | "audit">("logs");

  const showNotice = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice(""), 3500);
  };

  const loadSnapshot = useCallback(async () => {
    if (SENTINEL_API_URL) {
      try {
        const [stRes, mRes, iRes, fRes, aRes, lRes] = await Promise.all([
          fetch(`${SENTINEL_API_URL}/api/status`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/metrics?limit=35`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/incidents?limit=20`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/security/findings?limit=15`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/audit-logs?limit=15`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/logs`).then((r) => r.json()),
        ]);
        setStatusInfo(stRes);
        setAutopilot(Boolean(stRes?.full_autopilot));
        setMetrics(mRes.metrics || []);
        setIncidents(iRes.incidents || []);
        setFindings(fRes.findings || []);
        setAuditLogs(aRes.audit_logs || []);
        setTargetLogs(lRes.logs || []);
        return;
      } catch {
        // Fallback to Neon Postgres snapshot below
      }
    }

    try {
      const snap = await fetch("/api/neon-snapshot").then((r) => r.json());
      if (snap.configured) {
        setMetrics(snap.metrics || []);
        setIncidents(snap.incidents || []);
        setFindings(snap.findings || []);
        setAuditLogs(snap.auditLogs || []);
        setStreamLabel("Neon Live");
      }
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  useEffect(() => {
    loadSnapshot().catch(console.error);

    const sb = supabase;
    if (sb) {
      setStreamLabel("Realtime");
      const channel = sb
        .channel("sentinel-live")
        .on("postgres_changes", { event: "*", schema: "public", table: "incidents" }, () => {
          loadSnapshot().catch(console.error);
        })
        .on("postgres_changes", { event: "INSERT", schema: "public", table: "metrics_snapshots" }, (payload) => {
          setMetrics((prev) => [...prev.slice(-34), payload.new as MetricPoint]);
        })
        .subscribe();

      return () => {
        sb.removeChannel(channel);
      };
    }

    if (SENTINEL_API_URL) {
      setStreamLabel("Live SSE");
      const es = new EventSource(`${SENTINEL_API_URL}/api/stream`);
      es.addEventListener("metric", (e) => {
        const data = JSON.parse((e as MessageEvent).data);
        setMetrics((prev) => [...prev.slice(-34), data.payload]);
      });
      es.addEventListener("incident_created", () => loadSnapshot().catch(console.error));
      es.addEventListener("incident_updated", () => loadSnapshot().catch(console.error));
      es.addEventListener("security_finding", () => loadSnapshot().catch(console.error));

      const logPoll = setInterval(() => {
        fetch(`${SENTINEL_API_URL}/api/logs`)
          .then((r) => r.json())
          .then((d) => setTargetLogs(d.logs || []))
          .catch(() => {});
      }, 4000);

      return () => {
        es.close();
        clearInterval(logPoll);
      };
    }

    const timer = setInterval(() => loadSnapshot().catch(console.error), 5000);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  const latest = metrics[metrics.length - 1];
  const pending = incidents.filter((i) => i.status === "AWAITING_APPROVAL" || i.status === "ESCALATED");

  const toggleAutopilot = async () => {
    if (!SENTINEL_API_URL) {
      showNotice("Connect backend URL to toggle Full Autopilot.");
      return;
    }
    const next = !autopilot;
    setAutopilot(next);
    await fetch(`${SENTINEL_API_URL}/api/autopilot`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: next }),
    });
    showNotice(next ? "100% Full Autopilot ON (all fixes auto-heal)" : "Smart Auto ON (rollbacks ask approval)");
  };

  const simulate = async (scenario: string, label: string) => {
    if (!SENTINEL_API_URL) {
      showNotice("Connect NEXT_PUBLIC_SENTINEL_API_URL to run triggers.");
      return;
    }
    setBusyKey(scenario);
    try {
      await fetch(`${SENTINEL_API_URL}/api/demo/simulate/${scenario}`, { method: "POST" });
      showNotice(`Started: ${label}`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const runCveScan = async () => {
    if (!SENTINEL_API_URL) return;
    setBusyKey("cve");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/security/scan`, { method: "POST" }).then((r) => r.json());
      showNotice(`CVE Scan: ${res.findings_count} findings`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const runCrowdSecLookup = async () => {
    if (!SENTINEL_API_URL || !lookupIp.trim()) return;
    setBusyKey("crowdsec");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/security/crowdsec/lookup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: lookupIp.trim() }),
      }).then((r) => r.json());
      setCrowdsecRes(res);
      showNotice(`CrowdSec: ${res.verdict} (${res.overall_score ?? 0}/5)`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const pingApp = async () => {
    if (!SENTINEL_API_URL) return;
    setBusyKey("ping");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/demo/normal-work`, { method: "POST" }).then((r) => r.json());
      showNotice(`App Health Ping → HTTP ${res.status_code}`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const decide = async (id: string, action: "approve" | "reject") => {
    if (!SENTINEL_API_URL) return;
    setBusyKey(id);
    try {
      await fetch(`${SENTINEL_API_URL}/api/incidents/${id}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ operator: "admin" }),
      });
      showNotice(action === "approve" ? "Approved — healing & verifying..." : "Rejected");
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const healthyNow = Boolean(latest?.healthy);

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      <main className="max-w-[1440px] mx-auto px-5 py-5 space-y-5">
        {/* Clean Header */}
        <header className="rounded-2xl bg-[#111827] border border-slate-800 px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 shadow-xl">
          <div className="flex items-center gap-3.5">
            <div className={`w-10 h-10 rounded-xl flex items-center justify-center border ${healthyNow ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400" : "bg-rose-500/15 border-rose-500/40 text-rose-400"}`}>
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2.5 flex-wrap">
                <h1 className="text-base font-bold tracking-wide text-white">PROJECT SENTINEL</h1>
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30 font-medium">
                  AI Self-Healing
                </span>
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
                  {streamLabel}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Observe → Think → Act → Verify · Neon DB + Gemini AI + CrowdSec + Snyk
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap">
            <div className={`px-3 py-1.5 rounded-full border text-xs font-semibold flex items-center gap-2 ${healthyNow ? "bg-emerald-500/10 border-emerald-500/40 text-emerald-300" : "bg-rose-500/15 border-rose-500/40 text-rose-300"}`}>
              <span className={`w-2 h-2 rounded-full ${healthyNow ? "bg-emerald-400" : "bg-rose-400 animate-pulse"}`} />
              {healthyNow ? "HEALTHY 200" : `FAULT ${latest?.status_code ?? ""}`}
            </div>

            <button
              onClick={toggleAutopilot}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full border text-xs font-semibold transition ${
                autopilot
                  ? "bg-emerald-500/20 border-emerald-400/60 text-emerald-300"
                  : "bg-sky-500/15 border-sky-400/40 text-sky-300 hover:bg-sky-500/25"
              }`}
            >
              <Bot className="w-3.5 h-3.5" />
              {autopilot ? "Autopilot: 100%" : "Auto: Smart"}
            </button>

            <button
              onClick={runCveScan}
              disabled={busyKey === "cve"}
              className="px-3.5 py-1.5 rounded-full bg-violet-500 hover:bg-violet-400 text-white text-xs font-semibold transition disabled:opacity-50"
            >
              {busyKey === "cve" ? "Scanning..." : "CVE Scan"}
            </button>

            <button
              onClick={() => loadSnapshot()}
              className="p-2 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700"
              title="Refresh"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </header>

        {notice && (
          <div className="rounded-xl bg-sky-500/15 border border-sky-400/40 px-4 py-2 text-xs text-sky-200">
            {notice}
          </div>
        )}

        {/* Main Split: LEFT = 4 Ordered Graphs | RIGHT = Controls, AI RCA, Security & Logs */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* LEFT SIDE — 4 Graphs Stacked in Order */}
          <aside className="lg:col-span-4 space-y-3.5">
            <div className="flex items-center justify-between px-1">
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">Live Metrics</h2>
              <span className="text-[11px] text-slate-400">{latest?.version || "v2.4.0-stable"}</span>
            </div>

            {/* 1. CPU */}
            <div className="rounded-2xl bg-[#111827] border border-slate-800 border-t-2 border-t-sky-400 p-4">
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Cpu className="w-4 h-4 text-sky-400" /> 1. CPU Load
                </span>
                <span className="text-sm font-mono font-bold text-sky-300">
                  {Number(latest?.cpu_percent ?? 0).toFixed(1)}%
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#090D16", borderColor: "#334155", fontSize: 11 }} />
                    <ReferenceLine y={80} stroke="#F43F5E" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="cpu_percent" stroke="#38BDF8" fill="#38BDF8" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 2. Memory */}
            <div className="rounded-2xl bg-[#111827] border border-slate-800 border-t-2 border-t-violet-400 p-4">
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <HardDrive className="w-4 h-4 text-violet-400" /> 2. Memory
                </span>
                <span className="text-sm font-mono font-bold text-violet-300">
                  {Number(latest?.memory_mb ?? 0).toFixed(0)} MB ({Number(latest?.memory_percent ?? 0).toFixed(0)}%)
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#090D16", borderColor: "#334155", fontSize: 11 }} />
                    <ReferenceLine y={85} stroke="#F43F5E" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="memory_percent" stroke="#A78BFA" fill="#A78BFA" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Latency */}
            <div className="rounded-2xl bg-[#111827] border border-slate-800 border-t-2 border-t-emerald-400 p-4">
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Activity className="w-4 h-4 text-emerald-400" /> 3. Latency
                </span>
                <span className="text-sm font-mono font-bold text-emerald-300">
                  {Number(latest?.latency_ms ?? 0).toFixed(0)} ms
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis stroke="#64748B" fontSize={10} width={34} />
                    <Tooltip contentStyle={{ background: "#090D16", borderColor: "#334155", fontSize: 11 }} />
                    <ReferenceLine y={1200} stroke="#F43F5E" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="latency_ms" stroke="#10B981" fill="#10B981" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. ML Anomaly */}
            <div className="rounded-2xl bg-[#111827] border border-slate-800 border-t-2 border-t-rose-400 p-4">
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <ShieldAlert className="w-4 h-4 text-rose-400" /> 4. ML Anomaly
                </span>
                <span className={`text-sm font-mono font-bold ${latest?.is_anomaly ? "text-rose-400" : "text-amber-300"}`}>
                  {Number(latest?.anomaly_score ?? 0).toFixed(2)}
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 1]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#090D16", borderColor: "#334155", fontSize: 11 }} />
                    <ReferenceLine y={0.75} stroke="#F43F5E" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="anomaly_score" stroke="#F43F5E" fill="#F43F5E" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </aside>

          {/* RIGHT SIDE — Triggers, AI Diagnosis, Security & Sub-App Logs */}
          <div className="lg:col-span-8 space-y-5">
            {/* HITL Gate (Only shows when paused for human approval) */}
            {pending.length > 0 && (
              <section className="rounded-2xl border border-amber-400/60 bg-amber-500/10 p-4 space-y-3">
                <div className="flex items-center gap-2 text-amber-300 font-semibold text-xs uppercase tracking-wider">
                  <AlertTriangle className="w-4 h-4" /> Approval Needed ({pending.length})
                </div>
                {pending.map((inc) => (
                  <div key={inc.id} className="rounded-xl bg-[#111827] border border-slate-800 p-3.5 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="text-sm font-semibold text-white">{inc.title}</div>
                      <div className="text-xs text-slate-300 mt-0.5">{inc.root_cause}</div>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <button
                        onClick={() => decide(inc.id, "approve")}
                        disabled={busyKey === inc.id}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                      </button>
                      <button
                        onClick={() => decide(inc.id, "reject")}
                        disabled={busyKey === inc.id}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold"
                      >
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </button>
                    </div>
                  </div>
                ))}
              </section>
            )}

            {/* Demo Triggers */}
            <section className="rounded-2xl bg-[#111827] border border-slate-800 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-bold uppercase tracking-wider text-white">Demo Triggers</h2>
                <span className="text-[11px] text-slate-400">Auto-detect → AI Fix → Verify</span>
              </div>
              <div className="flex flex-wrap gap-2.5">
                {[
                  ["cpu_spike", "CPU Spike", "bg-amber-500/15 hover:bg-amber-500/30 text-amber-300 border-amber-500/40"],
                  ["memory_leak", "Mem Leak", "bg-violet-500/15 hover:bg-violet-500/30 text-violet-300 border-violet-500/40"],
                  ["500_storm", "500 Storm", "bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 border-rose-500/40"],
                  ["crash", "Crash App", "bg-red-500/20 hover:bg-red-500/35 text-red-300 border-red-500/50"],
                  ["wazuh_ssh_bruteforce", "SSH Attack", "bg-cyan-500/15 hover:bg-cyan-500/30 text-cyan-300 border-cyan-500/40"],
                  ["wazuh_sqli", "SQLi Attack", "bg-sky-500/15 hover:bg-sky-500/30 text-sky-300 border-sky-500/40"],
                  ["bad_deploy", "Bad Deploy", "bg-yellow-500/15 hover:bg-yellow-500/30 text-yellow-300 border-yellow-500/40"],
                ].map(([key, label, cls]) => (
                  <button
                    key={key}
                    disabled={!!busyKey}
                    onClick={() => simulate(key, label)}
                    className={`${cls} border rounded-full px-4 py-1.5 text-xs font-semibold transition disabled:opacity-50`}
                  >
                    {busyKey === key ? "Running..." : label}
                  </button>
                ))}
              </div>
            </section>

            {/* AI Diagnosis & Recovery */}
            <section className="rounded-2xl bg-[#111827] border border-slate-800 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-bold uppercase tracking-wider text-white">AI Diagnosis &amp; Recovery</h2>
                <span className="text-[11px] text-slate-400">{incidents.length} total</span>
              </div>

              {incidents.length === 0 ? (
                <div className="text-center py-8 text-slate-400 text-xs border border-dashed border-slate-700 rounded-xl">
                  All systems healthy. Click any trigger above to test self-healing.
                </div>
              ) : (
                <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1">
                  {incidents.map((inc) => (
                    <div key={inc.id} className="rounded-xl bg-[#090D16] border border-slate-800 p-3.5 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`text-[10px] px-2 py-0.5 rounded-full border font-bold ${SEV_STYLE[inc.severity] || SEV_STYLE.HIGH}`}>
                            {inc.severity}
                          </span>
                          <span className={`text-[10px] px-2 py-0.5 rounded-full border font-bold ${STATUS_STYLE[inc.status] || STATUS_STYLE.ANALYZING}`}>
                            {inc.status}
                          </span>
                          <span className="text-xs font-semibold text-white">{inc.title}</span>
                        </div>
                        <span className="text-[10px] font-mono text-slate-500">{inc.id}</span>
                      </div>

                      <div className="rounded-lg bg-[#111827] border border-slate-800/80 p-3 space-y-1">
                        <div className="flex justify-between text-[11px] text-sky-300 font-medium">
                          <span>{inc.ai_engine}</span>
                          <span>{Math.round((inc.confidence || 0.85) * 100)}%</span>
                        </div>
                        <p className="text-xs text-slate-200 leading-relaxed">{inc.root_cause}</p>
                        <div className="text-[11px] text-slate-400">
                          Fix: <span className="font-mono text-emerald-300">{inc.recommended_action}</span>
                          {inc.resolution_notes ? <span className="ml-2 text-slate-300">· {inc.resolution_notes}</span> : null}
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        {(inc.timeline || []).map((ev, idx) => (
                          <span key={idx} className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300" title={ev.message}>
                            <strong className="text-sky-300 font-mono">{ev.stage}</strong>
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Bottom Row: Security Intel + Sub-App Details & Logs */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {/* Security Intel */}
              <section className="rounded-2xl bg-[#111827] border border-slate-800 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-xs font-bold uppercase tracking-wider text-white">Security Intel</h2>
                  <span className="text-[11px] text-slate-400">{findings.length} alerts</span>
                </div>
                <div className="flex gap-2">
                  <input
                    value={lookupIp}
                    onChange={(e) => setLookupIp(e.target.value)}
                    placeholder="Check IP..."
                    className="flex-1 rounded-full bg-[#090D16] border border-slate-700 px-3.5 py-1.5 text-xs text-white font-mono focus:outline-none focus:border-sky-400"
                  />
                  <button
                    onClick={runCrowdSecLookup}
                    disabled={busyKey === "crowdsec"}
                    className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-full bg-amber-400 hover:bg-amber-300 text-slate-950 text-xs font-bold"
                  >
                    <Search className="w-3 h-3" /> Check IP
                  </button>
                </div>
                {crowdsecRes && (
                  <div className="rounded-lg bg-[#090D16] border border-amber-400/40 p-2 text-[11px] text-amber-200">
                    <strong>{crowdsecRes.verdict}</strong> · {crowdsecRes.summary}
                  </div>
                )}
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                  {findings.map((f) => (
                    <div key={f.id} className="rounded-xl bg-[#090D16] border border-slate-800 p-2.5 space-y-0.5">
                      <div className="flex justify-between text-[10px]">
                        <span className="text-violet-300 font-semibold uppercase">{f.tool}</span>
                        <span className="text-amber-300 font-semibold">{f.severity}</span>
                      </div>
                      <div className="text-xs font-semibold text-white">{f.cve_or_rule_id}</div>
                      <div className="text-[11px] text-slate-400 truncate">{f.title}</div>
                    </div>
                  ))}
                </div>
              </section>

              {/* Sub-App Logs & Audit */}
              <section className="rounded-2xl bg-[#111827] border border-slate-800 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-sky-400" />
                    <h2 className="text-xs font-bold uppercase tracking-wider text-white">App Logs &amp; Audit</h2>
                  </div>
                  <button
                    onClick={pingApp}
                    disabled={busyKey === "ping"}
                    className="px-3 py-1 rounded-full bg-slate-800 hover:bg-slate-700 text-[11px] text-sky-300 font-medium border border-slate-700"
                  >
                    {busyKey === "ping" ? "..." : "Ping App"}
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setSubTab("logs")}
                    className={`inline-flex items-center gap-1 px-3 py-1 rounded-full text-xs font-medium ${subTab === "logs" ? "bg-sky-500/20 text-sky-300" : "text-slate-400"}`}
                  >
                    <Terminal className="w-3 h-3" /> Logs ({targetLogs.length})
                  </button>
                  <button
                    onClick={() => setSubTab("audit")}
                    className={`inline-flex items-center gap-1 px-3 py-1 rounded-full text-xs font-medium ${subTab === "audit" ? "bg-sky-500/20 text-sky-300" : "text-slate-400"}`}
                  >
                    <Database className="w-3 h-3" /> Audit ({auditLogs.length})
                  </button>
                  <span className="ml-auto text-[11px] text-slate-400">{statusInfo?.target_mode || "cloud"}</span>
                </div>

                {subTab === "logs" ? (
                  <div className="rounded-xl bg-[#090D16] border border-slate-800 p-2.5 font-mono text-[11px] space-y-1 max-h-48 overflow-y-auto">
                    {targetLogs.length === 0 ? (
                      <div className="text-slate-500">Waiting for app logs...</div>
                    ) : (
                      targetLogs.slice(-15).map((l, idx) => (
                        <div key={idx} className={l.level === "CRITICAL" || l.level === "ERROR" ? "text-rose-300" : "text-slate-300"}>
                          [{l.level}] {l.message}
                        </div>
                      ))
                    )}
                  </div>
                ) : (
                  <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
                    {auditLogs.map((a) => (
                      <div key={a.id} className="rounded-lg bg-[#090D16] border border-slate-800 px-3 py-1.5 text-[11px] flex justify-between gap-2">
                        <span className="font-mono text-sky-300 truncate">{a.action}</span>
                        <span className="text-emerald-300 font-semibold">{a.outcome}</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
