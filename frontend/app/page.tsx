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
  CRITICAL: "bg-rose-400/15 text-rose-200 border-rose-400/30",
  HIGH: "bg-amber-300/15 text-amber-200 border-amber-300/30",
  MEDIUM: "bg-sky-400/15 text-sky-200 border-sky-400/30",
  LOW: "bg-teal-400/15 text-teal-200 border-teal-400/30",
};

const STATUS_STYLE: Record<string, string> = {
  RESOLVED: "bg-teal-400/15 text-teal-200 border-teal-400/35",
  AWAITING_APPROVAL: "bg-amber-300/15 text-amber-200 border-amber-300/40",
  REMEDIATING: "bg-sky-400/15 text-sky-200 border-sky-400/35",
  VERIFYING: "bg-indigo-400/15 text-indigo-200 border-indigo-400/35",
  ANALYZING: "bg-indigo-400/15 text-indigo-200 border-indigo-400/35",
  ESCALATED: "bg-rose-400/15 text-rose-200 border-rose-400/35",
  REJECTED: "bg-slate-400/15 text-slate-300 border-slate-400/30",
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
    showNotice(next ? "100% Full Autopilot ON" : "Smart Auto ON");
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
  const cardCls = "rounded-2xl bg-[#141D2F]/90 backdrop-blur-md border border-slate-400/15 shadow-lg shadow-black/25";
  const innerCls = "rounded-xl bg-[#0D1424]/85 border border-slate-400/10";

  return (
    <div className="min-h-screen text-[#E6EDF7]">
      <main className="max-w-[1440px] mx-auto px-5 py-5 space-y-5">
        {/* Soft Midnight Header */}
        <header className={`${cardCls} px-6 py-4 flex flex-wrap items-center justify-between gap-4`}>
          <div className="flex items-center gap-3.5">
            <div className={`w-11 h-11 rounded-2xl flex items-center justify-center border ${healthyNow ? "bg-teal-400/15 border-teal-400/35 text-teal-300" : "bg-rose-400/15 border-rose-400/35 text-rose-300"}`}>
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2.5 flex-wrap">
                <h1 className="text-base font-bold tracking-wide text-slate-50">PROJECT SENTINEL</h1>
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-indigo-400/15 text-indigo-200 border border-indigo-400/25 font-medium">
                  AI Self-Healing
                </span>
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-teal-400/15 text-teal-200 border border-teal-400/25 font-medium">
                  {streamLabel}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Observe → Think → Act → Verify · Neon DB · Gemini AI · CrowdSec · Snyk
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            <div className={`px-3.5 py-1.5 rounded-full border text-xs font-semibold flex items-center gap-2 ${healthyNow ? "bg-teal-400/10 border-teal-400/35 text-teal-200" : "bg-rose-400/15 border-rose-400/35 text-rose-200"}`}>
              <span className={`w-2 h-2 rounded-full ${healthyNow ? "bg-teal-300" : "bg-rose-400 animate-pulse"}`} />
              {healthyNow ? "HEALTHY 200" : `FAULT ${latest?.status_code ?? ""}`}
            </div>

            <button
              onClick={toggleAutopilot}
              className={`inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full border text-xs font-semibold transition ${
                autopilot
                  ? "bg-teal-400/20 border-teal-300/50 text-teal-200"
                  : "bg-sky-400/15 border-sky-300/35 text-sky-200 hover:bg-sky-400/25"
              }`}
            >
              <Bot className="w-3.5 h-3.5" />
              {autopilot ? "Autopilot: 100%" : "Auto: Smart"}
            </button>

            <button
              onClick={runCveScan}
              disabled={busyKey === "cve"}
              className="px-4 py-1.5 rounded-full bg-indigo-500/85 hover:bg-indigo-400 text-white text-xs font-semibold transition shadow-sm disabled:opacity-50"
            >
              {busyKey === "cve" ? "Scanning..." : "CVE Scan"}
            </button>

            <button
              onClick={() => loadSnapshot()}
              className="p-2 rounded-full bg-slate-800/80 hover:bg-slate-700/80 text-slate-300 border border-slate-400/15 transition"
              title="Refresh"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </header>

        {notice && (
          <div className="rounded-xl bg-sky-400/15 border border-sky-400/30 px-4 py-2.5 text-xs text-sky-100">
            {notice}
          </div>
        )}

        {/* Main Split: LEFT = 4 Ordered Graphs | RIGHT = Controls, AI RCA, Security & Logs */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* LEFT SIDE — 4 Ordered Graphs */}
          <aside className="lg:col-span-4 space-y-4">
            <div className="flex items-center justify-between px-1">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Live Metrics</h2>
              <span className="text-[11px] text-slate-400 font-mono">{latest?.version || "v2.4.0-stable"}</span>
            </div>

            {/* 1. CPU */}
            <div className={`${cardCls} p-4 border-l-4 border-l-sky-400/80`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Cpu className="w-4 h-4 text-sky-300" /> 1. CPU Load
                </span>
                <span className="text-sm font-mono font-bold text-sky-200">
                  {Number(latest?.cpu_percent ?? 0).toFixed(1)}%
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#25324C" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#0D1424", borderColor: "#334155", fontSize: 11, borderRadius: 10 }} />
                    <ReferenceLine y={80} stroke="#FB7185" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="cpu_percent" stroke="#38BDF8" fill="#38BDF8" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 2. Memory */}
            <div className={`${cardCls} p-4 border-l-4 border-l-indigo-400/80`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <HardDrive className="w-4 h-4 text-indigo-300" /> 2. Memory
                </span>
                <span className="text-sm font-mono font-bold text-indigo-200">
                  {Number(latest?.memory_mb ?? 0).toFixed(0)} MB ({Number(latest?.memory_percent ?? 0).toFixed(0)}%)
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#25324C" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#0D1424", borderColor: "#334155", fontSize: 11, borderRadius: 10 }} />
                    <ReferenceLine y={85} stroke="#FB7185" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="memory_percent" stroke="#818CF8" fill="#818CF8" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Latency */}
            <div className={`${cardCls} p-4 border-l-4 border-l-teal-400/80`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <Activity className="w-4 h-4 text-teal-300" /> 3. Latency
                </span>
                <span className="text-sm font-mono font-bold text-teal-200">
                  {Number(latest?.latency_ms ?? 0).toFixed(0)} ms
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#25324C" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis stroke="#64748B" fontSize={10} width={34} />
                    <Tooltip contentStyle={{ background: "#0D1424", borderColor: "#334155", fontSize: 11, borderRadius: 10 }} />
                    <ReferenceLine y={1200} stroke="#FB7185" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="latency_ms" stroke="#2DD4BF" fill="#2DD4BF" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. ML Anomaly */}
            <div className={`${cardCls} p-4 border-l-4 border-l-rose-400/80`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="flex items-center gap-2 text-xs font-medium text-slate-300">
                  <ShieldAlert className="w-4 h-4 text-rose-300" /> 4. ML Anomaly
                </span>
                <span className={`text-sm font-mono font-bold ${latest?.is_anomaly ? "text-rose-300" : "text-amber-200"}`}>
                  {Number(latest?.anomaly_score ?? 0).toFixed(2)}
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#25324C" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 1]} stroke="#64748B" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#0D1424", borderColor: "#334155", fontSize: 11, borderRadius: 10 }} />
                    <ReferenceLine y={0.75} stroke="#FB7185" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="anomaly_score" stroke="#FB7185" fill="#FB7185" fillOpacity={0.18} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </aside>

          {/* RIGHT SIDE */}
          <div className="lg:col-span-8 space-y-5">
            {pending.length > 0 && (
              <section className="rounded-2xl border border-amber-300/45 bg-amber-400/10 p-4 space-y-3 backdrop-blur-md">
                <div className="flex items-center gap-2 text-amber-200 font-semibold text-xs uppercase tracking-wider">
                  <AlertTriangle className="w-4 h-4" /> Approval Needed ({pending.length})
                </div>
                {pending.map((inc) => (
                  <div key={inc.id} className={`${cardCls} p-3.5 flex flex-wrap items-center justify-between gap-3`}>
                    <div>
                      <div className="text-sm font-semibold text-white">{inc.title}</div>
                      <div className="text-xs text-slate-300 mt-0.5">{inc.root_cause}</div>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <button
                        onClick={() => decide(inc.id, "approve")}
                        disabled={busyKey === inc.id}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-teal-400 hover:bg-teal-300 text-slate-950 text-xs font-bold transition"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                      </button>
                      <button
                        onClick={() => decide(inc.id, "reject")}
                        disabled={busyKey === inc.id}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-slate-700/80 hover:bg-slate-600 text-slate-200 text-xs font-semibold transition"
                      >
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </button>
                    </div>
                  </div>
                ))}
              </section>
            )}

            {/* Demo Triggers */}
            <section className={`${cardCls} p-5 space-y-3`}>
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Demo Triggers</h2>
                <span className="text-[11px] text-slate-400">Auto-detect → AI Fix → Verify</span>
              </div>
              <div className="flex flex-wrap gap-3">
                {[
                  ["cpu_spike", "CPU Spike", "bg-amber-300/10 hover:bg-amber-300/20 text-amber-200 border-amber-300/30"],
                  ["memory_leak", "Mem Leak", "bg-indigo-400/15 hover:bg-indigo-400/25 text-indigo-200 border-indigo-400/30"],
                  ["500_storm", "500 Storm", "bg-rose-400/15 hover:bg-rose-400/25 text-rose-200 border-rose-400/30"],
                  ["crash", "Crash App", "bg-red-400/15 hover:bg-red-400/25 text-red-200 border-red-400/35"],
                  ["wazuh_ssh_bruteforce", "SSH Attack", "bg-teal-400/15 hover:bg-teal-400/25 text-teal-200 border-teal-400/30"],
                  ["wazuh_sqli", "SQLi Attack", "bg-sky-400/15 hover:bg-sky-400/25 text-sky-200 border-sky-400/30"],
                  ["bad_deploy", "Bad Deploy", "bg-orange-300/15 hover:bg-orange-300/25 text-orange-200 border-orange-300/30"],
                ].map(([key, label, cls]) => (
                  <button
                    key={key}
                    disabled={!!busyKey}
                    onClick={() => simulate(key, label)}
                    className={`${cls} border rounded-full px-4 py-2 text-xs font-semibold transition hover:-translate-y-0.5 disabled:opacity-50`}
                  >
                    {busyKey === key ? "Running..." : label}
                  </button>
                ))}
              </div>
            </section>

            {/* AI Diagnosis & Recovery */}
            <section className={`${cardCls} p-5 space-y-3`}>
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">AI Diagnosis &amp; Recovery</h2>
                <span className="text-[11px] text-slate-400">{incidents.length} total</span>
              </div>

              {incidents.length === 0 ? (
                <div className="text-center py-9 text-slate-400 text-xs border border-dashed border-slate-600/50 rounded-xl bg-[#0D1424]/40">
                  All systems healthy. Click any trigger above to test self-healing.
                </div>
              ) : (
                <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1.5">
                  {incidents.map((inc) => (
                    <div key={inc.id} className={`${innerCls} p-4 space-y-2.5`}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`text-[10px] px-2.5 py-0.5 rounded-full border font-semibold ${SEV_STYLE[inc.severity] || SEV_STYLE.HIGH}`}>
                            {inc.severity}
                          </span>
                          <span className={`text-[10px] px-2.5 py-0.5 rounded-full border font-semibold ${STATUS_STYLE[inc.status] || STATUS_STYLE.ANALYZING}`}>
                            {inc.status}
                          </span>
                          <span className="text-xs font-semibold text-white">{inc.title}</span>
                        </div>
                        <span className="text-[10px] font-mono text-slate-500">{inc.id}</span>
                      </div>

                      <div className="rounded-xl bg-[#131C30]/70 border border-slate-400/10 p-3 space-y-1">
                        <div className="flex justify-between text-[11px] text-sky-300 font-medium">
                          <span>{inc.ai_engine}</span>
                          <span>{Math.round((inc.confidence || 0.85) * 100)}%</span>
                        </div>
                        <p className="text-xs text-slate-200 leading-relaxed">{inc.root_cause}</p>
                        <div className="text-[11px] text-slate-400">
                          Fix: <span className="font-mono text-teal-300">{inc.recommended_action}</span>
                          {inc.resolution_notes ? <span className="ml-2 text-slate-300">· {inc.resolution_notes}</span> : null}
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        {(inc.timeline || []).map((ev, idx) => (
                          <span key={idx} className="text-[10px] px-2.5 py-0.5 rounded-full bg-slate-800/90 border border-slate-400/10 text-slate-300" title={ev.message}>
                            <strong className="text-sky-300 font-mono">{ev.stage}</strong>
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Bottom Row: Security Intel + Sub-App Logs */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <section className={`${cardCls} p-5 space-y-3`}>
                <div className="flex items-center justify-between">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Security Intel</h2>
                  <span className="text-[11px] text-slate-400">{findings.length} alerts</span>
                </div>
                <div className="flex gap-2.5">
                  <input
                    value={lookupIp}
                    onChange={(e) => setLookupIp(e.target.value)}
                    placeholder="Check IP..."
                    className="flex-1 rounded-full bg-[#0D1424] border border-slate-400/20 px-4 py-2 text-xs text-white font-mono focus:outline-none focus:border-sky-400"
                  />
                  <button
                    onClick={runCrowdSecLookup}
                    disabled={busyKey === "crowdsec"}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-teal-400/20 hover:bg-teal-400/30 border border-teal-400/40 text-teal-200 text-xs font-semibold transition"
                  >
                    <Search className="w-3.5 h-3.5" /> Check IP
                  </button>
                </div>
                {crowdsecRes && (
                  <div className="rounded-xl bg-[#0D1424] border border-teal-400/30 p-2.5 text-[11px] text-teal-200">
                    <strong>{crowdsecRes.verdict}</strong> · {crowdsecRes.summary}
                  </div>
                )}
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1.5">
                  {findings.map((f) => (
                    <div key={f.id} className={`${innerCls} p-3 space-y-0.5`}>
                      <div className="flex justify-between text-[10px]">
                        <span className="text-indigo-300 font-semibold uppercase">{f.tool}</span>
                        <span className="text-amber-200 font-semibold">{f.severity}</span>
                      </div>
                      <div className="text-xs font-semibold text-white">{f.cve_or_rule_id}</div>
                      <div className="text-[11px] text-slate-400 truncate">{f.title}</div>
                    </div>
                  ))}
                </div>
              </section>

              <section className={`${cardCls} p-5 space-y-3`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-sky-300" />
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">App Logs &amp; Audit</h2>
                  </div>
                  <button
                    onClick={pingApp}
                    disabled={busyKey === "ping"}
                    className="px-3.5 py-1.5 rounded-full bg-slate-800/80 hover:bg-slate-700/80 text-[11px] text-sky-200 font-medium border border-slate-400/20 transition"
                  >
                    {busyKey === "ping" ? "..." : "Ping App"}
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setSubTab("logs")}
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium transition ${subTab === "logs" ? "bg-sky-400/20 text-sky-200 border border-sky-400/30" : "text-slate-400 hover:text-slate-200"}`}
                  >
                    <Terminal className="w-3 h-3" /> Logs ({targetLogs.length})
                  </button>
                  <button
                    onClick={() => setSubTab("audit")}
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium transition ${subTab === "audit" ? "bg-sky-400/20 text-sky-200 border border-sky-400/30" : "text-slate-400 hover:text-slate-200"}`}
                  >
                    <Database className="w-3 h-3" /> Audit ({auditLogs.length})
                  </button>
                  <span className="ml-auto text-[11px] text-slate-400">{statusInfo?.target_mode || "cloud"}</span>
                </div>

                {subTab === "logs" ? (
                  <div className={`${innerCls} p-3 font-mono text-[11px] space-y-1 max-h-48 overflow-y-auto`}>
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
                      <div key={a.id} className={`${innerCls} px-3 py-2 text-[11px] flex justify-between gap-2`}>
                        <span className="font-mono text-sky-300 truncate">{a.action}</span>
                        <span className="text-teal-300 font-semibold">{a.outcome}</span>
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
