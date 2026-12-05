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
  created_at?: string;
}

interface TargetLogEntry {
  ts?: string;
  level: string;
  component: string;
  message: string;
}

interface StatusInfo {
  target_url?: string;
  target_mode?: string;
  integrations?: {
    gemini_ai?: { mode?: string };
    neon_postgres?: { configured?: boolean };
    snyk_osv?: { org_slug?: string; snyk_token_set?: boolean };
    crowdsec_cti?: { enabled?: boolean };
  };
}

interface CrowdSecResult {
  ip: string;
  verdict: string;
  overall_score?: number;
  summary: string;
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "bg-[#F28B82]/15 text-[#F28B82] border-[#F28B82]/40",
  HIGH: "bg-[#FDD663]/15 text-[#FDD663] border-[#FDD663]/40",
  MEDIUM: "bg-[#8AB4F8]/15 text-[#8AB4F8] border-[#8AB4F8]/40",
  LOW: "bg-[#81C995]/15 text-[#81C995] border-[#81C995]/40",
};

const STATUS_STYLE: Record<string, string> = {
  RESOLVED: "bg-[#81C995]/15 text-[#81C995] border-[#81C995]/40",
  AWAITING_APPROVAL: "bg-[#FDD663]/20 text-[#FDD663] border-[#FDD663]/50",
  REMEDIATING: "bg-[#8AB4F8]/20 text-[#8AB4F8] border-[#8AB4F8]/50",
  VERIFYING: "bg-[#C58AF9]/20 text-[#C58AF9] border-[#C58AF9]/50",
  ANALYZING: "bg-[#C58AF9]/20 text-[#C58AF9] border-[#C58AF9]/50",
  ESCALATED: "bg-[#F28B82]/20 text-[#F28B82] border-[#F28B82]/50",
  REJECTED: "bg-[#9AA0A6]/20 text-[#9AA0A6] border-[#9AA0A6]/40",
};

export default function SentinelDashboardPage() {
  const [statusInfo, setStatusInfo] = useState<StatusInfo | null>(null);
  const [metrics, setMetrics] = useState<MetricPoint[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [targetLogs, setTargetLogs] = useState<TargetLogEntry[]>([]);
  const [realtimeMode, setRealtimeMode] = useState<string>("Connecting...");
  const [backendConnected, setBackendConnected] = useState<boolean>(false);
  const [busyKey, setBusyKey] = useState<string>("");
  const [notice, setNotice] = useState<string>("");
  const [lookupIp, setLookupIp] = useState<string>("185.220.101.47");
  const [crowdsecRes, setCrowdsecRes] = useState<CrowdSecResult | null>(null);
  const [subAppTab, setSubAppTab] = useState<"logs" | "audit">("logs");

  const showNotice = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice(""), 4500);
  };

  const loadSnapshot = useCallback(async () => {
    if (SENTINEL_API_URL) {
      try {
        const [stRes, mRes, iRes, fRes, aRes, lRes] = await Promise.all([
          fetch(`${SENTINEL_API_URL}/api/status`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/metrics?limit=35`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/incidents?limit=25`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/security/findings?limit=20`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/audit-logs?limit=20`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/logs`).then((r) => r.json()),
        ]);
        setStatusInfo(stRes);
        setMetrics(mRes.metrics || []);
        setIncidents(iRes.incidents || []);
        setFindings(fRes.findings || []);
        setAuditLogs(aRes.audit_logs || []);
        setTargetLogs(lRes.logs || []);
        setBackendConnected(true);
        return;
      } catch {
        setBackendConnected(false);
      }
    }

    try {
      const snap = await fetch("/api/neon-snapshot").then((r) => r.json());
      if (snap.configured) {
        setMetrics(snap.metrics || []);
        setIncidents(snap.incidents || []);
        setFindings(snap.findings || []);
        setAuditLogs(snap.auditLogs || []);
        setRealtimeMode("Neon Postgres Live Sync");
      }
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  useEffect(() => {
    loadSnapshot().catch(console.error);

    const sb = supabase;
    if (sb) {
      setRealtimeMode("Supabase Realtime");
      const channel = sb
        .channel("sentinel-live")
        .on(
          "postgres_changes",
          { event: "*", schema: "public", table: "incidents" },
          () => {
            loadSnapshot().catch(console.error);
          }
        )
        .on(
          "postgres_changes",
          { event: "INSERT", schema: "public", table: "metrics_snapshots" },
          (payload) => {
            setMetrics((prev) => [...prev.slice(-34), payload.new as MetricPoint]);
          }
        )
        .subscribe();

      return () => {
        sb.removeChannel(channel);
      };
    }

    if (SENTINEL_API_URL) {
      setRealtimeMode("Live SSE Stream");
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

    const timer = setInterval(() => {
      loadSnapshot().catch(console.error);
    }, 5000);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  const latest = metrics[metrics.length - 1];
  const pending = incidents.filter(
    (i) => i.status === "AWAITING_APPROVAL" || i.status === "ESCALATED"
  );

  const requireBackend = (actionName: string): boolean => {
    if (!SENTINEL_API_URL) {
      showNotice(`Read-only Neon mode: connect NEXT_PUBLIC_SENTINEL_API_URL in Vercel to run ${actionName}.`);
      return false;
    }
    return true;
  };

  const simulate = async (scenario: string, label: string) => {
    if (!requireBackend(label)) return;
    setBusyKey(scenario);
    try {
      await fetch(`${SENTINEL_API_URL}/api/demo/simulate/${scenario}`, { method: "POST" });
      showNotice(`Triggered ${label} — Observe → Think → Act → Verify pipeline started.`);
      await loadSnapshot();
    } catch {
      showNotice("Backend tunnel unreachable. Make sure uvicorn and cloudflared are running.");
    } finally {
      setBusyKey("");
    }
  };

  const runCveScan = async () => {
    if (!requireBackend("Snyk / OSV Scan")) return;
    setBusyKey("cve");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/security/scan`, { method: "POST" }).then((r) => r.json());
      showNotice(`Snyk / OSV scan complete (${res.scan_source}): ${res.findings_count} findings.`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const runCrowdSecLookup = async () => {
    if (!requireBackend("CrowdSec CTI Lookup") || !lookupIp.trim()) return;
    setBusyKey("crowdsec");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/security/crowdsec/lookup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: lookupIp.trim() }),
      }).then((r) => r.json());
      setCrowdsecRes(res);
      showNotice(`CrowdSec CTI (${res.ip}): ${res.verdict} (score ${res.overall_score ?? 0}/5)`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const pingNormalWork = async () => {
    if (!requireBackend("Target /normal-work")) return;
    setBusyKey("normal");
    try {
      const res = await fetch(`${SENTINEL_API_URL}/api/demo/normal-work`, { method: "POST" }).then((r) => r.json());
      showNotice(`Target /normal-work → HTTP ${res.status_code} ${res.data?.tx_id ? `(${res.data.tx_id})` : ""}`);
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const decide = async (id: string, action: "approve" | "reject") => {
    if (!requireBackend("HITL Decision")) return;
    setBusyKey(id);
    try {
      await fetch(`${SENTINEL_API_URL}/api/incidents/${id}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ operator: "sre-lead" }),
      });
      showNotice(action === "approve" ? "Approved — executing remediation & verifying /health..." : "Action rejected and logged.");
      await loadSnapshot();
    } finally {
      setBusyKey("");
    }
  };

  const healthyNow = Boolean(latest?.healthy);

  return (
    <div className="min-h-screen bg-[#111318] text-[#E3E3E3]">
      <main className="max-w-[1440px] mx-auto px-5 py-6 space-y-6">
        {/* Google Material / Cloud Console Top Bar */}
        <header className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] px-6 py-4 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 shadow-lg">
          <div className="flex items-start sm:items-center gap-4">
            <div className={`w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 border ${healthyNow ? "bg-[#81C995]/15 border-[#81C995]/40 text-[#81C995]" : "bg-[#F28B82]/15 border-[#F28B82]/40 text-[#F28B82]"}`}>
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <h1 className="text-lg font-semibold tracking-tight text-white">PROJECT SENTINEL</h1>
                <span className="text-xs px-2.5 py-0.5 rounded-full bg-[#8AB4F8]/15 text-[#8AB4F8] border border-[#8AB4F8]/30 font-medium">
                  Autonomous AIOps &amp; Security
                </span>
                <span className={`text-xs px-2.5 py-0.5 rounded-full border font-medium ${backendConnected ? "bg-[#81C995]/15 text-[#81C995] border-[#81C995]/30" : "bg-[#FDD663]/15 text-[#FDD663] border-[#FDD663]/30"}`}>
                  {realtimeMode}
                </span>
              </div>
              <p className="text-xs text-[#9AA0A6]">
                Observe → Think → Act → Verify · AI:{" "}
                <span className="text-[#E3E3E3]">{statusInfo?.integrations?.gemini_ai?.mode || "gemini-3.5-flash-lite"}</span>{" "}
                · DB:{" "}
                <span className="text-[#E3E3E3]">{statusInfo?.integrations?.neon_postgres?.configured ? "Neon Postgres (neondb)" : "Neon / Cloud"}</span>{" "}
                · Snyk Org:{" "}
                <span className="text-[#C58AF9] font-mono">{statusInfo?.integrations?.snyk_osv?.org_slug || "ce2303aravind-boop"}</span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            <div className={`px-3.5 py-2 rounded-full border text-xs font-medium flex items-center gap-2 ${healthyNow ? "bg-[#81C995]/10 border-[#81C995]/40 text-[#81C995]" : "bg-[#F28B82]/15 border-[#F28B82]/40 text-[#F28B82]"}`}>
              <span className={`w-2 h-2 rounded-full ${healthyNow ? "bg-[#81C995]" : "bg-[#F28B82] animate-pulse"}`} />
              Target: {healthyNow ? "HEALTHY (200 OK)" : `ALERT (${latest?.status_code ?? "poll"})`} · {latest?.version || "v2.4.0-stable"}
            </div>
            <button
              onClick={runCveScan}
              disabled={busyKey === "cve"}
              className="px-4 py-2 rounded-full bg-[#A8C7FA] hover:bg-[#8AB4F8] text-[#062E6F] text-xs font-semibold transition disabled:opacity-50"
            >
              {busyKey === "cve" ? "Scanning..." : "Run Snyk / OSV Scan"}
            </button>
            <button
              onClick={() => loadSnapshot()}
              className="p-2 rounded-full bg-[#262B35] hover:bg-[#313744] text-[#C4C7C5] border border-[#3B4252] transition"
              title="Refresh Telemetry"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </header>

        {notice && (
          <div className="rounded-xl bg-[#8AB4F8]/15 border border-[#8AB4F8]/40 px-4 py-2.5 text-xs text-[#D2E3FC]">
            {notice}
          </div>
        )}

        {/* Human-in-the-Loop Safety Gate */}
        {pending.length > 0 && (
          <section className="rounded-2xl border border-[#FDD663]/50 bg-[#FDD663]/10 p-5 space-y-3">
            <div className="flex items-center gap-2 text-[#FDD663] font-semibold text-sm">
              <AlertTriangle className="w-4 h-4" />
              Human-in-the-Loop Safety Gate ({pending.length} High-Risk Action Pending)
            </div>
            {pending.map((inc) => (
              <div key={inc.id} className="rounded-xl bg-[#1B1F27] border border-[#2D333F] p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-semibold text-white">{inc.title}</span>
                    <span className="text-xs px-2 py-0.5 rounded-md bg-[#FDD663]/15 text-[#FDD663] font-mono">
                      {inc.recommended_action}
                    </span>
                  </div>
                  <p className="text-xs text-[#C4C7C5]">{inc.root_cause}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <button
                    onClick={() => decide(inc.id, "approve")}
                    disabled={busyKey === inc.id}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[#81C995] hover:bg-[#6BBF82] text-[#072711] text-xs font-semibold transition"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" /> Approve &amp; Verify
                  </button>
                  <button
                    onClick={() => decide(inc.id, "reject")}
                    disabled={busyKey === inc.id}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[#2D333F] hover:bg-[#3A4252] text-[#E3E3E3] text-xs font-semibold transition"
                  >
                    <XCircle className="w-3.5 h-3.5" /> Reject
                  </button>
                </div>
              </div>
            ))}
          </section>
        )}

        {/* 2 + 2 Telemetry Grid: Left side 2 graphs (CPU + Memory) | Top-Right 2 graphs (Latency + ML Anomaly) */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Left Side — 2 Graphs */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="flex items-center gap-2 text-xs font-medium text-[#9AA0A6]">
                  <Cpu className="w-4 h-4 text-[#8AB4F8]" /> CPU Utilization
                </span>
                <span className="text-base font-mono font-semibold text-[#8AB4F8]">
                  {Number(latest?.cpu_percent ?? 0).toFixed(1)}%
                </span>
              </div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#282E3A" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#747B89" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#111318", borderColor: "#2D333F", fontSize: 11 }} />
                    <ReferenceLine y={80} stroke="#F28B82" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="cpu_percent" stroke="#8AB4F8" fill="#8AB4F8" fillOpacity={0.15} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="flex items-center gap-2 text-xs font-medium text-[#9AA0A6]">
                  <HardDrive className="w-4 h-4 text-[#C58AF9]" /> Memory Pressure
                </span>
                <span className="text-base font-mono font-semibold text-[#C58AF9]">
                  {Number(latest?.memory_mb ?? 0).toFixed(0)} MB ({Number(latest?.memory_percent ?? 0).toFixed(0)}%)
                </span>
              </div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#282E3A" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 100]} stroke="#747B89" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#111318", borderColor: "#2D333F", fontSize: 11 }} />
                    <ReferenceLine y={85} stroke="#F28B82" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="memory_percent" stroke="#C58AF9" fill="#C58AF9" fillOpacity={0.15} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Top Right — 2 Graphs */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="flex items-center gap-2 text-xs font-medium text-[#9AA0A6]">
                  <Activity className="w-4 h-4 text-[#81C995]" /> Health Latency
                </span>
                <span className="text-base font-mono font-semibold text-[#81C995]">
                  {Number(latest?.latency_ms ?? 0).toFixed(0)} ms
                </span>
              </div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#282E3A" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis stroke="#747B89" fontSize={10} width={34} />
                    <Tooltip contentStyle={{ background: "#111318", borderColor: "#2D333F", fontSize: 11 }} />
                    <ReferenceLine y={1200} stroke="#F28B82" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="latency_ms" stroke="#81C995" fill="#81C995" fillOpacity={0.15} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="flex items-center gap-2 text-xs font-medium text-[#9AA0A6]">
                  <ShieldAlert className="w-4 h-4 text-[#F28B82]" /> ML Anomaly Score
                </span>
                <span className={`text-base font-mono font-semibold ${latest?.is_anomaly ? "text-[#F28B82]" : "text-[#FDD663]"}`}>
                  {Number(latest?.anomaly_score ?? 0).toFixed(2)}
                </span>
              </div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={metrics}>
                    <CartesianGrid stroke="#282E3A" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="ts" hide />
                    <YAxis domain={[0, 1]} stroke="#747B89" fontSize={10} width={28} />
                    <Tooltip contentStyle={{ background: "#111318", borderColor: "#2D333F", fontSize: 11 }} />
                    <ReferenceLine y={0.75} stroke="#F28B82" strokeDasharray="4 4" />
                    <Area type="monotone" dataKey="anomaly_score" stroke="#F28B82" fill="#F28B82" fillOpacity={0.15} strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </section>

        {/* Google-style Spaced Chaos & Attack Simulator Toolbar */}
        <section className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-5 space-y-3">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <h2 className="text-xs font-semibold text-white uppercase tracking-wider">
              Live Fault &amp; Attack Simulator (Judge Demo Controls)
            </h2>
            <span className="text-xs text-[#9AA0A6]">
              Triggers real faults on Target Microservice → Sentinel detects, runs AI RCA &amp; self-heals
            </span>
          </div>
          <div className="flex flex-wrap gap-3">
            {[
              ["cpu_spike", "CPU Spike (95%)", "bg-[#E37400]/20 hover:bg-[#E37400]/35 text-[#FABB70] border-[#E37400]/50"],
              ["memory_leak", "Memory Leak", "bg-[#A142F4]/20 hover:bg-[#A142F4]/35 text-[#D7AEFB] border-[#A142F4]/50"],
              ["500_storm", "DB 500 Storm", "bg-[#EA4335]/20 hover:bg-[#EA4335]/35 text-[#F6AEA9] border-[#EA4335]/50"],
              ["crash", "Crash Process", "bg-[#C5221F]/25 hover:bg-[#C5221F]/40 text-[#F28B82] border-[#C5221F]/60"],
              ["wazuh_ssh_bruteforce", "Wazuh SSH Brute", "bg-[#12B5CB]/20 hover:bg-[#12B5CB]/35 text-[#78D9EC] border-[#12B5CB]/50"],
              ["wazuh_sqli", "Wazuh SQLi Probe", "bg-[#4285F4]/20 hover:bg-[#4285F4]/35 text-[#A8C7FA] border-[#4285F4]/50"],
              ["bad_deploy", "Bad Deploy (HITL)", "bg-[#FBBC04]/20 hover:bg-[#FBBC04]/35 text-[#FDD663] border-[#FBBC04]/50"],
            ].map(([key, label, cls]) => (
              <button
                key={key}
                disabled={!!busyKey}
                onClick={() => simulate(key, label)}
                className={`${cls} border rounded-full px-4 py-2 text-xs font-semibold transition disabled:opacity-50`}
              >
                {busyKey === key ? "Triggering..." : label}
              </button>
            ))}
          </div>
        </section>

        {/* Main Pro Workspace: Incidents & AI RCA (Left) + CrowdSec/Snyk + Sub-App Logs & Details (Right) */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Incidents & AI RCA Timeline */}
          <div className="lg:col-span-7 rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white uppercase tracking-wider">
                Incidents, AI Root Cause Analysis &amp; Self-Healing Timeline
              </h2>
              <span className="text-xs text-[#9AA0A6]">{incidents.length} recorded</span>
            </div>

            {incidents.length === 0 ? (
              <div className="text-center py-12 text-[#9AA0A6] text-xs border border-dashed border-[#3B4252] rounded-xl">
                System nominal. Click any simulator pill above to trigger a live fault or cyberattack.
              </div>
            ) : (
              <div className="space-y-4 max-h-[680px] overflow-y-auto pr-1">
                {incidents.map((inc) => (
                  <div key={inc.id} className="rounded-xl bg-[#13161C] border border-[#2D333F] p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className={`text-[11px] px-2.5 py-0.5 rounded-full border font-semibold ${SEV_STYLE[inc.severity] || SEV_STYLE.HIGH}`}>
                          {inc.severity}
                        </span>
                        <span className={`text-[11px] px-2.5 py-0.5 rounded-full border font-semibold ${STATUS_STYLE[inc.status] || STATUS_STYLE.ANALYZING}`}>
                          {inc.status}
                        </span>
                        <h3 className="text-sm font-semibold text-white">{inc.title}</h3>
                      </div>
                      <span className="text-[11px] font-mono text-[#9AA0A6]">{inc.id}</span>
                    </div>

                    <div className="rounded-xl bg-[#0D1015] border border-[#262B35] p-3.5 space-y-1.5">
                      <div className="flex items-center justify-between text-[11px] text-[#8AB4F8] font-medium">
                        <span>AI Root Cause Analysis ({inc.ai_engine})</span>
                        <span>Confidence: {Math.round((inc.confidence || 0.85) * 100)}%</span>
                      </div>
                      <p className="text-xs text-[#E3E3E3] leading-relaxed">{inc.root_cause}</p>
                      <div className="text-[11px] text-[#9AA0A6] pt-1">
                        Action: <span className="font-mono text-[#81C995]">{inc.recommended_action}</span>
                        {inc.resolution_notes ? <span className="ml-2 text-[#C4C7C5]">· {inc.resolution_notes}</span> : null}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      {(inc.timeline || []).map((ev, idx) => (
                        <div key={idx} className="flex items-start gap-2 text-[11px]">
                          <span className="px-2 py-0.5 rounded-md bg-[#222731] text-[#8AB4F8] font-mono shrink-0">
                            {ev.stage}
                          </span>
                          <span className="text-[#C4C7C5]">{ev.message}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Right Side: Security Findings + Sub-Application Live Logs & Details */}
          <div className="lg:col-span-5 space-y-5">
            {/* CrowdSec CTI + Wazuh + Snyk */}
            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold text-white uppercase tracking-wider">
                  CrowdSec CTI + Wazuh + Snyk
                </h2>
                <span className="text-xs text-[#9AA0A6]">{findings.length} findings</span>
              </div>

              <div className="flex gap-2.5">
                <input
                  value={lookupIp}
                  onChange={(e) => setLookupIp(e.target.value)}
                  placeholder="Lookup IP in CrowdSec CTI..."
                  className="flex-1 rounded-full bg-[#111318] border border-[#3B4252] px-4 py-2 text-xs text-white font-mono focus:outline-none focus:border-[#8AB4F8]"
                />
                <button
                  onClick={runCrowdSecLookup}
                  disabled={busyKey === "crowdsec"}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[#FDD663] hover:bg-[#F6C84C] text-[#281E00] text-xs font-semibold transition disabled:opacity-50"
                >
                  <Search className="w-3.5 h-3.5" />
                  {busyKey === "crowdsec" ? "..." : "CTI Lookup"}
                </button>
              </div>

              {crowdsecRes && (
                <div className="rounded-xl bg-[#111318] border border-[#FDD663]/40 p-3 text-[11px] text-[#FCE8B2]">
                  <span className="font-bold">{crowdsecRes.verdict}</span> · {crowdsecRes.summary}
                </div>
              )}

              <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                {findings.length === 0 ? (
                  <p className="text-xs text-[#9AA0A6]">No security findings recorded yet.</p>
                ) : (
                  findings.map((f) => (
                    <div key={f.id} className="rounded-xl bg-[#13161C] border border-[#2D333F] p-3 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[10px] uppercase font-semibold px-2 py-0.5 rounded-full bg-[#C58AF9]/15 text-[#C58AF9]">
                          {f.tool}
                        </span>
                        <span className={`text-[10px] px-2 py-0.5 rounded-full border ${SEV_STYLE[f.severity] || SEV_STYLE.MEDIUM}`}>
                          {f.severity}
                        </span>
                      </div>
                      <div className="text-xs font-semibold text-white">
                        {f.cve_or_rule_id} · {f.package_or_rule}
                      </div>
                      <div className="text-[11px] text-[#C4C7C5]">{f.title}</div>
                      <div className="text-[11px] text-[#81C995]">{f.remediation}</div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Sub-Application Inspector: Target Microservice Details, Live Logs & Audit Trail */}
            <div className="rounded-2xl bg-[#1B1F27] border border-[#2D333F] p-5 space-y-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <div className="flex items-center gap-2">
                  <Server className="w-4 h-4 text-[#8AB4F8]" />
                  <h2 className="text-xs font-semibold text-white uppercase tracking-wider">
                    Sub-App Details &amp; Logs (SentinelPay :8001)
                  </h2>
                </div>
                <button
                  onClick={pingNormalWork}
                  disabled={busyKey === "normal"}
                  className="px-3 py-1.5 rounded-full bg-[#262B35] hover:bg-[#323846] border border-[#3B4252] text-[11px] font-medium text-[#8AB4F8] transition"
                >
                  {busyKey === "normal" ? "Pinging..." : "Test /normal-work"}
                </button>
              </div>

              <div className="grid grid-cols-3 gap-2.5 text-center">
                <div className="rounded-xl bg-[#13161C] border border-[#2D333F] p-2.5">
                  <div className="text-[10px] text-[#9AA0A6]">Service State</div>
                  <div className={`text-xs font-semibold mt-0.5 ${healthyNow ? "text-[#81C995]" : "text-[#F28B82]"}`}>
                    {healthyNow ? "200 OK" : `HTTP ${latest?.status_code ?? 0}`}
                  </div>
                </div>
                <div className="rounded-xl bg-[#13161C] border border-[#2D333F] p-2.5">
                  <div className="text-[10px] text-[#9AA0A6]">Release</div>
                  <div className="text-xs font-mono font-semibold text-white mt-0.5">
                    {latest?.version || "v2.4.0-stable"}
                  </div>
                </div>
                <div className="rounded-xl bg-[#13161C] border border-[#2D333F] p-2.5">
                  <div className="text-[10px] text-[#9AA0A6]">Runtime Mode</div>
                  <div className="text-xs font-semibold text-[#8AB4F8] mt-0.5">
                    {statusInfo?.target_mode || "managed"}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 border-b border-[#2D333F] pb-2">
                <button
                  onClick={() => setSubAppTab("logs")}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium transition ${subAppTab === "logs" ? "bg-[#8AB4F8]/20 text-[#8AB4F8]" : "text-[#9AA0A6] hover:text-white"}`}
                >
                  <Terminal className="w-3.5 h-3.5" /> Sub-App Logs ({targetLogs.length})
                </button>
                <button
                  onClick={() => setSubAppTab("audit")}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium transition ${subAppTab === "audit" ? "bg-[#8AB4F8]/20 text-[#8AB4F8]" : "text-[#9AA0A6] hover:text-white"}`}
                >
                  <Database className="w-3.5 h-3.5" /> Safeguard Audit ({auditLogs.length})
                </button>
              </div>

              {subAppTab === "logs" ? (
                <div className="rounded-xl bg-[#0D1015] border border-[#262B35] p-3 font-mono text-[11px] space-y-1.5 max-h-56 overflow-y-auto">
                  {targetLogs.length === 0 ? (
                    <div className="text-[#747B89]">
                      {SENTINEL_API_URL
                        ? "Waiting for target microservice logs..."
                        : "Connect NEXT_PUBLIC_SENTINEL_API_URL to stream live /logs from the sub-application."}
                    </div>
                  ) : (
                    targetLogs.slice(-18).map((l, idx) => (
                      <div
                        key={idx}
                        className={
                          l.level === "CRITICAL" || l.level === "ERROR"
                            ? "text-[#F28B82]"
                            : l.level === "WARN"
                            ? "text-[#FDD663]"
                            : "text-[#C4C7C5]"
                        }
                      >
                        [{l.level}] ({l.component}) {l.message}
                      </div>
                    ))
                  )}
                </div>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                  {auditLogs.length === 0 ? (
                    <p className="text-xs text-[#9AA0A6]">No safeguard audit actions recorded yet.</p>
                  ) : (
                    auditLogs.map((a) => (
                      <div key={a.id} className="rounded-xl bg-[#13161C] border border-[#2D333F] px-3 py-2 text-[11px] flex justify-between gap-2">
                        <div>
                          <span className="font-mono text-[#8AB4F8]">{a.action}</span>
                          <span className="text-[#9AA0A6]"> by {a.actor}</span>
                        </div>
                        <span className="font-semibold text-[#81C995]">{a.outcome}</span>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
