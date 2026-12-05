"use client";

import { useEffect, useState } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { ShieldCheck, AlertTriangle, Activity, Cpu, CheckCircle2, XCircle } from "lucide-react";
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

export default function SentinelDashboardPage() {
  const [metrics, setMetrics] = useState<MetricPoint[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [realtimeMode, setRealtimeMode] = useState<string>("Connecting...");
  const [backendConnected, setBackendConnected] = useState<boolean>(false);
  const [notice, setNotice] = useState<string>("");

  const loadSnapshot = async () => {
    if (SENTINEL_API_URL) {
      try {
        const [mRes, iRes, fRes] = await Promise.all([
          fetch(`${SENTINEL_API_URL}/api/metrics?limit=35`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/incidents?limit=25`).then((r) => r.json()),
          fetch(`${SENTINEL_API_URL}/api/security/findings?limit=20`).then((r) => r.json()),
        ]);
        setMetrics(mRes.metrics || []);
        setIncidents(iRes.incidents || []);
        setFindings(fRes.findings || []);
        setBackendConnected(true);
        return;
      } catch {
        setBackendConnected(false);
      }
    }

    // Fallback to Neon Serverless Postgres snapshot route on Vercel
    try {
      const snap = await fetch("/api/neon-snapshot").then((r) => r.json());
      if (snap.configured) {
        setMetrics(snap.metrics || []);
        setIncidents(snap.incidents || []);
        setFindings(snap.findings || []);
        setRealtimeMode("Neon Postgres Live Poll");
      }
    } catch {
      // Ignore transient poll errors
    }
  };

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
      setRealtimeMode("Sentinel Backend SSE");
      const es = new EventSource(`${SENTINEL_API_URL}/api/stream`);
      es.addEventListener("metric", (e) => {
        const data = JSON.parse((e as MessageEvent).data);
        setMetrics((prev) => [...prev.slice(-34), data.payload]);
      });
      es.addEventListener("incident_created", () => loadSnapshot().catch(console.error));
      es.addEventListener("incident_updated", () => loadSnapshot().catch(console.error));
      es.addEventListener("security_finding", () => loadSnapshot().catch(console.error));
      return () => es.close();
    }

    const timer = setInterval(() => {
      loadSnapshot().catch(console.error);
    }, 5000);
    return () => clearInterval(timer);
  }, []);

  const latest = metrics[metrics.length - 1];
  const pending = incidents.filter(
    (i) => i.status === "AWAITING_APPROVAL" || i.status === "ESCALATED"
  );

  const simulate = async (scenario: string) => {
    if (!SENTINEL_API_URL) {
      setNotice("Read-only Neon mode: set NEXT_PUBLIC_SENTINEL_API_URL in Vercel to trigger remote chaos actions.");
      return;
    }
    await fetch(`${SENTINEL_API_URL}/api/demo/simulate/${scenario}`, { method: "POST" });
    setNotice(`Triggered ${scenario} on remote Sentinel backend.`);
    await loadSnapshot();
  };

  const decide = async (id: string, action: "approve" | "reject") => {
    if (!SENTINEL_API_URL) {
      setNotice("Set NEXT_PUBLIC_SENTINEL_API_URL in Vercel to send HITL approvals remotely.");
      return;
    }
    await fetch(`${SENTINEL_API_URL}/api/incidents/${id}/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operator: "vercel-ops-admin" }),
    });
    await loadSnapshot();
  };

  return (
    <main className="max-w-7xl mx-auto p-6 space-y-6">
      <header className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-8 h-8 text-cyan-400" />
          <div>
            <h1 className="text-xl font-bold text-white">PROJECT SENTINEL</h1>
            <p className="text-xs text-slate-400">
              Autonomous AIOps & AI Security · Stream: {realtimeMode} {backendConnected ? "· Control Connected" : ""}
            </p>
          </div>
        </div>
        <div className="text-xs px-3 py-2 rounded-xl border border-slate-700 bg-slate-950 text-slate-200">
          Status: {latest?.healthy ? "HEALTHY (200 OK)" : `ALERT (${latest?.status_code ?? "init"})`}
        </div>
      </header>

      {notice && (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs text-cyan-200">
          {notice}
        </div>
      )}

      {pending.length > 0 && (
        <section className="rounded-2xl border-2 border-amber-500/60 bg-amber-500/10 p-4 space-y-3">
          <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
            <AlertTriangle className="w-4 h-4" />
            Human-in-the-Loop Approval Required
          </div>
          {pending.map((inc) => (
            <div key={inc.id} className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/90 p-4 rounded-xl border border-slate-800">
              <div>
                <div className="font-semibold text-white text-sm">{inc.title}</div>
                <div className="text-xs text-slate-300 mt-1">{inc.root_cause}</div>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => decide(inc.id, "approve")}
                  className="inline-flex items-center gap-1 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-bold text-white"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" /> Approve {inc.recommended_action}
                </button>
                <button
                  onClick={() => decide(inc.id, "reject")}
                  className="inline-flex items-center gap-1 px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-xs font-bold text-slate-200"
                >
                  <XCircle className="w-3.5 h-3.5" /> Reject
                </button>
              </div>
            </div>
          ))}
        </section>
      )}

      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
            <Cpu className="w-4 h-4 text-sky-400" /> CPU & Memory Telemetry (%)
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={metrics}>
                <XAxis dataKey="ts" hide />
                <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} />
                <Tooltip />
                <Line type="monotone" dataKey="cpu_percent" stroke="#38bdf8" dot={false} strokeWidth={2} />
                <Line type="monotone" dataKey="memory_percent" stroke="#c084fc" dot={false} strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
            <Activity className="w-4 h-4 text-emerald-400" /> Latency (ms)
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={metrics}>
                <XAxis dataKey="ts" hide />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip />
                <Line type="monotone" dataKey="latency_ms" stroke="#34d399" dot={false} strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </section>

      <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap gap-2">
        {[
          ["cpu_spike", "Simulate CPU Spike"],
          ["memory_leak", "Simulate Memory Leak"],
          ["500_storm", "Simulate DB 500 Storm"],
          ["wazuh_ssh_bruteforce", "Simulate Wazuh SSH Attack"],
          ["bad_deploy", "Simulate Bad Deploy (HITL)"],
        ].map(([key, label]) => (
          <button
            key={key}
            onClick={() => simulate(key)}
            className="px-3 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-xs font-semibold text-white"
          >
            {label}
          </button>
        ))}
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">AI Root Cause & Recovery History</h2>
          {incidents.map((inc) => (
            <div key={inc.id} className="rounded-xl bg-slate-950/80 border border-slate-800 p-3 space-y-1">
              <div className="flex justify-between text-xs">
                <span className="font-bold text-white">{inc.title}</span>
                <span className="text-emerald-300 font-mono">{inc.status}</span>
              </div>
              <p className="text-xs text-slate-300">{inc.root_cause}</p>
              <div className="text-[11px] text-slate-400">
                Action: {inc.recommended_action} · {inc.resolution_notes}
              </div>
            </div>
          ))}
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">CrowdSec, Wazuh & Snyk Findings</h2>
          {findings.map((f) => (
            <div key={f.id} className="rounded-lg bg-slate-950/80 border border-slate-800 p-3 text-xs space-y-1">
              <div className="font-semibold text-violet-300">{f.tool.toUpperCase()} · {f.cve_or_rule_id}</div>
              <div className="text-white">{f.title}</div>
              <div className="text-emerald-300">{f.remediation}</div>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
