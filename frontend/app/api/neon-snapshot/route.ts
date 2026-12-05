import { NextResponse } from "next/server";
import { neon } from "@neondatabase/serverless";

export const dynamic = "force-dynamic";

export async function GET() {
  const dbUrl = process.env.NEON_DATABASE_URL || process.env.DATABASE_URL || "";
  if (!dbUrl) {
    return NextResponse.json({
      configured: false,
      metrics: [],
      incidents: [],
      findings: [],
    });
  }

  try {
    const sql = neon(dbUrl);
    const [metrics, incidents, findings] = await Promise.all([
      sql`SELECT ts, healthy, status_code, cpu_percent, memory_mb, memory_percent, latency_ms, anomaly_score, version FROM public.metrics_snapshots ORDER BY id DESC LIMIT 35`,
      sql`SELECT id, title, severity, status, root_cause, recommended_action, requires_approval, confidence, ai_engine, resolution_notes, timeline FROM public.incidents ORDER BY created_at DESC LIMIT 25`,
      sql`SELECT id, tool, package_or_rule, cve_or_rule_id, severity, title, remediation FROM public.security_findings ORDER BY created_at DESC LIMIT 20`,
    ]);

    return NextResponse.json({
      configured: true,
      metrics: [...metrics].reverse(),
      incidents,
      findings,
    });
  } catch (err) {
    return NextResponse.json(
      {
        configured: true,
        error: err instanceof Error ? err.message : "Neon query error",
        metrics: [],
        incidents: [],
        findings: [],
      },
      { status: 500 }
    );
  }
}
