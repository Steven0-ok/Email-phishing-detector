import React from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Globe,
  Info,
  Lock,
  ShieldBan,
  XCircle,
} from "lucide-react";

const STATUS_STYLES = {
  fail: {
    icon: XCircle,
    iconColor: "text-rose-400",
    border: "border-rose-500/25 bg-rose-500/5",
    badge: "bg-rose-500/15 text-rose-300",
    label: "Failed",
  },
  warn: {
    icon: AlertTriangle,
    iconColor: "text-amber-400",
    border: "border-amber-500/25 bg-amber-500/5",
    badge: "bg-amber-500/15 text-amber-300",
    label: "Warning",
  },
  info: {
    icon: Info,
    iconColor: "text-sky-400",
    border: "border-slate-800 bg-slate-900/50",
    badge: "bg-sky-500/15 text-sky-300",
    label: "Info",
  },
  pass: {
    icon: CheckCircle2,
    iconColor: "text-emerald-400",
    border: "border-slate-800 bg-slate-900/40",
    badge: "bg-emerald-500/15 text-emerald-300",
    label: "Passed",
  },
};

export default function EvidenceBreakdown({ evidence, networkMetadata, threatIntel }) {
  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center justify-between gap-2 mb-4">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Globe className="h-4 w-4 text-indigo-400" />
            Network, WHOIS & Redirect Telemetry
          </h3>
          {networkMetadata?.ssrf_blocked && (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 px-2.5 py-0.5 text-xs font-medium text-rose-300">
              <ShieldBan className="h-3.5 w-3.5" />
              SSRF Blocked
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Domain Age</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-100">
              {networkMetadata?.domain_age_days !== null && networkMetadata?.domain_age_days !== undefined
                ? `${networkMetadata.domain_age_days} days`
                : "Unavailable"}
            </p>
            {networkMetadata?.registrar && (
              <p className="mt-0.5 truncate text-[11px] text-slate-500" title={networkMetadata.registrar}>
                {networkMetadata.registrar}
              </p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">TLS Certificate</p>
            <p className="mt-1 flex items-center gap-1.5 font-mono text-sm font-semibold text-slate-100">
              <Lock className="h-3.5 w-3.5 text-indigo-400" />
              {networkMetadata?.ssl_valid === true
                ? "Verified"
                : networkMetadata?.ssl_valid === false
                ? "Invalid"
                : "Not Checked"}
            </p>
            {networkMetadata?.ssl_issuer && (
              <p className="mt-0.5 truncate text-[11px] text-slate-500" title={networkMetadata.ssl_issuer}>
                {networkMetadata.ssl_issuer}
              </p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Threat Intelligence</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-100">
              {threatIntel?.flagged ? "Flagged" : threatIntel?.configured ? "Clean" : "Fallback Mode"}
            </p>
            <p className="mt-0.5 truncate text-[11px] text-slate-500">{threatIntel?.provider}</p>
          </div>
        </div>

        {networkMetadata?.redirect_hops?.length > 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs font-medium text-slate-400 mb-2">
              Resolved Redirect Chain ({Math.max(0, networkMetadata.redirect_hops.length - 1)} hops)
            </p>
            <div className="space-y-1.5">
              {networkMetadata.redirect_hops.map((hop, idx) => (
                <div key={`${hop}-${idx}`} className="flex items-start gap-2 font-mono text-xs">
                  <span className="mt-0.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                    {idx === 0 ? "INIT" : `HOP ${idx}`}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5 mt-1 shrink-0 text-slate-500" />
                  <span className="break-all text-slate-200">{hop}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 mb-4">
          Multi-Layer Technical Evidence ({evidence.length} Checks)
        </h3>
        <div className="space-y-2.5">
          {evidence.map((item, idx) => {
            const style = STATUS_STYLES[item.status] || STATUS_STYLES.info;
            const IconComponent = style.icon;
            return (
              <div
                key={`${item.title}-${idx}`}
                className={`rounded-xl border p-3.5 transition ${style.border}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <IconComponent className={`h-4 w-4 shrink-0 ${style.iconColor}`} />
                    <span className="font-medium text-sm text-slate-100">{item.title}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-mono text-slate-400">{item.layer}</span>
                    <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${style.badge}`}>
                      {style.label}
                    </span>
                  </div>
                </div>
                <p className="mt-1.5 pl-6 text-xs leading-relaxed text-slate-300">{item.detail}</p>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
