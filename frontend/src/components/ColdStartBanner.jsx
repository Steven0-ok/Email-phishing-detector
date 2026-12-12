import React from "react";
import { Activity, AlertCircle, CheckCircle2, Loader2 } from "lucide-react";

export default function ColdStartBanner({ status, healthData, elapsedSeconds, onRetry }) {
  if (status === "waking") {
    return (
      <div className="mb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
        <div className="flex items-center gap-3">
          <Loader2 className="h-5 w-5 shrink-0 animate-spin text-amber-400" />
          <div>
            <p className="font-medium text-amber-100">
              Waking up security engine... ({elapsedSeconds}s)
            </p>
            <p className="text-xs text-amber-200/80">
              Free-tier cloud containers sleep after inactivity. Initial spin-up typically takes 20 to 40 seconds.
            </p>
          </div>
        </div>
        <span className="inline-flex items-center gap-1.5 self-start sm:self-center rounded-full bg-amber-500/20 px-2.5 py-1 font-mono text-xs text-amber-200">
          <Activity className="h-3.5 w-3.5" />
          Spinning Up
        </span>
      </div>
    );
  }

  if (status === "error") {
    return (
      <div className="mb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
        <div className="flex items-center gap-3">
          <AlertCircle className="h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-medium text-rose-100">Security engine unreachable</p>
            <p className="text-xs text-rose-200/80">
              Could not reach the FastAPI backend. Verify VITE_API_URL or retry connection.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onRetry}
          className="self-start sm:self-center rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-500/30 transition"
        >
          Retry Ping
        </button>
      </div>
    );
  }

  const metrics = healthData?.model_metrics || {};
  const hasRocAuc = typeof metrics.roc_auc === "number";
  const hasF1 = typeof metrics.f1_score === "number";

  return (
    <div className="mb-6 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-4 py-2.5 text-xs text-slate-300">
      <div className="flex items-center gap-2">
        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
        <span className="font-medium text-emerald-300">Security Engine Online</span>
        <span className="text-slate-500">|</span>
        <span>
          Random Forest Model: {healthData?.model_loaded ? "Loaded in RAM" : "Initializing"}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px] text-slate-300">
        {hasRocAuc && (
          <span className="rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 text-indigo-200">
            ROC-AUC: {(metrics.roc_auc * 100).toFixed(2)}%
          </span>
        )}
        {hasF1 && (
          <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-200">
            F1: {(metrics.f1_score * 100).toFixed(1)}%
          </span>
        )}
        <span className="text-slate-400">
          Threat Feed: {healthData?.threat_intel_configured ? "Active" : "Heuristic + ML Mode"}
        </span>
      </div>
    </div>
  );
}
