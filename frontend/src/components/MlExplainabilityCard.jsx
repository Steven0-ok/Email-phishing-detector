import React from "react";
import { Cpu, TrendingDown, TrendingUp } from "lucide-react";

export default function MlExplainabilityCard({ mlAnalysis }) {
  if (!mlAnalysis) return null;

  const riskPct = Math.round((mlAnalysis.phishing_probability || 0) * 100);

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex items-center justify-between gap-2 mb-3">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
          <Cpu className="h-4 w-4 text-indigo-400" />
          Layer 4: ML Feature Attribution (XAI)
        </h3>
        <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
          {mlAnalysis.inference_ms} ms
        </span>
      </div>

      <div className="grid grid-cols-2 gap-3 mb-4">
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
          <p className="text-xs text-slate-400">Phishing Probability</p>
          <p className="mt-1 font-mono text-lg font-bold text-slate-100">{riskPct}%</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
          <p className="text-xs text-slate-400">Model Confidence</p>
          <p className="mt-1 font-mono text-lg font-bold text-indigo-300">
            {mlAnalysis.confidence_pct}%
          </p>
        </div>
      </div>

      <p className="text-xs text-slate-400 mb-3">
        Top lexical features driving this prediction (standardized deviation weighted by Random Forest Gini importance):
      </p>

      <div className="space-y-3">
        {mlAnalysis.top_features?.map((feat) => {
          const increasesRisk = feat.direction === "increases_risk";
          return (
            <div key={feat.feature} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <div className="flex items-center gap-1.5">
                  {increasesRisk ? (
                    <TrendingUp className="h-3.5 w-3.5 text-rose-400" />
                  ) : (
                    <TrendingDown className="h-3.5 w-3.5 text-emerald-400" />
                  )}
                  <span className="font-medium text-slate-200">{feat.label}</span>
                  <span className="font-mono text-[11px] text-slate-500">({feat.value})</span>
                </div>
                <span
                  className={`font-mono text-[11px] font-medium ${
                    increasesRisk ? "text-rose-300" : "text-emerald-300"
                  }`}
                >
                  {increasesRisk ? "+Risk" : "-Risk"} ({feat.contribution_pct}%)
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${
                    increasesRisk ? "bg-rose-500" : "bg-emerald-500"
                  }`}
                  style={{ width: `${Math.min(100, Math.max(6, feat.contribution_pct))}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
