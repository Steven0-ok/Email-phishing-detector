import React from "react";
import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";

export default function RiskGauge({ score, verdict, summary }) {
  const clampedScore = Math.max(0, Math.min(100, Number(score) || 0));

  const radius = 78;
  const circumference = Math.PI * radius;
  const strokeDashoffset = circumference - (clampedScore / 100) * circumference;

  const palette = {
    Safe: {
      stroke: "#10b981",
      badgeBg: "bg-emerald-500/15 border-emerald-500/30 text-emerald-300",
      scoreText: "text-emerald-400",
      Icon: ShieldCheck,
    },
    Suspicious: {
      stroke: "#f59e0b",
      badgeBg: "bg-amber-500/15 border-amber-500/30 text-amber-300",
      scoreText: "text-amber-400",
      Icon: ShieldQuestion,
    },
    "High Risk": {
      stroke: "#f43f5e",
      badgeBg: "bg-rose-500/15 border-rose-500/30 text-rose-300",
      scoreText: "text-rose-400",
      Icon: ShieldAlert,
    },
  };

  const current = palette[verdict] || palette.Suspicious;
  const StatusIcon = current.Icon;

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 flex flex-col items-center text-center">
      <div className="relative w-52 h-32 flex items-end justify-center">
        <svg viewBox="0 0 200 115" className="w-full h-full overflow-visible">
          <path
            d="M 22 100 A 78 78 0 0 1 178 100"
            fill="none"
            stroke="#1e293b"
            strokeWidth="16"
            strokeLinecap="round"
          />
          <path
            d="M 22 100 A 78 78 0 0 1 178 100"
            fill="none"
            stroke={current.stroke}
            strokeWidth="16"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            style={{ transition: "stroke-dashoffset 0.7s ease-out, stroke 0.4s ease" }}
          />
        </svg>
        <div className="absolute bottom-1 flex flex-col items-center">
          <span className={`font-mono text-4xl font-bold tracking-tight ${current.scoreText}`}>
            {clampedScore}
          </span>
          <span className="text-[11px] uppercase tracking-wider text-slate-400">
            Risk Score / 100
          </span>
        </div>
      </div>

      <div className={`mt-4 inline-flex items-center gap-2 rounded-full border px-4 py-1.5 text-sm font-semibold ${current.badgeBg}`}>
        <StatusIcon className="h-4 w-4" />
        <span>{verdict}</span>
      </div>

      <p className="mt-4 text-sm leading-relaxed text-slate-300">{summary}</p>
    </div>
  );
}
