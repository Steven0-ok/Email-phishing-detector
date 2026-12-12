import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Clock,
  ExternalLink,
  Link2,
  Loader2,
  Mail,
  Search,
  Shield,
  Sparkles,
} from "lucide-react";
import ColdStartBanner from "./components/ColdStartBanner";
import EvidenceBreakdown from "./components/EvidenceBreakdown";
import MlExplainabilityCard from "./components/MlExplainabilityCard";
import RiskGauge from "./components/RiskGauge";
import {
  ApiError,
  checkBackendHealth,
  extractEmailIndicators,
  scanUrl,
} from "./services/api";

const DEMO_PRESETS = [
  {
    id: "safe",
    label: "Safe Link",
    tag: "Benign",
    tagStyle: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    url: "https://github.com/fastapi/fastapi",
  },
  {
    id: "shortened",
    label: "Suspicious Shortened Link",
    tag: "Obfuscated",
    tagStyle: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    url: "https://bit.ly/3xDemoRedirectCheck",
  },
  {
    id: "phishing",
    label: "Simulated Phishing Link",
    tag: "High Risk",
    tagStyle: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    url: "http://micros0ft-security-verify.xyz/login/account?session=98a7f6e5d4c3b2a1",
  },
];

const SAMPLE_PHISHING_EMAIL = `Subject: URGENT SECURITY ALERT: Unusual sign-in activity detected

Dear Customer,

We detected an unauthorized login attempt on your account from an unrecognized device. Your account suspended status will take effect automatically unless you verify within 24 hours.

Please confirm your identity immediately using our secure portal:
http://paypa1-account-verify.xyz/cmd/login?token=8841290af

If you do not complete verification, your account will be closed permanently.`;

export default function App() {
  const [backendStatus, setBackendStatus] = useState("waking");
  const [healthData, setHealthData] = useState(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  const [activeMode, setActiveMode] = useState("url");
  const [urlInput, setUrlInput] = useState("");
  const [emailInput, setEmailInput] = useState("");

  const [isScanning, setIsScanning] = useState(false);
  const [isExtracting, setIsExtracting] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [emailAnalysis, setEmailAnalysis] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");

  const [cooldownSeconds, setCooldownSeconds] = useState(0);
  const [rateLimitMessage, setRateLimitMessage] = useState("");

  const isCoolingDown = cooldownSeconds > 0;

  useEffect(() => {
    if (cooldownSeconds <= 0) return undefined;

    const intervalId = setInterval(() => {
      setCooldownSeconds((prev) => {
        if (prev <= 1) {
          setRateLimitMessage("");
          return 0;
        }
        return prev - 1;
      });
    }, 1000);

    return () => clearInterval(intervalId);
  }, [cooldownSeconds]);

  const wakeBackend = useCallback(async () => {
    setBackendStatus("waking");
    setElapsedSeconds(0);
    const startTime = Date.now();
    const timer = setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - startTime) / 1000));
    }, 1000);

    let isMounted = true;
    const maxAttempts = 12;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        const data = await checkBackendHealth(controller.signal);
        clearTimeout(timeoutId);

        if (isMounted) {
          setHealthData(data);
          setBackendStatus("ready");
          clearInterval(timer);
        }
        return;
      } catch {
        if (attempt === maxAttempts && isMounted) {
          setBackendStatus("error");
          clearInterval(timer);
        } else {
          await new Promise((resolve) => setTimeout(resolve, 3500));
        }
      }
    }
  }, []);

  useEffect(() => {
    wakeBackend();
  }, [wakeBackend]);

  const handleRequestFailure = (err, fallbackMessage) => {
    if (err instanceof ApiError && err.status === 429) {
      const waitSeconds = err.retryAfterSeconds || 60;
      setCooldownSeconds(waitSeconds);
      setRateLimitMessage(
        err.message || "Rate limit exceeded. Please wait before submitting another request."
      );
      setErrorMessage("");
      return;
    }
    setErrorMessage(err?.message || fallbackMessage);
  };

  const executeUrlScan = async (targetUrl) => {
    const trimmed = targetUrl.trim();
    if (!trimmed || isCoolingDown) return;

    setErrorMessage("");
    setIsScanning(true);
    try {
      const result = await scanUrl(trimmed);
      setScanResult(result);
    } catch (err) {
      handleRequestFailure(err, "Failed to analyze target URL.");
    } finally {
      setIsScanning(false);
    }
  };

  const handleUrlSubmit = (e) => {
    e.preventDefault();
    executeUrlScan(urlInput);
  };

  const handlePresetClick = (presetUrl) => {
    if (isCoolingDown) return;
    setActiveMode("url");
    setUrlInput(presetUrl);
    executeUrlScan(presetUrl);
  };

  const handleEmailExtract = async (e) => {
    e.preventDefault();
    const trimmed = emailInput.trim();
    if (!trimmed || isCoolingDown) return;

    setErrorMessage("");
    setIsExtracting(true);
    setEmailAnalysis(null);
    try {
      const extracted = await extractEmailIndicators(trimmed);
      setEmailAnalysis(extracted);
      if (extracted.extracted_urls?.length > 0) {
        const firstUrl = extracted.extracted_urls[0];
        setUrlInput(firstUrl);
        await executeUrlScan(firstUrl);
      }
    } catch (err) {
      handleRequestFailure(err, "Failed to parse email text.");
    } finally {
      setIsExtracting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur sticky top-0 z-20">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/15 border border-indigo-500/30 text-indigo-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-100">
                PD
              </h1>
              <p className="text-xs text-slate-400">
                Explainable 4-Layer Email Phishing Link Detector
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 font-mono">
              FastAPI + Random Forest + SSRF Guard
            </span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">
        <ColdStartBanner
          status={backendStatus}
          healthData={healthData}
          elapsedSeconds={elapsedSeconds}
          onRetry={wakeBackend}
        />

        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-5">
            <div className="inline-flex rounded-xl border border-slate-800 bg-slate-950 p-1">
              <button
                type="button"
                onClick={() => setActiveMode("url")}
                className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                  activeMode === "url"
                    ? "bg-indigo-600 text-white shadow"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Link2 className="h-4 w-4" />
                Paste Link
              </button>
              <button
                type="button"
                onClick={() => setActiveMode("email")}
                className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                  activeMode === "email"
                    ? "bg-indigo-600 text-white shadow"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Mail className="h-4 w-4" />
                Paste Email Body
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 text-xs text-slate-400 mr-1">
                <Sparkles className="h-3.5 w-3.5 text-indigo-400" />
                1-Click Demos:
              </span>
              {DEMO_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  disabled={isScanning || isCoolingDown}
                  onClick={() => handlePresetClick(preset.url)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-500/50 hover:bg-slate-800 disabled:opacity-50 transition"
                >
                  <span>{preset.label}</span>
                  <span className={`rounded border px-1.5 py-0.2 text-[10px] ${preset.tagStyle}`}>
                    {preset.tag}
                  </span>
                </button>
              ))}
            </div>
          </div>

          {activeMode === "url" && (
            <form onSubmit={handleUrlSubmit} className="space-y-3">
              <label htmlFor="url-input" className="block text-xs font-medium text-slate-400">
                Enter any suspicious URL or domain to run 4-layer forensic inspection
              </label>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  id="url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login or suspicious link..."
                  className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  required
                />
                <button
                  type="submit"
                  disabled={isScanning || isCoolingDown || !urlInput.trim()}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50 transition"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Inspecting...
                    </>
                  ) : isCoolingDown ? (
                    <>
                      <Clock className="h-4 w-4" />
                      Wait {cooldownSeconds}s
                    </>
                  ) : (
                    <>
                      <Search className="h-4 w-4" />
                      Analyze Link
                    </>
                  )}
                </button>
              </div>
            </form>
          )}

          {activeMode === "email" && (
            <form onSubmit={handleEmailExtract} className="space-y-4">
              <div className="flex items-center justify-between">
                <label htmlFor="email-input" className="block text-xs font-medium text-slate-400">
                  Paste raw email text to extract embedded links and detect social-engineering triggers
                </label>
                <button
                  type="button"
                  onClick={() => setEmailInput(SAMPLE_PHISHING_EMAIL)}
                  className="text-xs text-indigo-400 hover:text-indigo-300 underline"
                >
                  Load Sample Phishing Email
                </button>
              </div>
              <textarea
                id="email-input"
                rows={5}
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
                placeholder="Paste raw email content here..."
                className="w-full rounded-xl border border-slate-700 bg-slate-950 p-4 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                required
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={isExtracting || isScanning || isCoolingDown || !emailInput.trim()}
                  className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-6 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50 transition"
                >
                  {isExtracting ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Extracting Indicators...
                    </>
                  ) : isCoolingDown ? (
                    <>
                      <Clock className="h-4 w-4" />
                      Wait {cooldownSeconds}s
                    </>
                  ) : (
                    <>
                      <Search className="h-4 w-4" />
                      Extract & Scan Links
                    </>
                  )}
                </button>
              </div>

              {emailAnalysis && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Email Social-Engineering Analysis
                    </span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                        emailAnalysis.social_engineering_risk === "High"
                          ? "bg-rose-500/20 text-rose-300"
                          : emailAnalysis.social_engineering_risk === "Medium"
                          ? "bg-amber-500/20 text-amber-300"
                          : "bg-emerald-500/20 text-emerald-300"
                      }`}
                    >
                      Urgency Risk: {emailAnalysis.social_engineering_risk}
                    </span>
                  </div>

                  {emailAnalysis.urgency_keywords_found?.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs text-slate-400 mr-1">Flagged Phrases:</span>
                      {emailAnalysis.urgency_keywords_found.map((phrase) => (
                        <span
                          key={phrase}
                          className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-xs text-rose-200"
                        >
                          "{phrase}"
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-400">
                      No common credential-harvesting urgency phrases detected in body text.
                    </p>
                  )}

                  {emailAnalysis.extracted_urls?.length > 0 ? (
                    <div className="space-y-1.5">
                      <p className="text-xs text-slate-400">
                        Extracted URLs ({emailAnalysis.extracted_urls.length}) - click any link to inspect:
                      </p>
                      <div className="flex flex-col gap-1.5">
                        {emailAnalysis.extracted_urls.map((extractedUrl) => (
                          <button
                            key={extractedUrl}
                            type="button"
                            disabled={isScanning || isCoolingDown}
                            onClick={() => executeUrlScan(extractedUrl)}
                            className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-left font-mono text-xs text-indigo-300 hover:border-indigo-500/50 disabled:opacity-50 transition"
                          >
                            <span className="truncate">{extractedUrl}</span>
                            <span className="shrink-0 inline-flex items-center gap-1 text-[11px] text-slate-400">
                              Scan <ExternalLink className="h-3 w-3" />
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <p className="text-xs text-amber-300">No URLs found inside the pasted email body.</p>
                  )}
                </div>
              )}
            </form>
          )}

          {isCoolingDown && (
            <div className="mt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
              <div className="flex items-start sm:items-center gap-2.5">
                <Clock className="h-4 w-4 mt-0.5 sm:mt-0 shrink-0 text-amber-400" />
                <div>
                  <p className="font-medium text-amber-100">
                    Scan Rate Limit Reached
                  </p>
                  <p className="text-xs text-amber-200/85">
                    {rateLimitMessage} Controls will automatically re-enable when the timer finishes.
                  </p>
                </div>
              </div>
              <span className="self-start sm:self-center shrink-0 rounded-lg border border-amber-400/30 bg-amber-500/20 px-3 py-1 font-mono text-xs font-semibold text-amber-100">
                Retry in {cooldownSeconds}s
              </span>
            </div>
          )}

          {errorMessage && (
            <div className="mt-4 flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{errorMessage}</span>
            </div>
          )}
        </section>

        {scanResult && (
          <section className="mt-8 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3">
              <div className="min-w-0">
                <span className="text-xs text-slate-400">Inspected Target: </span>
                <span className="font-mono text-xs sm:text-sm text-slate-100 break-all">
                  {scanResult.normalized_url}
                </span>
              </div>
              <span className="text-xs font-mono text-slate-400">
                4 Layers Evaluated
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-5 space-y-6">
                <RiskGauge
                  score={scanResult.risk_score}
                  verdict={scanResult.verdict}
                  summary={scanResult.summary}
                />
                <MlExplainabilityCard mlAnalysis={scanResult.ml_analysis} />
              </div>

              <div className="lg:col-span-7">
                <EvidenceBreakdown
                  evidence={scanResult.evidence}
                  networkMetadata={scanResult.network_metadata}
                  threatIntel={scanResult.threat_intel}
                />
              </div>
            </div>
          </section>
        )}
      </main>

      <footer className="border-t border-slate-800/80 bg-slate-950 py-6 mt-12">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-400">
          <p>
            Privacy & Safety Notice: Submitted URLs and email text are analyzed statelessly in memory without persistent database logging. Network probes enforce strict timeouts and block private/internal IP ranges (SSRF protection).
          </p>
          <span className="shrink-0 font-mono text-slate-500">PhishGuard XAI v1.0</span>
        </div>
      </footer>
    </div>
  );
}
