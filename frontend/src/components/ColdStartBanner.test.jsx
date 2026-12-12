import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import ColdStartBanner from "./ColdStartBanner";

describe("ColdStartBanner", () => {
  it("renders cold-start spin-up banner with elapsed seconds while waking", () => {
    render(
      <ColdStartBanner
        status="waking"
        healthData={null}
        elapsedSeconds={14}
        onRetry={vi.fn()}
      />
    );

    expect(screen.getByText(/Waking up security engine\.\.\. \(14s\)/i)).toBeInTheDocument();
    expect(screen.getByText("Spinning Up")).toBeInTheDocument();
  });

  it("renders error banner and invokes onRetry when Retry Ping is clicked", () => {
    const onRetryMock = vi.fn();
    render(
      <ColdStartBanner
        status="error"
        healthData={null}
        elapsedSeconds={40}
        onRetry={onRetryMock}
      />
    );

    expect(screen.getByText("Security engine unreachable")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry Ping/i }));
    expect(onRetryMock).toHaveBeenCalledTimes(1);
  });

  it("renders formatted ROC-AUC and F1 metrics when backend is ready", () => {
    render(
      <ColdStartBanner
        status="ready"
        elapsedSeconds={1}
        onRetry={vi.fn()}
        healthData={{
          status: "ok",
          model_loaded: true,
          threat_intel_configured: true,
          model_metrics: {
            roc_auc: 0.9942,
            f1_score: 0.9941,
          },
        }}
      />
    );

    expect(screen.getByText("Security Engine Online")).toBeInTheDocument();
    expect(screen.getByText("Random Forest Model: Loaded in RAM")).toBeInTheDocument();
    expect(screen.getByText("ROC-AUC: 99.42%")).toBeInTheDocument();
    expect(screen.getByText("F1: 99.4%")).toBeInTheDocument();
    expect(screen.getByText("Threat Feed: Active")).toBeInTheDocument();
  });

  it("omits ROC-AUC and F1 badges cleanly when metrics are absent", () => {
    render(
      <ColdStartBanner
        status="ready"
        elapsedSeconds={0}
        onRetry={vi.fn()}
        healthData={{
          status: "ok",
          model_loaded: false,
          threat_intel_configured: false,
          model_metrics: {},
        }}
      />
    );

    expect(screen.getByText("Random Forest Model: Initializing")).toBeInTheDocument();
    expect(screen.getByText("Threat Feed: Heuristic + ML Mode")).toBeInTheDocument();
    expect(screen.queryByText(/ROC-AUC:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/F1:/i)).not.toBeInTheDocument();
  });
});
