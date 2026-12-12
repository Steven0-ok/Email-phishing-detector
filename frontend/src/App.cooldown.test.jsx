import React from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import * as api from "./services/api";

vi.mock("./services/api", async () => {
  const actual = await vi.importActual("./services/api");
  return {
    ...actual,
    checkBackendHealth: vi.fn(),
    scanUrl: vi.fn(),
    extractEmailIndicators: vi.fn(),
  };
});

describe("App HTTP 429 rate-limit cooldown countdown", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    api.checkBackendHealth.mockResolvedValue({
      status: "ok",
      model_loaded: true,
      threat_intel_configured: false,
      model_metrics: {
        roc_auc: 0.9942,
        f1_score: 0.9941,
      },
    });
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it("disables scan controls during 429 cooldown and counts down second by second until expiry", async () => {
    api.scanUrl.mockRejectedValueOnce(
      new api.ApiError("Rate limit exceeded (15 per 1 minute).", {
        status: 429,
        retryAfterSeconds: 5,
        limit: "15 per 1 minute",
      })
    );

    render(<App />);

    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByText("ROC-AUC: 99.42%")).toBeInTheDocument();

    const urlInput = screen.getByLabelText(/Enter any suspicious URL/i);
    fireEvent.change(urlInput, { target: { value: "https://example.com/login" } });

    const submitButton = screen.getByRole("button", { name: /Analyze Link/i });
    await act(async () => {
      fireEvent.click(submitButton);
      await Promise.resolve();
    });

    expect(screen.getByText("Scan Rate Limit Reached")).toBeInTheDocument();
    expect(screen.getByText("Retry in 5s")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Wait 5s/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Safe Link/i })).toBeDisabled();

    act(() => {
      vi.advanceTimersByTime(3000);
    });

    expect(screen.getByText("Retry in 2s")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Wait 2s/i })).toBeDisabled();

    act(() => {
      vi.advanceTimersByTime(2000);
    });

    expect(screen.queryByText("Scan Rate Limit Reached")).not.toBeInTheDocument();
    const reenabledSubmit = screen.getByRole("button", { name: /Analyze Link/i });
    expect(reenabledSubmit).toBeEnabled();
    expect(screen.getByRole("button", { name: /Safe Link/i })).toBeEnabled();
  });

  it("triggers cooldown countdown when email extraction endpoint returns HTTP 429", async () => {
    api.extractEmailIndicators.mockRejectedValueOnce(
      new api.ApiError("Email extraction rate limit exceeded.", {
        status: 429,
        retryAfterSeconds: 3,
      })
    );

    render(<App />);

    await act(async () => {
      await Promise.resolve();
    });

    fireEvent.click(screen.getByRole("button", { name: /Paste Email Body/i }));

    const textarea = screen.getByLabelText(/Paste raw email text/i);
    fireEvent.change(textarea, {
      target: { value: "Urgent: verify your account at http://paypa1-verify.xyz/login" },
    });

    const extractButton = screen.getByRole("button", { name: /Extract & Scan Links/i });
    await act(async () => {
      fireEvent.click(extractButton);
      await Promise.resolve();
    });

    expect(screen.getByText("Retry in 3s")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Wait 3s/i })).toBeDisabled();

    act(() => {
      vi.advanceTimersByTime(3000);
    });

    expect(screen.queryByText("Scan Rate Limit Reached")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Extract & Scan Links/i })).toBeEnabled();
  });
});
