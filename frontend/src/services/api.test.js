import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, parseRetryAfterHeader, scanUrl } from "./api";

describe("parseRetryAfterHeader", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-12T10:00:00.000Z"));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("parses positive integer seconds accurately", () => {
    expect(parseRetryAfterHeader("45")).toBe(45);
    expect(parseRetryAfterHeader("  120  ")).toBe(120);
    expect(parseRetryAfterHeader("1")).toBe(1);
  });

  it("falls back when seconds are zero, negative, empty, or malformed", () => {
    expect(parseRetryAfterHeader("0")).toBe(60);
    expect(parseRetryAfterHeader("-15")).toBe(60);
    expect(parseRetryAfterHeader("")).toBe(60);
    expect(parseRetryAfterHeader(null)).toBe(60);
    expect(parseRetryAfterHeader(undefined)).toBe(60);
    expect(parseRetryAfterHeader("not-a-valid-header", 30)).toBe(30);
  });

  it("parses future HTTP-date timestamps into ceiling seconds", () => {
  vi.setSystemTime(new Date("2026-12-12T09:59:59.700Z"));
  const futureHttpDate = new Date("2026-12-12T10:00:42.000Z").toUTCString();
  expect(parseRetryAfterHeader(futureHttpDate)).toBe(43);
  });

  it("falls back when HTTP-date timestamp is in the past or equal to now", () => {
    const pastHttpDate = new Date("2026-12-12T09:59:30.000Z").toUTCString();
    const nowHttpDate = new Date("2026-12-12T10:00:00.000Z").toUTCString();

    expect(parseRetryAfterHeader(pastHttpDate)).toBe(60);
    expect(parseRetryAfterHeader(nowHttpDate, 25)).toBe(25);
  });
});

describe("scanUrl HTTP 429 handling", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("throws ApiError with retryAfterSeconds and limit metadata on HTTP 429", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          detail: "Rate limit exceeded (15 per 1 minute). Please wait before scanning again.",
          limit: "15 per 1 minute",
        }),
        {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "35",
          },
        }
      )
    );

    await expect(scanUrl("https://example.com")).rejects.toMatchObject({
      name: "ApiError",
      status: 429,
      retryAfterSeconds: 35,
      limit: "15 per 1 minute",
    });
  });

  it("throws an ApiError instance when server returns non-JSON 429 response", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("Too Many Requests", {
        status: 429,
        headers: {
          "Retry-After": "50",
        },
      })
    );

    try {
      await scanUrl("https://example.com");
      expect.fail("Expected scanUrl to reject with ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect(err.status).toBe(429);
      expect(err.retryAfterSeconds).toBe(50);
      expect(err.message).toContain("429");
    }
  });
});
