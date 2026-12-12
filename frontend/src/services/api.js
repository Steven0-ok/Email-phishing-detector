const API_BASE_URL = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/+$/, "");

export class ApiError extends Error {
  constructor(message, { status = 500, retryAfterSeconds = null, limit = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
    this.limit = limit;
  }
}

export function parseRetryAfterHeader(headerValue, fallbackSeconds = 60) {
  if (!headerValue) {
    return fallbackSeconds;
  }

  const trimmed = String(headerValue).trim();
  if (/^\d+$/.test(trimmed)) {
    const parsedSeconds = Number.parseInt(trimmed, 10);
    return parsedSeconds > 0 ? parsedSeconds : fallbackSeconds;
  }

  const parsedDateMs = Date.parse(trimmed);
  if (!Number.isNaN(parsedDateMs)) {
    const deltaSeconds = Math.ceil((parsedDateMs - Date.now()) / 1000);
    return deltaSeconds > 0 ? deltaSeconds : fallbackSeconds;
  }

  return fallbackSeconds;
}

async function handleResponse(response) {
  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;
    let limit = null;

    try {
      const errorData = await response.json();
      if (errorData?.detail) {
        message = typeof errorData.detail === "string"
          ? errorData.detail
          : JSON.stringify(errorData.detail);
      }
      if (errorData?.limit) {
        limit = String(errorData.limit);
      }
    } catch {
      // Fallback to HTTP status message if response body is not JSON
    }

    const retryAfterSeconds = response.status === 429
      ? parseRetryAfterHeader(response.headers.get("Retry-After"), 60)
      : null;

    throw new ApiError(message, {
      status: response.status,
      retryAfterSeconds,
      limit,
    });
  }

  return response.json();
}

export async function checkBackendHealth(signal) {
  const response = await fetch(`${API_BASE_URL}/api/health`, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });
  return handleResponse(response);
}

export async function scanUrl(url) {
  const response = await fetch(`${API_BASE_URL}/api/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ url }),
  });
  return handleResponse(response);
}

export async function extractEmailIndicators(emailText) {
  const response = await fetch(`${API_BASE_URL}/api/extract-email`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ email_text: emailText }),
  });
  return handleResponse(response);
}
