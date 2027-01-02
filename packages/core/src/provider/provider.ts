export class RateLimitError extends Error {
  retryAfterMs?: number;
  constructor(message: string, retryAfterMs?: number) {
    super(message);
    this.name = 'RateLimitError';
    this.retryAfterMs = retryAfterMs;
  }
}

/** Transport-level failure (DNS, connection reset, socket hang up). */
export class NetworkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NetworkError';
  }
}

export class ProviderError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'ProviderError';
    this.status = status;
  }
}

/**
 * True when the upstream deterministically rejected the request body itself
 * (not a transient outage): the same request will fail again with the same
 * model, so retrying means falling back to another model.
 */
export function isUpstreamRejection(e: unknown): boolean {
  if (!(e instanceof ProviderError)) return false;
  if (e.status !== 400 && e.status !== 502) return false;
  return /Invalid request parameters|"code"\s*:\s*11133|\\?"code\\?":\s*11133/i.test(e.message);
}

export class BudgetExhaustedError extends Error {
  constructor(message = 'token budget exhausted') {
    super(message);
    this.name = 'BudgetExhaustedError';
  }
}

export function parseRetryAfter(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const date = Date.parse(header);
  if (Number.isFinite(date)) return Math.max(0, date - Date.now());
  return undefined;
}
