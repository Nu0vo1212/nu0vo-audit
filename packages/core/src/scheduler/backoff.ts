import { NetworkError, RateLimitError } from '../provider/provider.ts';

export interface BackoffOptions {
  maxRetries?: number;
  baseMs?: number;
  maxMs?: number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export class Backoff {
  maxRetries: number;
  baseMs: number;
  maxMs: number;
  private sleepFn: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(opts: BackoffOptions = {}) {
    this.maxRetries = opts.maxRetries ?? 6;
    this.baseMs = opts.baseMs ?? 500;
    this.maxMs = opts.maxMs ?? 30_000;
    this.sleepFn =
      opts.sleep ??
      ((ms, signal) =>
        new Promise<void>((resolve, reject) => {
          if (signal?.aborted) {
            reject(new Error('aborted'));
            return;
          }
          let timer: ReturnType<typeof setTimeout> | undefined;
          const onAbort = () => {
            if (timer !== undefined) clearTimeout(timer);
            reject(new Error('aborted'));
          };
          timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolve();
          }, ms);
          signal?.addEventListener('abort', onAbort, { once: true });
        }));
  }

  async run<T>(
    fn: () => Promise<T>,
    onRetry?: (attempt: number, err: unknown, waitMs: number) => void,
    signal?: AbortSignal,
  ): Promise<T> {
    let attempt = 0;
    for (;;) {
      if (signal?.aborted) throw new Error('aborted');
      try {
        return await fn();
      } catch (err) {
        const retryable = err instanceof RateLimitError || err instanceof NetworkError;
        if (!retryable || attempt >= this.maxRetries) throw err;
        if (signal?.aborted) throw new Error('aborted');
        const base =
          err instanceof RateLimitError ? (err.retryAfterMs ?? this.baseMs * Math.pow(2, attempt)) : this.baseMs * Math.pow(2, attempt);
        const jitter = Math.floor(Math.random() * 100);
        const waitMs = Math.min(this.maxMs, Math.max(0, base) + jitter);
        onRetry?.(attempt, err, waitMs);
        await this.sleepFn(waitMs, signal);
        attempt++;
      }
    }
  }
}
