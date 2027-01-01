import test from 'node:test';
import assert from 'node:assert/strict';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { Semaphore } from '../packages/core/src/scheduler/semaphore.ts';
import { RateLimitError } from '../packages/core/src/provider/provider.ts';

test('backoff retries rate limited calls and then succeeds', async () => {
  const waits: number[] = [];
  const backoff = new Backoff({
    maxRetries: 3,
    baseMs: 10,
    maxMs: 50,
    sleep: async (ms) => {
      waits.push(ms);
    },
  });

  let calls = 0;
  const result = await backoff.run(async () => {
    calls++;
    if (calls < 3) throw new RateLimitError('429', 1);
    return 'ok';
  });

  assert.equal(result, 'ok');
  assert.equal(calls, 3);
  assert.equal(waits.length, 2);
});

test('backoff gives up after maxRetries', async () => {
  const backoff = new Backoff({
    maxRetries: 2,
    baseMs: 1,
    maxMs: 2,
    sleep: async () => {},
  });
  let calls = 0;
  await assert.rejects(
    () =>
      backoff.run(async () => {
        calls++;
        throw new RateLimitError('429');
      }),
    RateLimitError,
  );
  assert.equal(calls, 3); // initial + 2 retries
});

test('backoff does not retry non-rate-limit errors', async () => {
  const backoff = new Backoff({ maxRetries: 3, sleep: async () => {} });
  let calls = 0;
  await assert.rejects(
    () =>
      backoff.run(async () => {
        calls++;
        throw new Error('boom');
      }),
    /boom/,
  );
  assert.equal(calls, 1);
});

test('semaphore limits concurrency', async () => {
  const sem = new Semaphore(2);
  let active = 0;
  let peak = 0;
  const tasks = Array.from({ length: 6 }, () =>
    (async () => {
      const release = await sem.acquire();
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 10));
      active--;
      release();
    })(),
  );
  await Promise.all(tasks);
  assert.equal(peak, 2);
});
