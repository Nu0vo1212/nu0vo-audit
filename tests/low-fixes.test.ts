import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { RateLimitError } from '../packages/core/src/provider/provider.ts';
import { redact } from '../packages/core/src/sandbox/redact.ts';
import { relativeInRoot, PathEscapeError } from '../packages/core/src/sandbox/path.ts';
import { createProvider } from '../packages/core/src/provider/index.ts';
import { cleanup, makeTempProject } from './helpers.ts';

test('AuditLogger: caller data cannot overwrite reserved ts/type fields', () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const file = path.join(root, 'log.jsonl');
    const logger = new AuditLogger(file);
    logger.log('real', { ts: 0, type: 'fake', extra: 1 });
    const events = logger.readAll();
    assert.equal(events.length, 1);
    assert.equal(events[0].type, 'real');
    assert.notEqual(events[0].ts, 0);
    assert.equal(events[0].extra, 1);
  } finally {
    cleanup(root);
  }
});

test('Backoff: wait time never exceeds maxMs (jitter stays inside the cap)', async () => {
  const waits: number[] = [];
  const backoff = new Backoff({
    maxRetries: 1,
    baseMs: 100,
    maxMs: 50,
    sleep: async (ms) => {
      waits.push(ms);
    },
  });
  let n = 0;
  const out = await backoff.run(async () => {
    n++;
    if (n === 1) throw new RateLimitError('429', 1000);
    return 'ok';
  });
  assert.equal(out, 'ok');
  assert.equal(waits.length, 1);
  assert.ok(waits[0] <= 50, `wait ${waits[0]}ms exceeded maxMs 50`);
});

test('redact: truncated PEM block without END marker is masked', () => {
  const out = redact('-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n');
  assert.ok(!out.text.includes('MIIEpAIBAAKCAQEA'));
  assert.match(out.text, /\[REDACTED:private-key\]/);
});

test('redact: stripe/jwt/npm/gcp/gitlab tokens are masked', () => {
  const samples: Array<[string, RegExp]> = [
    ['sk_live_' + 'a'.repeat(24), /\[REDACTED:stripe-key\]/],
    ['npm_' + 'a'.repeat(36), /\[REDACTED:npm-token\]/],
    ['glpat-' + 'a'.repeat(20), /\[REDACTED:gitlab-token\]/],
    ['AIza' + 'A'.repeat(35), /\[REDACTED:gcp-api-key\]/],
    ['eyJ' + 'a'.repeat(10) + '.' + 'b'.repeat(10) + '.' + 'c'.repeat(10), /\[REDACTED:jwt\]/],
  ];
  for (const [secret, expected] of samples) {
    const out = redact(secret);
    assert.match(out.text, expected, `rule missing for ${secret.slice(0, 12)}`);
    assert.ok(!out.text.includes(secret), `leaked ${secret.slice(0, 12)}`);
  }
});

test('provider config validation rejects bad baseUrl/apiKeyEnv/header', () => {
  assert.throws(() => createProvider('p', { type: 'openai-compat', baseUrl: 'ftp://example.com' }), /baseUrl/);
  assert.throws(() => createProvider('p', { type: 'openai-compat', baseUrl: 'not a url' }), /baseUrl/);
  assert.throws(() => createProvider('p', { type: 'anthropic', apiKeyEnv: 'BAD NAME' }), /apiKeyEnv/);
  assert.throws(
    () => createProvider('p', { type: 'anthropic', defaultHeaders: { 'X-A': 'v\r\nX-B: evil' } }),
    /header/,
  );
  assert.doesNotThrow(() =>
    createProvider('p', { type: 'openai-compat', baseUrl: 'https://example.com/v1', apiKey: 'k' }),
  );
});

test('relativeInRoot rejects symlink escape', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-rel-'));
  const root = path.join(base, 'root');
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(base, 'out.txt'), 'x');
  try {
    try {
      fs.symlinkSync(path.join(base, 'out.txt'), path.join(root, 'link.txt'));
    } catch {
      return;
    }
    assert.throws(() => relativeInRoot(root, path.join(root, 'link.txt')), PathEscapeError);
  } finally {
    cleanup(base);
  }
});
