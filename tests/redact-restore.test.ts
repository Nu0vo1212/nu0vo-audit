import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { redact } from '../packages/core/src/sandbox/redact.ts';
import { executeTool } from '../packages/core/src/tools/registry.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { cleanup, makeTempProject } from './helpers.ts';

const SECRET = 'kQ9xZ2mP7vL4nR8sT1wY6bC3fH5jD0gA2eU7iO4p';

test('redact keeps the line count and restore puts the secrets back', () => {
  const raw = [
    `const clientSecretValue = "${SECRET}";`,
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEpAIBAAKCAQEA1234567890abcdef',
    '-----END RSA PRIVATE KEY-----',
    'export const done = true;',
    '',
  ].join('\n');
  const red = redact(raw);
  assert.equal(red.text.split('\n').length, raw.split('\n').length, 'line numbers must stay aligned');
  assert.ok(!red.text.includes(SECRET));

  const back = red.restore(red.text);
  assert.equal(back.unresolved, 0);
  assert.equal(back.text, raw);
});

test('restore follows text order even when several rules mask the same kind', () => {
  // The quoted assignment rule runs before the unquoted one, so the first
  // placeholder in the text comes from the second rule. The queue must still
  // line up with the text, or a later secret is written back in an earlier slot.
  const raw = [
    '    pub token: String,',
    '    pub secret: &str,',
    '            token: "CLIENT-SECRET-TOKEN-XYZ".into(),',
    '        let token = "t0ken-abcdefgh";',
    '',
  ].join('\n');
  const red = redact(raw);
  const back = red.restore(red.text);
  assert.equal(back.unresolved, 0);
  assert.equal(back.text, raw);
  // Type annotations are code, not secrets: they must reach the model intact.
  assert.match(red.text, /pub token: String,/);
  assert.match(red.text, /pub secret: &str,/);
  assert.ok(!red.text.includes('CLIENT-SECRET-TOKEN-XYZ'));
});

test('write-back restores masked secrets and refuses unknown placeholders', async () => {
  const root = makeTempProject({ 'a.ts': `const clientSecretValue = "${SECRET}";\nexport const x = 1;\n` });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const submitted: any[] = [];
    const queue = {
      submit: async (input: any) => {
        submitted.push(input);
        return { request: { id: 'apr_1', contentHash: 'h' }, decision: Promise.resolve({ status: 'rejected', message: 'test' }) };
      },
    };
    const raw = `const clientSecretValue = "${SECRET}";\nexport const x = 1;\n`;
    const red = redact(raw);
    const ctx: any = {
      root,
      auditId: 'aud_t',
      agentId: 'fixer_x',
      role: 'fixer',
      logger,
      commandTimeoutMs: 1000,
      queue,
      restore: red.restore,
    };

    // the fixer rewrote the masked copy: the placeholder goes back to the real secret
    const ok = await executeTool(
      'request_write_file',
      { path: 'a.ts', newContent: red.text.replace('export const x = 1;', 'export const x = 2;') },
      ctx,
    );
    assert.match(ok, /REJECTED/);
    assert.equal(submitted.length, 1);
    assert.ok(submitted[0].payload.newContent.includes(SECRET), 'secret restored on write-back');
    assert.match(submitted[0].payload.newContent, /export const x = 2;/);

    // a placeholder with no matching secret never reaches the queue
    const bad = await executeTool(
      'request_write_file',
      { path: 'a.ts', newContent: 'const a = "[REDACTED:secret]";\nconst b = "[REDACTED:secret]";\n' },
      ctx,
    );
    assert.match(bad, /placeholder/);
    assert.equal(submitted.length, 1);
  } finally {
    cleanup(root);
  }
});

test('patch restores placeholders from the replaced lines only', async () => {
  const root = makeTempProject({
    'a.ts': `const clientSecretValue = "${SECRET}";\nconst other = 1;\nconst tail = 2;\n`,
  });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const submitted: any[] = [];
    const raw = `const clientSecretValue = "${SECRET}";\nconst other = 1;\nconst tail = 2;\n`;
    const red = redact(raw);
    const ctx: any = {
      root,
      auditId: 'aud_t',
      agentId: 'fixer_x',
      role: 'fixer',
      logger,
      commandTimeoutMs: 1000,
      restore: red.restore,
      queue: {
        submit: async (input: any) => {
          submitted.push(input);
          return { request: { id: 'apr_1', contentHash: 'h' }, decision: Promise.resolve({ status: 'rejected', message: 'test' }) };
        },
      },
    };

    // line 1 keeps its placeholder while line 2 changes
    const out = await executeTool(
      'request_patch_file',
      {
        path: 'a.ts',
        startLine: 1,
        endLine: 2,
        replacement: `const clientSecretValue = "${(red.text.match(/\[REDACTED:[a-z-]+\]/) ?? [''])[0]}";\nconst other = 42;`,
      },
      ctx,
    );
    assert.match(out, /REJECTED/);
    assert.equal(submitted.length, 1);
    assert.equal(
      submitted[0].payload.newContent,
      `const clientSecretValue = "${SECRET}";\nconst other = 42;\nconst tail = 2;\n`,
    );
  } finally {
    cleanup(root);
  }
});
