import test from 'node:test';
import assert from 'node:assert/strict';
import { isDenied, redact } from '../packages/core/src/sandbox/redact.ts';
import { startAudit } from '../packages/core/src/audit.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor } from './helpers.ts';

test('isDenied blocks .env, keys and ssh material', () => {
  assert.equal(isDenied('.env'), true);
  assert.equal(isDenied('config/.env.local'), true);
  assert.equal(isDenied('certs/server.pem'), true);
  assert.equal(isDenied('keys/id_rsa'), true);
  assert.equal(isDenied('.ssh/id_ed25519'), true);
  assert.equal(isDenied('.npmrc'), true);
  assert.equal(isDenied('src/app.ts'), false);
  assert.equal(isDenied('README.md'), false);
});

test('redact masks common secret formats', () => {
  const openai = redact('const k = "sk-abcdefghijklmnopqrstuvwx123456";');
  assert.ok(!openai.text.includes('sk-abcdefghijklmnopqrstuvwx123456'));
  assert.match(openai.text, /\[REDACTED:openai-key\]/);

  const aws = redact('aws = "AKIAIOSFODNN7EXAMPLE"');
  assert.ok(!aws.text.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.match(aws.text, /\[REDACTED:aws-key\]/);

  const gh = redact('token=ghp_abcdefghijklmnopqrstuvwxyz0123456789');
  assert.ok(!gh.text.includes('ghp_abcdefghijklmnopqrstuvwxyz0123456789'));

  const pem = redact(
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\nabcdef1234567890abcdef1234567890\n-----END RSA PRIVATE KEY-----',
  );
  assert.ok(!pem.text.includes('MIIEpAIBAAKCAQEA'));
  assert.match(pem.text, /\[REDACTED:private-key\]/);

  const pw = redact('password = "supersecret123"');
  assert.ok(!pw.text.includes('supersecret123'));
  assert.match(pw.text, /\[REDACTED:secret\]/);

  const bearer = redact('Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
  assert.ok(!bearer.text.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
});

test('audit never sends .env content or raw keys to the model', async () => {
  const root = makeTempProject({
    '.env': 'OPENAI_API_KEY=sk-envfile1234567890abcdefghijklmnop\n',
    'app.ts': 'export const apiKey = "sk-rawkey1234567890abcdefghijklmnop";\nexport function run(x: string) { return eval(x); }\n',
  });
  try {
    const script: FakeScript = {
      entries: [{ match: '[SCOUT] FILE: app.ts', turns: [{ content: '[]' }] }],
      defaultContent: '[]',
    };
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
    });
    const report = await run.done;
    assert.equal(report.state, 'completed');

    // .env is listed as ignored
    assert.ok(report.skipped.some((s) => s.file === '.env' && s.reason === 'ignored'));

    const provider = (run as any).providers.fake;
    const all = JSON.stringify(provider.requests);
    assert.ok(!all.includes('sk-envfile1234567890abcdefghijklmnop'), 'env secret leaked to model');
    assert.ok(!all.includes('sk-rawkey1234567890abcdefghijklmnop'), 'source secret leaked to model');
    assert.ok(all.includes('[REDACTED:openai-key]'));

    // log also never contains the raw secret
    const logText = readFile(root, '.nu0vo/logs/' + report.auditId + '.jsonl');
    assert.ok(!logText.includes('sk-rawkey1234567890abcdefghijklmnop'));
  } finally {
    cleanup(root);
  }
});
