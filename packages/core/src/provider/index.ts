import type { Provider, ProviderConfig } from '../types.ts';
import { createOpenAICompatProvider } from './openai-compat.ts';
import { createAnthropicProvider } from './anthropic.ts';
import { FakeProvider } from './fake.ts';

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_NAME = /^[A-Za-z0-9-]+$/;

/** Reject config values that could smuggle a URL, env name or header. */
function validateConfig(name: string, cfg: ProviderConfig): void {
  if (cfg.baseUrl !== undefined) {
    let url: URL;
    try {
      url = new URL(cfg.baseUrl);
    } catch {
      throw new Error(`provider ${name}: invalid baseUrl`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(`provider ${name}: baseUrl must be http(s)`);
    }
  }
  if (cfg.apiKeyEnv !== undefined && !ENV_NAME.test(cfg.apiKeyEnv)) {
    throw new Error(`provider ${name}: invalid apiKeyEnv name`);
  }
  if (cfg.apiKey !== undefined && /[\r\n]/.test(cfg.apiKey)) {
    throw new Error(`provider ${name}: apiKey contains a newline`);
  }
  if (cfg.defaultHeaders) {
    for (const [k, v] of Object.entries(cfg.defaultHeaders)) {
      if (!HEADER_NAME.test(k)) throw new Error(`provider ${name}: invalid header name: ${k}`);
      if (typeof v !== 'string' || /[\r\n]/.test(v)) {
        throw new Error(`provider ${name}: invalid header value for ${k}`);
      }
    }
  }
}

export function createProvider(name: string, cfg: ProviderConfig): Provider {
  if (cfg.type === 'fake') return new FakeProvider(name, cfg.script, cfg.fakeOptions);
  if (cfg.type === 'openai-compat') {
    validateConfig(name, cfg);
    return createOpenAICompatProvider(name, cfg);
  }
  if (cfg.type === 'anthropic') {
    validateConfig(name, cfg);
    return createAnthropicProvider(name, cfg);
  }
  throw new Error(`unknown provider type: ${(cfg as { type?: string }).type}`);
}

export { FakeProvider };
export { RateLimitError, ProviderError, BudgetExhaustedError } from './provider.ts';
