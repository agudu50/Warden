/**
 * warden.config.json: discovery, defaults and strict validation.
 *
 * Unknown keys are errors, so a typo like "failon" fails loudly instead of
 * silently weakening the gate.
 */
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { isSeverity } from './finding.js';
import { NETWORKS } from './onchain.js';
import { parsePubkey } from './solana.js';

export const CONFIG_FILE = 'warden.config.json';
export const IGNORE_FILE = '.wardenignore';

/**
 * AI providers Warden will support. Only Anthropic has a default model; for
 * the others the model must be named explicitly in the config.
 */
export const AI_PROVIDERS = Object.freeze({
  anthropic: { defaultModel: 'claude-opus-5-5', apiKeyEnv: 'ANTHROPIC_API_KEY' },
  gemini: { defaultModel: null, apiKeyEnv: 'GEMINI_API_KEY' },
  openrouter: { defaultModel: null, apiKeyEnv: 'OPENROUTER_API_KEY' },
});

export const DEFAULT_CONFIG = Object.freeze({
  failOn: 'high',
  online: false,
  network: 'mainnet',
  rpc: null,
  programs: [],
  ignore: { rules: [], paths: [] },
  reports: { enabled: true, dir: '.warden/reports', keep: 100 },
  attest: { programId: null },
  database: { enabled: false, urlEnv: 'DATABASE_URL', migrateUrlEnv: 'DATABASE_URL_UNPOOLED' },
  ai: {
    enabled: false, mode: 'explain', provider: 'anthropic', model: 'claude-opus-5-5', apiKeyEnv: 'ANTHROPIC_API_KEY',
    effort: 'high', minSeverity: 'medium', maxFindings: 25,
  },
});

const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'];
/** explain: function-by-function attack-surface map of each program; triage: verdict per static finding. */
export const AI_MODES = Object.freeze(['explain', 'triage']);

export class ConfigError extends Error {}

const RULE_ID = /^[A-Z]{3}\d{3}$/;

/** Walk up from `startDir` looking for `name`; returns the absolute path or null. */
export function findUp(startDir, name) {
  let dir = path.resolve(startDir);
  for (;;) {
    const candidate = path.join(dir, name);
    if (existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

function fail(file, msg) {
  throw new ConfigError(`${file}: ${msg}`);
}

function checkKeys(file, obj, allowed, where) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) fail(file, `unknown key "${where}${k}" (allowed: ${allowed.join(', ')})`);
  }
}

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStringArray = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim() !== '');

/**
 * Validate a parsed config object and merge it over the defaults.
 * @param {unknown} raw
 * @param {string} file  for error messages
 */
export function validateConfig(raw, file = CONFIG_FILE) {
  if (!isPlainObject(raw)) fail(file, 'must contain a JSON object');
  checkKeys(file, raw, ['$schema', 'failOn', 'online', 'network', 'rpc', 'programs', 'ignore', 'reports', 'attest', 'database', 'ai'], '');
  const cfg = structuredClone(DEFAULT_CONFIG);

  if (raw.failOn !== undefined) {
    if (raw.failOn !== 'none' && !isSeverity(raw.failOn)) fail(file, `"failOn" must be critical, high, medium, low, info or none (got ${JSON.stringify(raw.failOn)})`);
    cfg.failOn = raw.failOn;
  }
  if (raw.online !== undefined) {
    if (typeof raw.online !== 'boolean') fail(file, '"online" must be true or false');
    cfg.online = raw.online;
  }
  if (raw.network !== undefined) {
    if (!Object.hasOwn(NETWORKS, raw.network)) fail(file, `"network" must be one of ${Object.keys(NETWORKS).join(', ')}`);
    cfg.network = raw.network;
  }
  if (raw.rpc !== undefined && raw.rpc !== null) {
    try {
      new URL(raw.rpc);
    } catch {
      fail(file, '"rpc" must be a URL or null');
    }
    cfg.rpc = raw.rpc;
  }
  if (raw.programs !== undefined) {
    if (!isStringArray(raw.programs)) fail(file, '"programs" must be an array of program addresses');
    for (const p of raw.programs) if (!parsePubkey(p)) fail(file, `"programs" contains an invalid address: ${p}`);
    cfg.programs = raw.programs;
  }
  if (raw.ignore !== undefined) {
    if (!isPlainObject(raw.ignore)) fail(file, '"ignore" must be an object');
    checkKeys(file, raw.ignore, ['rules', 'paths'], 'ignore.');
    if (raw.ignore.rules !== undefined) {
      if (!isStringArray(raw.ignore.rules) || !raw.ignore.rules.every((r) => RULE_ID.test(r))) {
        fail(file, '"ignore.rules" must be an array of rule IDs such as "SOL018"');
      }
      cfg.ignore.rules = raw.ignore.rules;
    }
    if (raw.ignore.paths !== undefined) {
      if (!isStringArray(raw.ignore.paths)) fail(file, '"ignore.paths" must be an array of glob patterns');
      cfg.ignore.paths = raw.ignore.paths;
    }
  }
  if (raw.reports !== undefined) {
    if (!isPlainObject(raw.reports)) fail(file, '"reports" must be an object');
    checkKeys(file, raw.reports, ['enabled', 'dir', 'keep'], 'reports.');
    if (raw.reports.enabled !== undefined) {
      if (typeof raw.reports.enabled !== 'boolean') fail(file, '"reports.enabled" must be true or false');
      cfg.reports.enabled = raw.reports.enabled;
    }
    if (raw.reports.dir !== undefined) {
      if (typeof raw.reports.dir !== 'string' || !raw.reports.dir.trim() || path.isAbsolute(raw.reports.dir)) {
        fail(file, '"reports.dir" must be a relative directory path');
      }
      cfg.reports.dir = raw.reports.dir;
    }
    if (raw.reports.keep !== undefined) {
      if (!Number.isInteger(raw.reports.keep) || raw.reports.keep < 1) fail(file, '"reports.keep" must be a positive integer');
      cfg.reports.keep = raw.reports.keep;
    }
  }
  if (raw.attest !== undefined) {
    if (!isPlainObject(raw.attest)) fail(file, '"attest" must be an object');
    checkKeys(file, raw.attest, ['programId'], 'attest.');
    if (raw.attest.programId !== undefined && raw.attest.programId !== null && !parsePubkey(raw.attest.programId)) {
      fail(file, '"attest.programId" must be a program address');
    }
    cfg.attest = { programId: raw.attest.programId ?? null };
  }
  if (raw.database !== undefined) {
    if (!isPlainObject(raw.database)) fail(file, '"database" must be an object');
    checkKeys(file, raw.database, ['enabled', 'urlEnv', 'migrateUrlEnv'], 'database.');
    if (raw.database.enabled !== undefined && typeof raw.database.enabled !== 'boolean') fail(file, '"database.enabled" must be true or false');
    for (const k of ['urlEnv', 'migrateUrlEnv']) {
      if (raw.database[k] !== undefined && (typeof raw.database[k] !== 'string' || !/^[A-Z_][A-Z0-9_]*$/.test(raw.database[k]))) {
        fail(file, `"database.${k}" must be an environment variable name (the URL itself never goes in the config)`);
      }
    }
    cfg.database = { ...DEFAULT_CONFIG.database, ...raw.database };
  }
  if (raw.ai !== undefined) {
    if (!isPlainObject(raw.ai)) fail(file, '"ai" must be an object');
    checkKeys(file, raw.ai, ['enabled', 'mode', 'provider', 'model', 'apiKeyEnv', 'effort', 'minSeverity', 'maxFindings'], 'ai.');
    const provider = raw.ai.provider ?? 'anthropic';
    if (!Object.hasOwn(AI_PROVIDERS, provider)) fail(file, `"ai.provider" must be one of ${Object.keys(AI_PROVIDERS).join(', ')}`);
    const info = AI_PROVIDERS[provider];
    if (raw.ai.enabled !== undefined && typeof raw.ai.enabled !== 'boolean') fail(file, '"ai.enabled" must be true or false');
    if (raw.ai.mode !== undefined && !AI_MODES.includes(raw.ai.mode)) fail(file, `"ai.mode" must be one of ${AI_MODES.join(', ')}`);
    if (raw.ai.model !== undefined && (typeof raw.ai.model !== 'string' || !raw.ai.model.trim())) fail(file, '"ai.model" must be a model ID string');
    if (raw.ai.apiKeyEnv !== undefined && (typeof raw.ai.apiKeyEnv !== 'string' || !/^[A-Z_][A-Z0-9_]*$/.test(raw.ai.apiKeyEnv))) {
      fail(file, '"ai.apiKeyEnv" must be an environment variable name (the key itself never goes in the config)');
    }
    const model = raw.ai.model ?? info.defaultModel;
    const enabled = raw.ai.enabled ?? false;
    if (enabled && !model) fail(file, `"ai.model" is required for provider "${provider}"`);
    if (raw.ai.effort !== undefined && !EFFORTS.includes(raw.ai.effort)) fail(file, `"ai.effort" must be one of ${EFFORTS.join(', ')} (Anthropic only)`);
    if (raw.ai.minSeverity !== undefined && !isSeverity(raw.ai.minSeverity)) fail(file, '"ai.minSeverity" must be a severity');
    if (raw.ai.maxFindings !== undefined && (!Number.isInteger(raw.ai.maxFindings) || raw.ai.maxFindings < 1 || raw.ai.maxFindings > 500)) {
      fail(file, '"ai.maxFindings" must be an integer from 1 to 500');
    }
    cfg.ai = {
      enabled, mode: raw.ai.mode ?? DEFAULT_CONFIG.ai.mode, provider, model, apiKeyEnv: raw.ai.apiKeyEnv ?? info.apiKeyEnv,
      effort: raw.ai.effort ?? DEFAULT_CONFIG.ai.effort,
      minSeverity: raw.ai.minSeverity ?? DEFAULT_CONFIG.ai.minSeverity,
      maxFindings: raw.ai.maxFindings ?? DEFAULT_CONFIG.ai.maxFindings,
    };
  }
  return cfg;
}

/**
 * Find and load the config. An explicit `configPath` must exist; otherwise
 * the nearest warden.config.json at or above `startDir` is used, if any.
 * @returns {Promise<{path: string|null, dir: string, config: typeof DEFAULT_CONFIG}>}
 */
export async function loadConfig({ startDir = '.', configPath } = {}) {
  const file = configPath ? path.resolve(configPath) : findUp(startDir, CONFIG_FILE);
  if (!file) return { path: null, dir: path.resolve(startDir), config: structuredClone(DEFAULT_CONFIG) };
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (err) {
    throw new ConfigError(`cannot read config ${file}: ${err.code ?? err.message}`);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (err) {
    throw new ConfigError(`${file}: invalid JSON (${err.message})`);
  }
  return { path: file, dir: path.dirname(file), config: validateConfig(raw, file) };
}
