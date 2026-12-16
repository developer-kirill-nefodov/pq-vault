import { readFileSync } from 'node:fs';
import { fromBase64Url } from '@pq-vault/crypto';
import { z } from 'zod';

const envSchema = z.object({
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  MONGO_URL: z.url(),
  REDIS_URL: z.url(),
  MASTER_KEY: z.string().optional(),
  MASTER_KEY_FILE: z.string().optional(),
  TLS_CERT_FILE: z.string().optional(),
  TLS_KEY_FILE: z.string().optional(),
  ADMIN_EMAILS: z.string().default(''),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

export interface Config {
  host: string;
  port: number;
  mongoUrl: string;
  redisUrl: string;
  masterKey: Uint8Array;
  tls: { certFile: string; keyFile: string } | undefined;
  adminEmails: ReadonlySet<string>;
  logLevel: string;
}

function readMasterKey(env: z.infer<typeof envSchema>): Uint8Array {
  const encoded = env.MASTER_KEY_FILE
    ? readFileSync(env.MASTER_KEY_FILE, 'utf8').trim()
    : env.MASTER_KEY;
  if (!encoded) throw new Error('MASTER_KEY or MASTER_KEY_FILE is required');
  const key = fromBase64Url(encoded);
  if (key.length !== 32) throw new Error('MASTER_KEY must be 32 bytes, base64url encoded');
  return key;
}

export function loadConfig(source: NodeJS.ProcessEnv = process.env): Config {
  const env = envSchema.parse(source);
  if (Boolean(env.TLS_CERT_FILE) !== Boolean(env.TLS_KEY_FILE)) {
    throw new Error('TLS_CERT_FILE and TLS_KEY_FILE must be set together');
  }
  return {
    host: env.HOST,
    port: env.PORT,
    mongoUrl: env.MONGO_URL,
    redisUrl: env.REDIS_URL,
    masterKey: readMasterKey(env),
    tls:
      env.TLS_CERT_FILE && env.TLS_KEY_FILE
        ? { certFile: env.TLS_CERT_FILE, keyFile: env.TLS_KEY_FILE }
        : undefined,
    adminEmails: new Set(
      env.ADMIN_EMAILS.split(',')
        .map((email) => email.trim().toLowerCase())
        .filter(Boolean),
    ),
    logLevel: env.LOG_LEVEL,
  };
}
