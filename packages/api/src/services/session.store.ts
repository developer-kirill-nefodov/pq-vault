import { createHash } from 'node:crypto';
import { randomBytes, toBase64Url } from '@pq-vault/crypto';
import type { Redis } from 'ioredis';

export const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export type RotateResult =
  | { status: 'ok'; userId: string; familyId: string; token: string }
  | { status: 'reused' | 'invalid' | 'expired' };

const ROTATE_SCRIPT = `
local prefix, newHash, now, ttl, oldHash = ARGV[1], ARGV[2], tonumber(ARGV[3]), tonumber(ARGV[4]), ARGV[5]
local raw = redis.call('GET', KEYS[1])
if not raw then
  local family = redis.call('GET', KEYS[2])
  if not family then return {'invalid'} end
  local familyKey = prefix .. 'rf:' .. family
  for _, hash in ipairs(redis.call('SMEMBERS', familyKey)) do
    redis.call('DEL', prefix .. 'rt:' .. hash)
  end
  redis.call('DEL', familyKey)
  return {'reused'}
end
local session = cjson.decode(raw)
local familyKey = prefix .. 'rf:' .. session.familyId
redis.call('DEL', KEYS[1])
redis.call('SREM', familyKey, oldHash)
redis.call('SET', KEYS[2], session.familyId, 'PX', ttl)
if tonumber(session.exp) <= now then return {'expired'} end
local next = cjson.encode({ userId = session.userId, familyId = session.familyId, exp = now + ttl })
redis.call('SET', KEYS[3], next, 'PX', ttl)
redis.call('SADD', familyKey, newHash)
redis.call('PEXPIRE', familyKey, ttl)
return {'ok', session.userId, session.familyId}
`;

const REVOKE_SCRIPT = `
local prefix = ARGV[1]
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local familyKey = prefix .. 'rf:' .. cjson.decode(raw).familyId
for _, hash in ipairs(redis.call('SMEMBERS', familyKey)) do
  redis.call('DEL', prefix .. 'rt:' .. hash)
end
redis.call('DEL', familyKey, KEYS[1])
return 1
`;

function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/**
 * Refresh token store. Redis keeps only sha256(token) -> {userId, familyId, exp}.
 * Rotation and reuse detection run atomically in Lua: replaying a used token revokes its family.
 */
export class SessionStore {
  private readonly redis: Redis;
  private readonly prefix: string;

  constructor(redis: Redis, prefix = 'pqv:') {
    this.redis = redis;
    this.prefix = prefix;
  }

  async issue(userId: string, now = Date.now()): Promise<string> {
    const token = toBase64Url(randomBytes(32));
    const hash = hashToken(token);
    const familyId = toBase64Url(randomBytes(16));
    const familyKey = `${this.prefix}rf:${familyId}`;
    await this.redis
      .multi()
      .set(
        this.key('rt', hash),
        JSON.stringify({ userId, familyId, exp: now + REFRESH_TTL_MS }),
        'PX',
        REFRESH_TTL_MS,
      )
      .sadd(familyKey, hash)
      .pexpire(familyKey, REFRESH_TTL_MS)
      .exec();
    return token;
  }

  async rotate(token: string, now = Date.now()): Promise<RotateResult> {
    const oldHash = hashToken(token);
    const next = toBase64Url(randomBytes(32));
    const newHash = hashToken(next);
    const [status, userId, familyId] = (await this.redis.eval(
      ROTATE_SCRIPT,
      3,
      this.key('rt', oldHash),
      this.key('ru', oldHash),
      this.key('rt', newHash),
      this.prefix,
      newHash,
      now,
      REFRESH_TTL_MS,
      oldHash,
    )) as [RotateResult['status'], string?, string?];
    if (status === 'ok' && userId && familyId) return { status, userId, familyId, token: next };
    return { status: status === 'ok' ? 'invalid' : status };
  }

  async revoke(token: string): Promise<void> {
    await this.redis.eval(REVOKE_SCRIPT, 1, this.key('rt', hashToken(token)), this.prefix);
  }

  private key(kind: 'rt' | 'ru', hash: string): string {
    return `${this.prefix}${kind}:${hash}`;
  }
}
