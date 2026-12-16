import { describe, expect, it } from 'vitest';
import { hkdf, toHex } from '../src/index.ts';

describe('hkdf', () => {
  it('matches RFC 5869 test case 3', async () => {
    const okm = await hkdf({ ikm: new Uint8Array(22).fill(0x0b), info: '', length: 42 });
    expect(toHex(okm)).toBe(
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8',
    );
  });

  it('separates keys by info', async () => {
    const ikm = new Uint8Array(32).fill(7);
    const a = await hkdf({ ikm, info: 'a' });
    const b = await hkdf({ ikm, info: 'b' });
    expect(toHex(a)).not.toBe(toHex(b));
  });
});
