import { describe, expect, test } from 'bun:test';
import { createCipheriv, createDecipheriv, randomBytes, randomInt } from 'node:crypto';
import AES, { IGE, igeDecrypt, igeEncrypt } from '../src/index.ts';

const hex = (value: string) => new Uint8Array(Buffer.from(value, 'hex'));
const words = (bytes: Uint8Array) => Uint32Array.from({ length: bytes.length / 4 }, (_, index) => Buffer.from(bytes).readUInt32BE(index * 4));

/** IGE as its definition has it, block by block over OpenSSL's AES. */
function reference(data: Uint8Array, key: Uint8Array, iv: Uint8Array, decrypt: boolean): Uint8Array<ArrayBuffer> {
  const cipher = (decrypt ? createDecipheriv : createCipheriv)(`aes-${key.length * 8}-ecb`, key, null).setAutoPadding(false);
  const result = new Uint8Array(data.length);
  let before = iv.subarray(decrypt ? 0 : 16, decrypt ? 16 : 32);
  let chain = iv.subarray(decrypt ? 16 : 0, decrypt ? 32 : 16);
  for (let at = 0; at < data.length; at += 16) {
    const block = data.subarray(at, at + 16);
    const turned = cipher.update(block.map((byte, index) => byte ^ chain[index]!));
    chain = result.subarray(at, at + 16);
    chain.set(turned.map((byte, index) => byte ^ before[index]!));
    before = block;
  }
  return result;
}

describe('igeEncrypt and igeDecrypt', () => {
  // The first vector of OpenSSL's test/igetest.c.
  test('agree with OpenSSL', () => {
    const key = hex('000102030405060708090a0b0c0d0e0f');
    const iv = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
    const sealed = hex('1a8519a6557be652e9da8e43da4ef4453cf456b4ca488aa383c79c98b34797cb');
    expect(igeEncrypt(new Uint8Array(32), key, iv)).toEqual(sealed);
    expect(igeDecrypt(sealed, key, iv)).toEqual(new Uint8Array(32));
  });

  test('agree with the definition for every key size and many lengths', () => {
    for (let round = 0; round < 300; round += 1) {
      const key = new Uint8Array(randomBytes([16, 24, 32][round % 3]!));
      const iv = new Uint8Array(randomBytes(32));
      const data = new Uint8Array(randomBytes(16 * randomInt(0, 80)));
      const sealed = igeEncrypt(data, key, iv);
      expect(sealed).toEqual(reference(data, key, iv, false));
      expect(igeDecrypt(sealed, key, iv)).toEqual(data);
      expect(igeDecrypt(data, key, iv)).toEqual(reference(data, key, iv, true));
    }
  });

  test('take a view at any offset and leave it as it was', () => {
    const shared = new Uint8Array(randomBytes(200));
    const before = shared.slice();
    const [data, key, iv] = [shared.subarray(3, 67), shared.subarray(67, 99), shared.subarray(101, 133)];
    const sealed = igeEncrypt(data, key, iv);
    expect(sealed).toEqual(igeEncrypt(data.slice(), key.slice(), iv.slice()));
    expect(igeDecrypt(sealed, key, iv)).toEqual(data.slice());
    expect(sealed.buffer.byteLength).toBe(64);
    expect(shared).toEqual(before);
  });

  test('refuse other lengths', () => {
    const [block, key, iv] = [new Uint8Array(16), new Uint8Array(32), new Uint8Array(32)];
    for (const cipher of [igeEncrypt, igeDecrypt]) {
      for (const length of [1, 4, 15, 20]) expect(() => cipher(new Uint8Array(length), key, iv)).toThrow('16-byte blocks');
      for (const length of [0, 8, 15, 20, 64]) expect(() => cipher(block, new Uint8Array(length), iv)).toThrow('16, 24 or 32 bytes');
      for (const length of [0, 16, 31, 48]) expect(() => cipher(block, key, new Uint8Array(length))).toThrow();
    }
  });
});

describe('the shape of @cryptography/aes', () => {
  // FIPS 197, appendix C.
  test.each([
    ['000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'],
    ['000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089'],
  ])('encrypts a block with the key %s', (key, sealed) => {
    const plain = hex('00112233445566778899aabbccddeeff');
    const aes = new AES(hex(key));
    expect(aes.encrypt(plain)).toEqual(words(hex(sealed)));
    expect(aes.encrypt(words(plain))).toEqual(words(hex(sealed)));
    expect(aes.decrypt(hex(sealed))).toEqual(words(plain));
    expect(() => aes.encrypt(new Uint8Array(32))).toThrow('16 bytes');
  });

  test('answers in big-endian words, and starts from the IV every time', () => {
    const [key, iv, data] = [32, 32, 160].map((length) => new Uint8Array(randomBytes(length))) as [Uint8Array, Uint8Array, Uint8Array];
    const sealed = words(igeEncrypt(data, key, iv));
    for (const ige of [new IGE(key, iv), new IGE(words(key), words(iv))]) {
      expect(ige.encrypt(data)).toEqual(sealed);
      expect(ige.encrypt(words(data))).toEqual(sealed);
      expect(ige.decrypt(sealed)).toEqual(words(data));
    }
    const out = new Uint32Array(40);
    expect(new IGE(key, iv).encrypt(data, out)).toBe(out);
    expect(out).toEqual(sealed);
  });
});
