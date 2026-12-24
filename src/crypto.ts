export { igeDecrypt, igeEncrypt } from 'aes-ige';

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

export async function digest(algorithm: 'SHA-1' | 'SHA-256', value: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(algorithm, value as Uint8Array<ArrayBuffer>));
}

/** Add `blocks` to a big-endian 128-bit counter. */
function advance(counter: Uint8Array, blocks: number): void {
  for (let index = counter.length - 1, carry = blocks; index >= 0 && carry > 0; index -= 1) {
    carry += counter[index];
    counter[index] = carry & 0xff;
    carry = Math.floor(carry / 256);
  }
}

/** Stateful AES-CTR stream over WebCrypto. A call may start and end inside a block. */
export class AesCtrStream {
  /** How much of the block at `counter` the last call has used. */
  private used = 0;

  private constructor(
    private readonly key: CryptoKey,
    private readonly counter: Uint8Array<ArrayBuffer>,
  ) {}

  static async create(key: Uint8Array, counter: Uint8Array): Promise<AesCtrStream> {
    return new AesCtrStream(
      await crypto.subtle.importKey('raw', new Uint8Array(key), { name: 'AES-CTR' }, false, ['encrypt']),
      new Uint8Array(counter),
    );
  }

  async apply(value: Uint8Array): Promise<Uint8Array> {
    const { used } = this;
    const counter = this.counter.slice();
    // From where the block began, so that WebCrypto lines the stream up.
    const padded = new Uint8Array(used + value.length);
    padded.set(value, used);
    advance(this.counter, padded.length >>> 4);
    this.used = padded.length & 15;
    const result = await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 128 }, this.key, padded);
    return new Uint8Array(used ? result.slice(used) : result);
  }
}
