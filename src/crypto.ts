import { unsafe } from '@noble/ciphers/aes.js';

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
  return new Uint8Array(await crypto.subtle.digest(algorithm, value.slice().buffer));
}

/**
 * AES in IGE mode, which WebCrypto does not have. Both directions are the same
 * chain, `out[i] = cipher(in[i] ^ out[i-1]) ^ in[i-1]`, and differ in the block
 * cipher and in which half of the IV stands for which side of block zero.
 */
function ige(value: Uint8Array, cipher: (block: Uint8Array) => void, previousOut: Uint8Array, previousIn: Uint8Array): Uint8Array {
  if (value.length % 16 !== 0) throw new Error('AES-IGE takes whole 16-byte blocks');
  const words = (bytes: Uint8Array) => new Uint32Array(bytes.slice().buffer);
  const input = words(value);
  const output = new Uint32Array(input.length);
  const block = new Uint32Array(4);
  const blockBytes = new Uint8Array(block.buffer);
  const before = words(previousIn);
  const chain = words(previousOut);
  for (let offset = 0; offset < input.length; offset += 4) {
    for (let word = 0; word < 4; word += 1) block[word] = input[offset + word] ^ chain[word];
    cipher(blockBytes);
    for (let word = 0; word < 4; word += 1) {
      chain[word] = block[word] ^ before[word];
      before[word] = input[offset + word];
      output[offset + word] = chain[word];
    }
  }
  return new Uint8Array(output.buffer);
}

export function igeEncrypt(value: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const schedule = unsafe.expandKeyLE(key);
  return ige(value, (block) => unsafe.encryptBlock(schedule, block), iv.subarray(0, 16), iv.subarray(16, 32));
}

export function igeDecrypt(value: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const schedule = unsafe.expandKeyDecLE(key);
  return ige(value, (block) => unsafe.decryptBlock(schedule, block), iv.subarray(16, 32), iv.subarray(0, 16));
}

function incrementCounter(counter: Uint8Array, blocks: number): void {
  for (let block = 0; block < blocks; block += 1) {
    for (let index = counter.length - 1; index >= 0; index -= 1) {
      counter[index] = (counter[index] + 1) & 0xff;
      if (counter[index] !== 0) break;
    }
  }
}

/** Stateful AES-CTR stream over WebCrypto, including partial-block carry. */
export class AesCtrStream {
  private leftover = new Uint8Array();

  private constructor(
    private readonly key: CryptoKey,
    private readonly counter: Uint8Array<ArrayBuffer>,
  ) {}

  static async create(key: Uint8Array, counter: Uint8Array): Promise<AesCtrStream> {
    return new AesCtrStream(
      await crypto.subtle.importKey('raw', key.slice().buffer, { name: 'AES-CTR' }, false, ['encrypt']),
      counter.slice(),
    );
  }

  async apply(value: Uint8Array): Promise<Uint8Array> {
    const result = new Uint8Array(value.length);
    let offset = 0;
    if (this.leftover.length > 0) {
      const length = Math.min(value.length, this.leftover.length);
      for (let index = 0; index < length; index += 1) {
        result[index] = value[index] ^ this.leftover[index];
      }
      this.leftover = this.leftover.subarray(length);
      offset = length;
    }
    if (offset === value.length) return result;

    const remaining = value.length - offset;
    const blocks = Math.ceil(remaining / 16);
    const stream = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: this.counter, length: 128 },
      this.key,
      new Uint8Array(blocks * 16).buffer,
    ));
    incrementCounter(this.counter, blocks);
    for (let index = 0; index < remaining; index += 1) {
      result[offset + index] = value[offset + index] ^ stream[index];
    }
    this.leftover = stream.subarray(remaining);
    return result;
  }
}

