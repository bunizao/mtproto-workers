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

type Block = { s0: number; s1: number; s2: number; s3: number };
type BlockCipher = (schedule: Uint32Array, s0: number, s1: number, s2: number, s3: number) => Block;

function wordsOf(bytes: Uint8Array): Uint32Array {
  return new Uint32Array(bytes.slice().buffer);
}

/**
 * AES in IGE mode, which WebCrypto does not have. Both directions are the same
 * chain, `out[i] = cipher(in[i] ^ out[i-1]) ^ in[i-1]`, and differ in the block
 * cipher and in which half of the IV stands for which side of block zero.
 * The chain is held in locals: this loop is most of the CPU a call takes.
 */
function ige(value: Uint8Array, cipher: BlockCipher, schedule: Uint32Array, previousOut: Uint8Array, previousIn: Uint8Array): Uint8Array {
  if (value.length % 16 !== 0) throw new Error('AES-IGE takes whole 16-byte blocks');
  const input = wordsOf(value);
  const output = new Uint32Array(input.length);
  let [out0, out1, out2, out3] = wordsOf(previousOut);
  let [in0, in1, in2, in3] = wordsOf(previousIn);
  for (let offset = 0; offset < input.length; offset += 4) {
    const next0 = input[offset];
    const next1 = input[offset + 1];
    const next2 = input[offset + 2];
    const next3 = input[offset + 3];
    const block = cipher(schedule, next0 ^ out0, next1 ^ out1, next2 ^ out2, next3 ^ out3);
    output[offset] = out0 = block.s0 ^ in0;
    output[offset + 1] = out1 = block.s1 ^ in1;
    output[offset + 2] = out2 = block.s2 ^ in2;
    output[offset + 3] = out3 = block.s3 ^ in3;
    in0 = next0;
    in1 = next1;
    in2 = next2;
    in3 = next3;
  }
  return new Uint8Array(output.buffer);
}

export function igeEncrypt(value: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  return ige(value, unsafe.encrypt, unsafe.expandKeyLE(key), iv.subarray(0, 16), iv.subarray(16, 32));
}

export function igeDecrypt(value: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  return ige(value, unsafe.decrypt, unsafe.expandKeyDecLE(key), iv.subarray(16, 32), iv.subarray(0, 16));
}

function incrementCounter(counter: Uint8Array, blocks: number): void {
  for (let block = 0; block < blocks; block += 1) {
    for (let index = counter.length - 1; index >= 0; index -= 1) {
      counter[index] = (counter[index] + 1) & 0xff;
      if (counter[index] !== 0) break;
    }
  }
}

/** Stateful AES-CTR stream over WebCrypto. A call may start and end inside a block. */
export class AesCtrStream {
  /** Bytes of the current counter block already used. */
  private used = 0;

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
    const used = this.used;
    const counter = this.counter.slice();
    const end = used + value.length;
    incrementCounter(this.counter, Math.floor(end / 16));
    this.used = end % 16;

    // Pad to where the block began, so WebCrypto does the XOR as well.
    const padded = new Uint8Array(end);
    padded.set(value, used);
    const result = await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 128 }, this.key, padded);
    return new Uint8Array(result.slice(used));
  }
}
