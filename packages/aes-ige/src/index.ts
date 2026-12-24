// AES (FIPS 197) in IGE mode, which WebCrypto does not have.
//
// The rounds are written into the chain: no call and no allocation per block,
// which is where a cipher that is used block by block spends much of its time.
// Words are little-endian, so that a block is four plain loads.

if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) throw new Error('aes-ige needs a little-endian machine');

/** The round tables of FIPS 197 for bytes 0 to 3 of a column, one after the other. */
const ENCRYPT = new Int32Array(1024);
const DECRYPT = new Int32Array(1024);
const BOX = new Uint8Array(256);
const INVERSE_BOX = new Uint8Array(256);

{
  // Powers of 3, which reach every element of GF(2^8) but 0.
  const power = new Uint8Array(510);
  const log = new Uint8Array(256);
  for (let exponent = 0, value = 1; exponent < 255; exponent += 1) {
    power[exponent] = power[exponent + 255] = value;
    log[value] = exponent;
    value ^= (value << 1) ^ (value & 0x80 ? 0x11b : 0);
  }
  const times = (value: number, factor: number) => (value ? power[log[value]! + log[factor]!]! : 0);

  for (let value = 0; value < 256; value += 1) {
    const spread = (value ? power[255 - log[value]!]! : 0) * 0x101;
    const box = (spread ^ (spread >>> 7) ^ (spread >>> 6) ^ (spread >>> 5) ^ (spread >>> 4) ^ 0x63) & 0xff;
    BOX[value] = box;
    INVERSE_BOX[box] = value;
    let forward = times(box, 2) | (box << 8) | (box << 16) | (times(box, 3) << 24);
    let backward = times(value, 14) | (times(value, 9) << 8) | (times(value, 13) << 16) | (times(value, 11) << 24);
    for (let row = 0; row < 1024; row += 256) {
      ENCRYPT[row + value] = forward;
      DECRYPT[row + box] = backward;
      forward = (forward << 8) | (forward >>> 24);
      backward = (backward << 8) | (backward >>> 24);
    }
  }
}

/** Blocks done per call of a loop below. An engine makes a function that is called often fast sooner than one long loop. */
const RUN = 16;

type Words = Int32Array<ArrayBuffer>;

function substitute(word: number): number {
  return BOX[word & 0xff]! | (BOX[(word >>> 8) & 0xff]! << 8) | (BOX[(word >>> 16) & 0xff]! << 16) | (BOX[word >>> 24]! << 24);
}

function encryptionKeys(key: Words): Words {
  const length = key.length;
  if (length !== 4 && length !== 6 && length !== 8) throw new Error('An AES key is 16, 24 or 32 bytes');
  const keys = new Int32Array(4 * (length + 7));
  keys.set(key);
  for (let index = length, round = 1; index < keys.length; index += 1) {
    let word = keys[index - 1]!;
    if (index % length === 0) {
      word = substitute((word >>> 8) | (word << 24)) ^ round;
      round = (round << 1) ^ (round & 0x80 ? 0x11b : 0);
    } else if (length === 8 && index % 8 === 4) {
      word = substitute(word);
    }
    keys[index] = keys[index - length]! ^ word;
  }
  return keys;
}

/** The same keys from last to first, the inner ones through InvMixColumns. */
function decryptionKeys(key: Words): Words {
  const forward = encryptionKeys(key);
  const last = forward.length - 4;
  return forward.map((_, index) => {
    const word = forward[last - (index & ~3) + (index & 3)]!;
    if (index < 4 || index >= last) return word;
    return DECRYPT[BOX[word & 0xff]!]!
      ^ DECRYPT[256 + BOX[(word >>> 8) & 0xff]!]!
      ^ DECRYPT[512 + BOX[(word >>> 16) & 0xff]!]!
      ^ DECRYPT[768 + BOX[word >>> 24]!]!;
  });
}

/** Encrypt `text[from..to]` in place. `chain` holds the ciphertext before it, then the plaintext before it. */
function encryptRun(text: Words, chain: Words, keys: Words, from: number, to: number): void {
  const table = ENCRYPT;
  const box = BOX;
  const last = keys.length - 4;
  let out0 = chain[0]!, out1 = chain[1]!, out2 = chain[2]!, out3 = chain[3]!;
  let in0 = chain[4]!, in1 = chain[5]!, in2 = chain[6]!, in3 = chain[7]!;
  for (let offset = from; offset < to; offset += 4) {
    const text0 = text[offset]!, text1 = text[offset + 1]!, text2 = text[offset + 2]!, text3 = text[offset + 3]!;
    let a = text0 ^ out0 ^ keys[0]!, b = text1 ^ out1 ^ keys[1]!, c = text2 ^ out2 ^ keys[2]!, d = text3 ^ out3 ^ keys[3]!;
    for (let round = 4; round < last; round += 4) {
      const e = table[a & 0xff]! ^ table[256 + ((b >>> 8) & 0xff)]! ^ table[512 + ((c >>> 16) & 0xff)]! ^ table[768 + (d >>> 24)]! ^ keys[round]!;
      const f = table[b & 0xff]! ^ table[256 + ((c >>> 8) & 0xff)]! ^ table[512 + ((d >>> 16) & 0xff)]! ^ table[768 + (a >>> 24)]! ^ keys[round + 1]!;
      const g = table[c & 0xff]! ^ table[256 + ((d >>> 8) & 0xff)]! ^ table[512 + ((a >>> 16) & 0xff)]! ^ table[768 + (b >>> 24)]! ^ keys[round + 2]!;
      d = table[d & 0xff]! ^ table[256 + ((a >>> 8) & 0xff)]! ^ table[512 + ((b >>> 16) & 0xff)]! ^ table[768 + (c >>> 24)]! ^ keys[round + 3]!;
      a = e; b = f; c = g;
    }
    out0 = (box[a & 0xff]! | (box[(b >>> 8) & 0xff]! << 8) | (box[(c >>> 16) & 0xff]! << 16) | (box[d >>> 24]! << 24)) ^ keys[last]! ^ in0;
    out1 = (box[b & 0xff]! | (box[(c >>> 8) & 0xff]! << 8) | (box[(d >>> 16) & 0xff]! << 16) | (box[a >>> 24]! << 24)) ^ keys[last + 1]! ^ in1;
    out2 = (box[c & 0xff]! | (box[(d >>> 8) & 0xff]! << 8) | (box[(a >>> 16) & 0xff]! << 16) | (box[b >>> 24]! << 24)) ^ keys[last + 2]! ^ in2;
    out3 = (box[d & 0xff]! | (box[(a >>> 8) & 0xff]! << 8) | (box[(b >>> 16) & 0xff]! << 16) | (box[c >>> 24]! << 24)) ^ keys[last + 3]! ^ in3;
    in0 = text0; in1 = text1; in2 = text2; in3 = text3;
    text[offset] = out0; text[offset + 1] = out1; text[offset + 2] = out2; text[offset + 3] = out3;
  }
  chain[0] = out0; chain[1] = out1; chain[2] = out2; chain[3] = out3;
  chain[4] = in0; chain[5] = in1; chain[6] = in2; chain[7] = in3;
}

/** Decrypt `text[from..to]` in place. `chain` holds the ciphertext before it, then the plaintext before it. */
function decryptRun(text: Words, chain: Words, keys: Words, from: number, to: number): void {
  const table = DECRYPT;
  const box = INVERSE_BOX;
  const last = keys.length - 4;
  let in0 = chain[0]!, in1 = chain[1]!, in2 = chain[2]!, in3 = chain[3]!;
  let out0 = chain[4]!, out1 = chain[5]!, out2 = chain[6]!, out3 = chain[7]!;
  for (let offset = from; offset < to; offset += 4) {
    const text0 = text[offset]!, text1 = text[offset + 1]!, text2 = text[offset + 2]!, text3 = text[offset + 3]!;
    let a = text0 ^ out0 ^ keys[0]!, b = text1 ^ out1 ^ keys[1]!, c = text2 ^ out2 ^ keys[2]!, d = text3 ^ out3 ^ keys[3]!;
    for (let round = 4; round < last; round += 4) {
      const e = table[a & 0xff]! ^ table[256 + ((d >>> 8) & 0xff)]! ^ table[512 + ((c >>> 16) & 0xff)]! ^ table[768 + (b >>> 24)]! ^ keys[round]!;
      const f = table[b & 0xff]! ^ table[256 + ((a >>> 8) & 0xff)]! ^ table[512 + ((d >>> 16) & 0xff)]! ^ table[768 + (c >>> 24)]! ^ keys[round + 1]!;
      const g = table[c & 0xff]! ^ table[256 + ((b >>> 8) & 0xff)]! ^ table[512 + ((a >>> 16) & 0xff)]! ^ table[768 + (d >>> 24)]! ^ keys[round + 2]!;
      d = table[d & 0xff]! ^ table[256 + ((c >>> 8) & 0xff)]! ^ table[512 + ((b >>> 16) & 0xff)]! ^ table[768 + (a >>> 24)]! ^ keys[round + 3]!;
      a = e; b = f; c = g;
    }
    out0 = (box[a & 0xff]! | (box[(d >>> 8) & 0xff]! << 8) | (box[(c >>> 16) & 0xff]! << 16) | (box[b >>> 24]! << 24)) ^ keys[last]! ^ in0;
    out1 = (box[b & 0xff]! | (box[(a >>> 8) & 0xff]! << 8) | (box[(d >>> 16) & 0xff]! << 16) | (box[c >>> 24]! << 24)) ^ keys[last + 1]! ^ in1;
    out2 = (box[c & 0xff]! | (box[(b >>> 8) & 0xff]! << 8) | (box[(a >>> 16) & 0xff]! << 16) | (box[d >>> 24]! << 24)) ^ keys[last + 2]! ^ in2;
    out3 = (box[d & 0xff]! | (box[(c >>> 8) & 0xff]! << 8) | (box[(b >>> 16) & 0xff]! << 16) | (box[a >>> 24]! << 24)) ^ keys[last + 3]! ^ in3;
    in0 = text0; in1 = text1; in2 = text2; in3 = text3;
    text[offset] = out0; text[offset + 1] = out1; text[offset + 2] = out2; text[offset + 3] = out3;
  }
  chain[0] = in0; chain[1] = in1; chain[2] = in2; chain[3] = in3;
  chain[4] = out0; chain[5] = out1; chain[6] = out2; chain[7] = out3;
}

/** Run a whole message, in place. `chain` is used up. */
function run(step: typeof encryptRun, text: Words, chain: Words, keys: Words): void {
  if (text.length % 4 !== 0) throw new Error('AES-IGE takes whole 16-byte blocks');
  if (chain.length !== 8) throw new Error('An AES-IGE IV is 32 bytes');
  for (let from = 0; from < text.length; from += RUN * 4) step(text, chain, keys, from, Math.min(from + RUN * 4, text.length));
}

/** A copy of `bytes` as words. */
function words(bytes: Uint8Array): Words {
  if (bytes.length % 4 !== 0) throw new Error('AES takes whole 16-byte blocks, and keys of 16, 24 or 32 bytes');
  return new Int32Array(new Uint8Array(bytes).buffer);
}

/** Encrypt whole 16-byte blocks. `iv` is 32 bytes: the ciphertext before the message, then the plaintext before it. */
export function igeEncrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array<ArrayBuffer> {
  const text = words(data);
  run(encryptRun, text, words(iv), encryptionKeys(words(key)));
  return new Uint8Array(text.buffer);
}

/** Undo `igeEncrypt`. It does not check that the message is genuine: compare `msg_key` before you use the result. */
export function igeDecrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array<ArrayBuffer> {
  const text = words(data);
  run(decryptRun, text, words(iv), decryptionKeys(words(key)));
  return new Uint8Array(text.buffer);
}

// The shape of `@cryptography/aes`, whose words are big-endian.

type Input = Uint8Array | Uint32Array;

/** The bytes of a word the other way round. */
function turn(word: number): number {
  return (word << 24) | ((word & 0xff00) << 8) | ((word >>> 8) & 0xff00) | (word >>> 24);
}

function swap(text: Words): Words {
  for (let index = 0; index < text.length; index += 1) text[index] = turn(text[index]!);
  return text;
}

function read(input: Input): Words {
  return input instanceof Uint32Array ? swap(new Int32Array(input)) : words(input);
}

function answer(text: Words, out?: Uint32Array): Uint32Array {
  const result = new Uint32Array(swap(text).buffer);
  if (!out) return result;
  out.set(result);
  return out;
}

/** `IGE` of `@cryptography/aes`. Every call starts from the IV again. */
export class IGE {
  private readonly key: Words;
  private readonly iv: Words;
  private forward?: Words;
  private backward?: Words;

  constructor(key: Input, iv: Input) {
    this.key = read(key);
    this.iv = read(iv);
  }

  encrypt(message: Input, out?: Uint32Array): Uint32Array {
    const text = read(message);
    run(encryptRun, text, this.iv.slice(), this.forward ??= encryptionKeys(this.key));
    return answer(text, out);
  }

  decrypt(message: Input, out?: Uint32Array): Uint32Array {
    const text = read(message);
    run(decryptRun, text, this.iv.slice(), this.backward ??= decryptionKeys(this.key));
    return answer(text, out);
  }
}

// Used again for every block: CTR over this class asks for one at a time.
const BLOCK = new Int32Array(4);
const ZEROS = new Int32Array(8);

/** The default export of `@cryptography/aes`: the block cipher alone, one 16-byte block at a time. */
export default class AES {
  private readonly key: Words;
  private forward?: Words;
  private backward?: Words;

  constructor(key: Input) {
    this.key = read(key);
  }

  encrypt(block: Input): Uint32Array {
    return this.one(encryptRun, block, this.forward ??= encryptionKeys(this.key));
  }

  decrypt(block: Input): Uint32Array {
    return this.one(decryptRun, block, this.backward ??= decryptionKeys(this.key));
  }

  /** One block of IGE after an IV of zeros is the cipher itself. */
  private one(step: typeof encryptRun, block: Input, keys: Words): Uint32Array {
    if (block.length !== (block instanceof Uint32Array ? 4 : 16)) throw new Error('An AES block is 16 bytes');
    const text = block instanceof Uint32Array ? BLOCK : words(block);
    if (block instanceof Uint32Array) for (let index = 0; index < 4; index += 1) text[index] = turn(block[index]!);
    step(text, ZEROS.fill(0), keys, 0, 4);
    const result = new Uint32Array(4);
    for (let index = 0; index < 4; index += 1) result[index] = turn(text[index]!);
    return result;
  }
}
