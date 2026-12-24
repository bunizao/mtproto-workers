import { afterEach, describe, expect, test } from 'bun:test';
import { gzipSync } from 'node:zlib';
import { __tlWriterMap } from '@mtcute/tl/binary/writer.js';
import { TlBinaryWriter } from '@mtcute/tl-runtime';
import { getChannelDifference, RpcError } from '../src/index.ts';
import { AesCtrStream, concatBytes, digest, igeDecrypt, igeEncrypt, randomBytes } from '../src/crypto.ts';
import { TlWriter, encodeMsgsAck } from '../src/tl.ts';

// The other end of the socket: it takes the obfuscation off, opens each
// message with the auth key, and answers with whatever the test hands it.

const authKey = randomBytes(256);
const session = `1${btoa(String.fromCharCode(...concatBytes(new Uint8Array([2, 0, 4, 1, 2, 3, 4, 1, 187]), authKey)))}`;

type Asked = { salt: bigint; sessionId: bigint; messageId: bigint; sequence: number; body: Uint8Array };
type Reply = { body: Uint8Array; salt?: bigint; sequence?: number };

async function keys(messageKey: Uint8Array, fromClient: boolean) {
  const x = fromClient ? 0 : 8;
  const a = await digest('SHA-256', concatBytes(messageKey, authKey.slice(x, x + 36)));
  const b = await digest('SHA-256', concatBytes(authKey.slice(x + 40, x + 76), messageKey));
  return [concatBytes(a.slice(0, 8), b.slice(8, 24), a.slice(24, 32)), concatBytes(b.slice(0, 8), a.slice(8, 24), b.slice(24, 32))] as const;
}

class Telegram extends EventTarget {
  asked: Asked[] = [];
  closed = false;
  binaryType = '';
  private work = Promise.resolve();
  private reader?: AesCtrStream;
  private writer?: AesCtrStream;

  constructor(private readonly answer: (asked: Asked, count: number) => Reply[]) { super(); }
  accept(): void {}
  close(): void { this.closed = true; }
  send(data: Uint8Array): void {
    const bytes = data.slice();
    this.work = this.work.then(() => this.take(bytes));
  }
  /** Everything sent so far has been read. */
  async settled(): Promise<void> { await this.work; }

  private async take(data: Uint8Array): Promise<void> {
    if (!this.reader || !this.writer) {
      const back = data.slice(8, 56).reverse();
      this.reader = await AesCtrStream.create(data.slice(8, 40), data.slice(40, 56));
      this.writer = await AesCtrStream.create(back.slice(0, 32), back.slice(32, 48));
      expect([...(await this.reader.apply(data)).slice(56, 60)]).toEqual([0xef, 0xef, 0xef, 0xef]);
      return;
    }
    const frame = await this.reader.apply(data);
    const packet = frame.slice(frame[0] === 0x7f ? 4 : 1);
    const [key, iv] = await keys(packet.slice(8, 24), true);
    const inner = igeDecrypt(packet.slice(24), key, iv);
    const view = new DataView(inner.buffer);
    const asked: Asked = {
      salt: view.getBigInt64(0, true),
      sessionId: view.getBigInt64(8, true),
      messageId: view.getBigInt64(16, true),
      sequence: view.getInt32(24, true),
      body: inner.slice(32, 32 + view.getInt32(28, true)),
    };
    this.asked.push(asked);
    for (const reply of this.answer(asked, this.asked.length)) await this.say(asked, reply);
  }

  private async say(asked: Asked, { body, salt = 42n, sequence = 1 }: Reply): Promise<void> {
    const header = new TlWriter().long(salt).long(asked.sessionId).long(asked.messageId + 1n).int(sequence).int(body.length).result();
    const plain = concatBytes(header, body);
    const inner = concatBytes(plain, randomBytes(12 + ((16 - ((plain.length + 12) % 16)) % 16)));
    const messageKey = (await digest('SHA-256', concatBytes(authKey.slice(96, 128), inner))).slice(8, 24);
    const [key, iv] = await keys(messageKey, false);
    const packet = concatBytes((await digest('SHA-1', authKey)).slice(-8), messageKey, igeEncrypt(inner, key, iv));
    const words = packet.length / 4;
    const prefix = words < 127 ? [words] : [0x7f, words & 0xff, (words >>> 8) & 0xff, words >>> 16];
    const frame = await this.writer!.apply(concatBytes(new Uint8Array(prefix), packet));
    // In pieces that end anywhere.
    for (let at = 0; at < frame.length; at += 1000) {
      this.dispatchEvent(new MessageEvent('message', { data: frame.slice(at, at + 1000).buffer }));
    }
  }
}

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function connect(answer: (asked: Asked, count: number) => Reply[]): Telegram {
  const telegram = new Telegram(answer);
  globalThis.fetch = (async (url: string) => {
    expect(url).toBe('https://venus.web.telegram.org/apiws');
    return { status: 101, webSocket: telegram };
  }) as unknown as typeof fetch;
  return telegram;
}

const serialize = (value: unknown) => TlBinaryWriter.serializeObject(__tlWriterMap, value as never);
const empty = (pts: number) => serialize({ _: 'updates.channelDifferenceEmpty', final: true, pts });
const result = (id: bigint, value: Uint8Array) => new TlWriter().uint(0xf35c6d01).long(id).raw(value).result();
const input = { session, channelId: '1', accessHash: '2', pts: 7, limit: 100, initialized: true, init: { apiId: 1 } };

describe('invoke', () => {
  test('asks again with the salt it is given, and acks what it was sent', async () => {
    const telegram = connect((asked, count) => {
      if (count === 1) return [{ body: new TlWriter().uint(0xedab447b).long(asked.messageId).int(asked.sequence).int(48).long(99n).result(), salt: 99n, sequence: 0 }];
      if (count > 2) return [];
      const created = new TlWriter().uint(0x9ec20908).long(asked.messageId).long(5n).long(99n).result();
      const answer = result(asked.messageId, empty(8));
      const container = new TlWriter().uint(0x73f1f8dc).int(2)
        .long(501n).int(1).int(created.length).raw(created)
        .long(505n).int(3).int(answer.length).raw(answer);
      return [{ body: container.result(), salt: 99n, sequence: 4 }];
    });

    const { diff, serverSalt, initialized } = await getChannelDifference({ ...input, serverSalt: '13' });
    await telegram.settled();

    expect(diff).toMatchObject({ kind: 'empty', pts: 8, final: true });
    expect([serverSalt, initialized, telegram.closed]).toEqual(['99', true, true]);
    const [first, second, ack] = telegram.asked;
    expect([first!.salt, second!.salt, ack!.salt]).toEqual([13n, 99n, 99n]);
    expect([first!.sequence, second!.sequence, ack!.sequence]).toEqual([1, 3, 4]);
    expect(second!.messageId).toBeGreaterThan(first!.messageId);
    expect(second!.body).toEqual(first!.body);
    expect(ack!.body).toEqual(encodeMsgsAck([501n, 505n]));
  });

  test('reads a packed answer that takes a long frame', async () => {
    const deleted = Array.from({ length: 5000 }, () => Math.floor(Math.random() * 2 ** 31));
    const page = serialize({
      _: 'updates.channelDifference', final: true, pts: 9, newMessages: [], chats: [], users: [],
      otherUpdates: [{ _: 'updateDeleteChannelMessages', channelId: 1, messages: deleted, pts: 9, ptsCount: 1 }],
    });
    const packed = new TlWriter().uint(0x3072cfa1).bytes(gzipSync(page)).result();
    connect((asked, count) => (count === 1 ? [{ body: result(asked.messageId, packed) }] : []));
    const { diff, responseBytes } = await getChannelDifference(input);
    expect(diff).toMatchObject({ kind: 'page', pts: 9, deleted });
    expect(responseBytes).toBeGreaterThan(127 * 4);
  });

  test('throws what Telegram refuses, and closes', async () => {
    const telegram = connect((asked) => [{
      body: result(asked.messageId, new TlWriter().uint(0x2144ca19).int(420).string('FLOOD_WAIT_7').result()),
    }]);
    const error = await getChannelDifference(input).catch((thrown: unknown) => thrown);
    expect(error).toBeInstanceOf(RpcError);
    expect(error).toMatchObject({ code: 420, text: 'FLOOD_WAIT_7' });
    expect(telegram.closed).toBe(true);
  });

  test('gives up when nobody accepts the salt', async () => {
    const telegram = connect((asked) => [{ body: new TlWriter().uint(0xedab447b).long(asked.messageId).int(asked.sequence).int(48).long(1n).result(), sequence: 0 }]);
    await expect(getChannelDifference(input)).rejects.toThrow('rejected the request 3 times');
    expect(telegram.asked).toHaveLength(3);
  });
});
