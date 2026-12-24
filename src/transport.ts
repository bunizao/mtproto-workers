import { AesCtrStream, concatBytes, randomBytes } from './crypto.ts';

type PacketWaiter = {
  resolve: (packet: Uint8Array) => void;
  reject: (error: Error) => void;
  timeout: ReturnType<typeof setTimeout>;
};

// Made when it is needed: an error at the top of the file makes V8 read the whole bundle again to say where it was.
const closedError = () => new Error('Telegram WebSocket closed');
const ABRIDGED_TAG = new Uint8Array([0xef, 0xef, 0xef, 0xef]);

function isForbiddenHeader(value: Uint8Array): boolean {
  const first = new DataView(value.buffer, value.byteOffset, value.byteLength).getUint32(0, false);
  return value[0] === 0xef
    || first === 0x44414548
    || first === 0x54534f50
    || first === 0x20544547
    || first === 0xeeeeeeee
    || value.subarray(4, 8).every((byte) => byte === 0);
}

/** One obfuscated abridged MTProto stream over a Workers outbound WebSocket. */
export class WorkerWebSocketTransport {
  private socket?: WebSocket;
  private encryptor?: AesCtrStream;
  private decryptor?: AesCtrStream;
  /** Received and not yet handed out, in pieces, with how much there is and how much the next packet needs. */
  private pieces: Uint8Array[] = [];
  private received = 0;
  private needed = 1;
  private packets: Uint8Array[] = [];
  private waiters: PacketWaiter[] = [];
  private processing = Promise.resolve();
  private closed = true;

  async connect(host: string, timeoutMs = 15_000): Promise<void> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(new Error('Telegram did not answer in time')), Math.max(timeoutMs, 0));
    const response = await fetch(`https://${host}/apiws`, {
      signal: controller.signal,
      headers: {
        Upgrade: 'websocket',
        'Sec-WebSocket-Protocol': 'binary',
      },
    }).finally(() => clearTimeout(timeout));
    const socket = (response as Response & { webSocket?: WebSocket }).webSocket;
    if (!socket) throw new Error(`Telegram WebSocket upgrade failed with ${response.status}`);

    let header = randomBytes(64);
    while (isForbiddenHeader(header)) header = randomBytes(64);
    const reversed = header.slice(8, 56).reverse();
    this.encryptor = await AesCtrStream.create(header.slice(8, 40), header.slice(40, 56));
    this.decryptor = await AesCtrStream.create(reversed.slice(0, 32), reversed.slice(32, 48));
    header.set(ABRIDGED_TAG, 56);
    const encryptedHeader = await this.encryptor.apply(header);
    header.set(encryptedHeader.slice(56, 64), 56);

    this.socket = socket;
    this.closed = false;
    socket.binaryType = 'arraybuffer';
    socket.addEventListener('message', (event: MessageEvent) => {
      if (typeof event.data === 'string') {
        this.fail(new Error('Telegram WebSocket returned text data'));
        return;
      }
      const data = new Uint8Array(event.data as ArrayBuffer);
      this.processing = this.processing
        .then(() => this.receive(data))
        .catch((error) => this.fail(error instanceof Error ? error : new Error(String(error))));
    });
    // In line behind what came before it, which is still being decrypted.
    socket.addEventListener('close', () => { this.processing = this.processing.then(() => this.fail()); });
    socket.addEventListener('error', () => this.fail(new Error('Telegram WebSocket failed')));
    (socket as WebSocket & { accept(): void }).accept();
    socket.send(header);
  }

  async send(packet: Uint8Array): Promise<void> {
    if (this.closed || !this.socket || !this.encryptor) throw closedError();
    const words = packet.length / 4;
    const prefix = words < 127
      ? new Uint8Array([words])
      : new Uint8Array([0x7f, words & 0xff, (words >>> 8) & 0xff, (words >>> 16) & 0xff]);
    this.socket.send(await this.encryptor.apply(concatBytes(prefix, packet)));
  }

  receivePacket(timeoutMs = 15_000): Promise<Uint8Array> {
    const packet = this.packets.shift();
    if (packet) return Promise.resolve(packet);
    if (this.closed) return Promise.reject(closedError());
    return new Promise((resolve, reject) => {
      const waiter: PacketWaiter = {
        resolve,
        reject,
        timeout: setTimeout(() => {
          this.waiters = this.waiters.filter((candidate) => candidate !== waiter);
          reject(new Error('Telegram response timed out'));
        }, Math.max(timeoutMs, 0)),
      };
      this.waiters.push(waiter);
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.socket?.close(1000, 'tick complete');
    this.fail();
  }

  private async receive(encrypted: Uint8Array): Promise<void> {
    if (!this.decryptor) throw new Error('Telegram decryptor is not initialized');
    this.pieces.push(await this.decryptor.apply(encrypted));
    this.received += encrypted.length;
    // Joined once there is a whole packet: joining every piece costs the square of their number.
    if (this.received < this.needed) return;
    let buffered = this.pieces.length === 1 ? this.pieces[0] : concatBytes(...this.pieces);
    for (;;) {
      const first = buffered[0];
      const prefixLength = first === 0x7f ? 4 : 1;
      this.needed = prefixLength;
      if (buffered.length < this.needed) break;
      const words = first === 0x7f
        ? buffered[1] | (buffered[2] << 8) | (buffered[3] << 16)
        : first;
      if (words === 0 || first > 0x7f) throw new Error('Telegram returned an invalid abridged frame');
      this.needed = prefixLength + words * 4;
      if (buffered.length < this.needed) break;
      this.deliver(buffered.subarray(prefixLength, this.needed));
      buffered = buffered.subarray(this.needed);
    }
    this.pieces = buffered.length > 0 ? [buffered] : [];
    this.received = buffered.length;
  }

  private deliver(packet: Uint8Array): void {
    const waiter = this.waiters.shift();
    if (!waiter) {
      this.packets.push(packet);
      return;
    }
    clearTimeout(waiter.timeout);
    waiter.resolve(packet);
  }

  private fail(error?: Error): void {
    this.closed = true;
    for (const waiter of this.waiters.splice(0)) {
      clearTimeout(waiter.timeout);
      waiter.reject(error ?? closedError());
    }
  }
}
