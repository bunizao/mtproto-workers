# aes-ige

AES in IGE mode, the one that Telegram's MTProto uses and WebCrypto does not have. Plain JavaScript, no dependencies, MIT.

```sh
npm install aes-ige
```

```ts
import { igeDecrypt, igeEncrypt } from 'aes-ige';

const sealed = igeEncrypt(data, key, iv); // Uint8Array in, Uint8Array out
const opened = igeDecrypt(sealed, key, iv);
```

`data` is whole 16-byte blocks, `key` is 16, 24 or 32 bytes, `iv` is 32 bytes. Anything else throws. What you pass in is left as it was.

## In place of `@cryptography/aes`

gramJS encrypts with [`@cryptography/aes`](https://www.npmjs.com/package/@cryptography/aes), which is GPL-3.0-or-later. This package has the same `IGE` class and the same default export, so it can take its place without a change to gramJS:

```json
{
  "overrides": {
    "@cryptography/aes": "npm:aes-ige@^0.1.0"
  }
}
```

Put it in the `package.json` of your app. pnpm reads it under `pnpm.overrides`, Yarn calls it `resolutions`.

Two things differ. A message, key or IV of the wrong length throws, where the other library returns something. And there is no `CTR` class: WebCrypto has AES-CTR.

## Speed

Milliseconds to decrypt one message with a 256-bit key, once warm. One machine, so compare the columns and not the numbers with yours.

| | `@cryptography/aes` | `@noble/ciphers` | `aes-ige` |
|---|---|---|---|
| workerd (Cloudflare Workers), 3 kB | 0.050 | 0.044 | **0.023** |
| workerd, 48 kB | 0.72 | 0.64 | **0.34** |
| Node 22, 4 kB | 0.059 | 0.066 | **0.038** |
| Node 22, 64 kB | 0.88 | 1.04 | **0.54** |
| Bun 1.4, 4 kB | 0.053 | 0.057 | **0.024** |
| Bun 1.4, 64 kB | 0.86 | 0.87 | **0.34** |

`@noble/ciphers` has no IGE; its block cipher was put in an IGE loop for this. A single block through the default export takes about as long as in `@cryptography/aes`.

## Safety

- **Not audited by a third party.** The answers agree with the test vectors of FIPS 197 and OpenSSL, and with OpenSSL's AES on random messages of many lengths. See `test/`.
- **It uses lookup tables**, as `@cryptography/aes` does, so its timing can depend on the key and the data. Someone who runs code on the same processor may be able to measure that. `@noble/ciphers` uses tables too; WebCrypto does not have this problem, but has no IGE.
- **IGE does not tell you whether a message is genuine.** MTProto has `msg_key` for that: compute it from what you decrypted, and compare, before you use anything.
- **For MTProto only.** For anything of your own, use AES-GCM from WebCrypto.

It needs a little-endian machine, which is what browsers, Workers and nearly all servers run on. On another it throws when it is loaded.

## License

MIT
