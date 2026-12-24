/**
 * Writes src/tl-readers.js from the reader map that `@mtcute/tl` generates.
 *
 * The functions are the same, but only those that a page of channel messages
 * needs are made when the Worker starts. The others wait in small groups,
 * found by their id, until a message holds one of them. Making all of them at
 * once is what a Worker spent most of its start on.
 *
 * bun run readers
 */
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

const GROUPS = 512;

/** Made at the start. `mt_future_salt` is here because `mt_future_salts` names it. */
const AT_START = new Set(`
  updates.channelDifference updates.channelDifferenceTooLong messages.channelMessages messages.messages
  updateNewChannelMessage updateEditChannelMessage updateDeleteChannelMessages
  message messageService messageEmpty channel peerChannel peerUser peerColor username chatPhoto chatPhotoEmpty
  messageReactions reactionCount reactionEmoji reactionCustomEmoji messageReplies messageReplyHeader messageFwdHeader
  messageMediaPhoto messageMediaDocument messageMediaWebPage webPage photo photoSize photoStrippedSize photoSizeProgressive
  document documentAttributeFilename documentAttributeVideo documentAttributeImageSize
  messageEntityBold messageEntityItalic messageEntityTextUrl messageEntityUrl messageEntityMention messageEntityHashtag
  messageEntityCode messageEntityBlockquote messageEntityCustomEmoji
  mt_future_salt
`.trim().split(/\s+/));

export async function makeReaders(): Promise<string> {
  const source = await Bun.file(require.resolve('@mtcute/tl/binary/reader.js')).text();
  const { version } = await Bun.file(require.resolve('@mtcute/tl/package.json')).json() as { version: string };
  const atStart: string[] = [];
  const groups = Array.from({ length: GROUPS }, (): string[] => []);
  for (const line of source.split('\n')) {
    const [, id, name] = /^(\d+):function\(r(?:=this)?\)\{.*?return\{_:'([^']+)'.*\}\},$/.exec(line) ?? [];
    if (id) (AT_START.delete(name!) ? atStart : groups[Number(id) % GROUPS]!).push(line);
    else if (/^\d/.test(line)) throw new Error(`@mtcute/tl has another shape now: ${line}`);
  }
  if (AT_START.size > 0 || groups.flat().length < 1000) throw new Error(`Not in @mtcute/tl: ${[...AT_START].join(', ')}`);
  return `/*! From @mtcute/tl ${version}, (c) alina sireneva, MIT. Written by scripts/make-reader.ts: do not edit. */
export const readers={
${atStart.join('\n')}
};
const m=readers;
const groups = [
${groups.map((lines) => `()=>({${lines.join('\n')}}),`).join('\n')}
];
export function loadReader(id) {
  Object.assign(m, groups[id % ${GROUPS}]());
}
`;
}

if (import.meta.main) await Bun.write(new URL('../src/tl-readers.js', import.meta.url), await makeReaders());
