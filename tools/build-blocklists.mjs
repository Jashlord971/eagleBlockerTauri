import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourcesFile = path.join(root, 'tools', 'blocklist-sources.json');
const outDir = path.join(root, 'src-tauri', 'blocklists');
const essentialFile = path.join(outDir, 'essential.txt');

const MASK = 0xffffffffffffffffn;
const OFFSET = 0xcbf29ce484222325n;
const PRIME = 0x100000001b3n;
const MIX = 0xd6e8feb86659fd93n;
const DOMAIN = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$/;
const ADDRESS = /^\d+(\.\d+){3}$/;
const MAGIC = Buffer.from('EBL2');
const HEADER = 12;
const BLOCK_LOG2 = 7;
const BLOCK = 1 << BLOCK_LOG2;
const TAIL = 8;

export function hash(name) {
  let value = OFFSET;
  for (const byte of Buffer.from(name, 'utf8')) {
    value ^= BigInt(byte);
    value = (value * PRIME) & MASK;
  }
  value ^= value >> 32n;
  value = (value * MIX) & MASK;
  value ^= value >> 32n;
  return value;
}

export function parseHosts(text) {
  const names = new Set();
  let invalid = 0;
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(/\s+/);
    const name = (parts.length > 1 ? parts[1] : parts[0]).toLowerCase().replace(/\.$/, '');
    if (!DOMAIN.test(name) || ADDRESS.test(name)) {
      invalid++;
      continue;
    }
    names.add(name);
  }
  return { names, invalid };
}

export function suffixes(name) {
  const labels = name.split('.');
  const found = [];
  for (let i = 0; i < labels.length - 1; i++) found.push(labels.slice(i).join('.'));
  return found;
}

export function fold(names, protectedNames) {
  const kept = [];
  for (const name of names) {
    if (protectedNames.has(name)) continue;
    const parents = suffixes(name).slice(1);
    if (parents.some((parent) => names.has(parent))) continue;
    kept.push(name);
  }
  return kept;
}

function blockGaps(sorted) {
  const gaps = [];
  for (let index = 1; index < sorted.length; index++) {
    if (index % BLOCK !== 0) gaps.push(sorted[index] - sorted[index - 1] - 1n);
  }
  return gaps;
}

function riceCost(gaps, width) {
  const shift = BigInt(width);
  let bits = 0;
  for (const gap of gaps) bits += width + Number(gap >> shift) + 1;
  return bits;
}

function bestRice(gaps) {
  if (gaps.length === 0) return { width: 0, bits: 0 };
  let total = 0n;
  for (const gap of gaps) total += gap;
  const mean = Number(total) / gaps.length;
  const guess = Math.min(63, Math.max(0, Math.floor(Math.log2(Math.max(1, mean * Math.LN2)))));
  let best = null;
  for (let width = Math.max(0, guess - 3); width <= Math.min(63, guess + 3); width++) {
    const bits = riceCost(gaps, width);
    if (best === null || bits < best.bits) best = { width, bits };
  }
  return best;
}

export function pack(sorted) {
  const count = sorted.length;
  const blocks = Math.ceil(count / BLOCK);
  const { width, bits } = bestRice(blockGaps(sorted));
  const stream = Buffer.alloc(Math.ceil(bits / 8) + TAIL);
  const offsets = Buffer.alloc(blocks * 4);
  let position = 0;
  const setBit = () => {
    stream[position >> 3] |= 1 << (position & 7);
  };
  const put = (value, size) => {
    for (let done = 0; done < size; done += 8) {
      const piece = Number((value >> BigInt(done)) & 0xffn);
      const length = Math.min(8, size - done);
      const shift = position & 7;
      stream[position >> 3] |= (piece << shift) & 0xff;
      if (shift + length > 8) stream[(position >> 3) + 1] |= piece >> (8 - shift);
      position += length;
    }
  };
  const mask = (1n << BigInt(width)) - 1n;
  const shift = BigInt(width);
  for (let block = 0; block < blocks; block++) {
    if (position >= 2 ** 32) throw new Error('list too large for 32-bit block offsets');
    offsets.writeUInt32LE(position, block * 4);
    const end = Math.min((block + 1) * BLOCK, count);
    for (let index = block * BLOCK + 1; index < end; index++) {
      const gap = sorted[index] - sorted[index - 1] - 1n;
      position += Number(gap >> shift);
      setBit();
      position += 1;
      put(gap & mask, width);
    }
  }
  if (position !== bits) throw new Error(`wrote ${position} bits, expected ${bits}`);
  const header = Buffer.alloc(HEADER);
  MAGIC.copy(header, 0);
  header.writeUInt32LE(count, 4);
  header.writeUInt8(width, 8);
  header.writeUInt8(BLOCK_LOG2, 9);
  const anchors = Buffer.alloc(blocks * 8);
  for (let block = 0; block < blocks; block++) anchors.writeBigUInt64LE(sorted[block * BLOCK], block * 8);
  return Buffer.concat([header, anchors, offsets, stream]);
}

export function encode(names) {
  const hashes = BigUint64Array.from(names.map(hash));
  hashes.sort();
  const unique = [];
  for (const value of hashes) {
    if (unique.length === 0 || unique[unique.length - 1] !== value) unique.push(value);
  }
  return { buffer: pack(unique), count: unique.length };
}

function readEssentials() {
  const protectedNames = new Set();
  for (const line of fs.readFileSync(essentialFile, 'utf8').split('\n')) {
    const name = line.trim().toLowerCase();
    if (!name) continue;
    for (const suffix of suffixes(name)) protectedNames.add(suffix);
  }
  return protectedNames;
}

async function fetchAll(directory) {
  const sources = JSON.parse(fs.readFileSync(sourcesFile, 'utf8'));
  fs.mkdirSync(directory, { recursive: true });
  for (const [category, source] of Object.entries(sources)) {
    const response = await fetch(source.url);
    if (!response.ok) throw new Error(`${category}: ${response.status} ${source.url}`);
    fs.writeFileSync(path.join(directory, `${category}.txt`), Buffer.from(await response.arrayBuffer()));
    console.log(`fetched ${category}`);
  }
}

function build(directory) {
  const sources = JSON.parse(fs.readFileSync(sourcesFile, 'utf8'));
  const protectedNames = readEssentials();
  const manifest = { generated: new Date().toISOString().slice(0, 10), hash: 'fnv1a64-mixed', format: 'ebl2-rice-block128', lists: {} };
  fs.mkdirSync(outDir, { recursive: true });
  for (const [category, source] of Object.entries(sources)) {
    const raw = fs.readFileSync(path.join(directory, `${category}.txt`));
    const { names, invalid } = parseHosts(raw.toString('utf8'));
    const kept = fold(names, protectedNames);
    const { buffer, count } = encode(kept);
    fs.writeFileSync(path.join(outDir, `${category}.bin`), buffer);
    manifest.lists[category] = {
      project: source.project,
      url: source.url,
      license: source.license,
      sourceSha256: crypto.createHash('sha256').update(raw).digest('hex'),
      sourceEntries: names.size,
      invalidLines: invalid,
      entries: count,
      bytes: buffer.length
    };
    console.log(`${category}: ${names.size} read, ${count} kept, ${(buffer.length / 1e6).toFixed(1)} MB`);
  }
  fs.writeFileSync(path.join(outDir, 'MANIFEST.json'), JSON.stringify(manifest, null, 2) + '\n');
}

const [command, directory] = process.argv.slice(2);
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (command === 'fetch' && directory) await fetchAll(path.resolve(directory));
  else if (command === 'build' && directory) build(path.resolve(directory));
  else {
    console.error('usage: node tools/build-blocklists.mjs fetch <dir> | build <dir>');
    process.exit(2);
  }
}
