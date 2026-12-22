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

export function encode(names) {
  const hashes = BigUint64Array.from(names.map(hash));
  hashes.sort();
  const unique = [];
  for (const value of hashes) {
    if (unique.length === 0 || unique[unique.length - 1] !== value) unique.push(value);
  }
  const buffer = Buffer.alloc(unique.length * 8);
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  unique.forEach((value, index) => view.setBigUint64(index * 8, value, true));
  return { buffer, count: unique.length };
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
  const manifest = { generated: new Date().toISOString().slice(0, 10), hash: 'fnv1a64-mixed', lists: {} };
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
