import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { chainOf } from './chains.ts';
import { manifestSchema } from './manifest.ts';
import type { Manifest } from './manifest.ts';
import { listingSchema } from './snapshot.ts';
import type { Listing } from './snapshot.ts';

/**
 * Where things live in the repository:
 *
 *   projects/<chainId>/<slug>.json   the manifest a project submitted
 *   listings/<chainId>/<slug>.json   the maintainers' record that it was verified
 *   registry/<snapshot>.json         the signed snapshot firewalls download
 *   registry/keys.json               the public keys that sign snapshots
 */
export class Repo {
  readonly root: string;

  constructor(root: string) {
    this.root = root;
  }

  manifestPath(chainId: number, slug: string): string {
    return join(this.root, 'projects', String(chainId), `${slug}.json`);
  }

  listingPath(chainId: number, slug: string): string {
    return join(this.root, 'listings', String(chainId), `${slug}.json`);
  }

  snapshotPath(chainId: number): string {
    return join(this.root, 'registry', chainOf(chainId).snapshot);
  }

  #slugs(kind: 'projects' | 'listings', chainId: number): string[] {
    const dir = join(this.root, kind, String(chainId));
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => f.slice(0, -5))
      .sort();
  }

  /** Every manifest for a chain. Throws if one is malformed or sits under the wrong name. */
  manifests(chainId: number): Manifest[] {
    return this.#slugs('projects', chainId).map((slug) => this.manifest(chainId, slug));
  }

  manifest(chainId: number, slug: string): Manifest {
    const path = this.manifestPath(chainId, slug);
    return readManifest(path, { chainId, slug });
  }

  listings(chainId: number): Listing[] {
    return this.#slugs('listings', chainId).map((slug) => this.listing(chainId, slug)!);
  }

  listing(chainId: number, slug: string): Listing | undefined {
    const path = this.listingPath(chainId, slug);
    if (!existsSync(path)) return undefined;
    const listing = listingSchema.parse(JSON.parse(readFileSync(path, 'utf8')));
    if (listing.slug !== slug || listing.chainId !== chainId) {
      throw new Error(`${path}: the listing is for ${listing.slug} on chain ${listing.chainId}`);
    }
    return listing;
  }

  writeManifest(manifest: Manifest): string {
    const path = this.manifestPath(manifest.chainId, manifest.slug);
    writeJson(path, manifest);
    return path;
  }

  writeListing(listing: Listing): string {
    const path = this.listingPath(listing.chainId, listing.slug);
    writeJson(path, listing);
    return path;
  }

  trustedKeys(): string[] {
    const path = join(this.root, 'registry', 'keys.json');
    if (!existsSync(path)) return [];
    const file = JSON.parse(readFileSync(path, 'utf8')) as { keys: { publicKey: string }[] };
    return file.keys.map((k) => k.publicKey);
  }

  snapshot(chainId: number): unknown | undefined {
    const path = this.snapshotPath(chainId);
    return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : undefined;
  }
}

export function readManifest(path: string, expect?: { chainId: number; slug: string }): Manifest {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`${path}: not valid JSON (${(error as Error).message})`);
  }
  const parsed = manifestSchema.safeParse(raw);
  if (!parsed.success) {
    const problems = parsed.error.issues
      .map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('; ');
    throw new Error(`${path}: ${problems}`);
  }
  if (expect && (parsed.data.slug !== expect.slug || parsed.data.chainId !== expect.chainId)) {
    throw new Error(
      `${path}: the file must be named projects/${parsed.data.chainId}/${parsed.data.slug}.json`,
    );
  }
  return parsed.data;
}

export function writeJson(path: string, value: unknown): void {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}
