import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { keccak256, stringToHex } from 'viem';
import { z } from 'zod';
import { CATEGORIES, TIERS, slugSchema } from './manifest.ts';
import type { Address, Hex, Manifest } from './manifest.ts';

/**
 * The signed snapshot firewalls load. The format is fixed by `ProjectRegistry` in
 * `@accuard/policy`: change one and the other stops reading it.
 */

const address = z.string().regex(/^0x[0-9a-f]{40}$/) as unknown as z.ZodType<Address>;
const hash = z.string().regex(/^0x[0-9a-f]{64}$/) as unknown as z.ZodType<Hex>;

/**
 * A maintainer's record that a project passed verification: which manifest was checked (by
 * hash), the code that was on the chain at the time, the tier, and whether it is suspended.
 */
export const listingSchema = z.strictObject({
  format: z.literal('project-listing/1'),
  slug: slugSchema,
  chainId: z.number().int().positive(),
  /** keccak256 of the canonical manifest. A manifest edited afterwards is no longer listed. */
  manifestHash: hash,
  tier: z.enum(TIERS),
  status: z.enum(['active', 'suspended']),
  /** Why it was suspended. Empty when active. */
  reason: z.string().max(500),
  verifiedAt: z.iso.datetime(),
  contracts: z
    .array(
      z.strictObject({
        address,
        codeHash: hash,
        implementation: address.nullable(),
        implementationCodeHash: hash.nullable(),
        admin: address.nullable(),
      }),
    )
    .min(1)
    .max(64),
});
export type Listing = z.infer<typeof listingSchema>;

export const payloadSchema = z.strictObject({
  format: z.literal('project-registry/1'),
  chainId: z.number().int().positive(),
  sequence: z.number().int().min(1),
  issuedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  projects: z.array(
    z.strictObject({
      slug: slugSchema,
      name: z.string(),
      category: z.enum(CATEGORIES),
      website: z.string(),
      tier: z.enum(TIERS),
      status: z.enum(['active', 'suspended']),
      contracts: z.array(
        z.strictObject({
          address,
          label: z.string(),
          codeHash: hash,
          implementation: address.nullable(),
          implementationCodeHash: hash.nullable(),
          functions: z.array(
            z.strictObject({
              selector: z.string().regex(/^0x[0-9a-f]{8}$/),
              signature: z.string(),
              description: z.string(),
            }),
          ),
        }),
      ),
    }),
  ),
});
export type Payload = z.infer<typeof payloadSchema>;

export const signedSchema = z.strictObject({
  payload: z.unknown(),
  signatures: z
    .array(
      z.strictObject({
        alg: z.literal('ed25519'),
        publicKey: z.string().regex(/^[0-9a-f]{64}$/),
        signature: z.string().regex(/^[0-9a-f]{128}$/),
      }),
    )
    .min(1)
    .max(8),
});
export type Signed = z.infer<typeof signedSchema>;

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      const item = (value as Record<string, unknown>)[key];
      if (item !== undefined) out[key] = sortValue(item);
    }
    return out;
  }
  return value;
}

/** JSON with sorted keys, so equal values always give equal text. These are the signed bytes. */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export function manifestHash(manifest: Manifest): Hex {
  return keccak256(stringToHex(canonicalize(manifest)));
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** The raw 32-byte Ed25519 public key, as hex. */
export function publicKeyHex(key: KeyObject): string {
  const jwk = createPublicKey(key).export({ format: 'jwk' });
  return Buffer.from(jwk.x!, 'base64url').toString('hex');
}

export function signPayload(payload: Payload, privateKeyPem: string): Signed {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('the signing key must be Ed25519');
  return {
    payload,
    signatures: [
      {
        alg: 'ed25519',
        publicKey: publicKeyHex(key),
        signature: sign(null, Buffer.from(canonicalize(payload), 'utf8'), key).toString('hex'),
      },
    ],
  };
}

/** The payload of a signed snapshot, if a key in `trustedKeys` signed it. Throws otherwise. */
export function openSigned(raw: unknown, trustedKeys: readonly string[]): Payload {
  const signed = signedSchema.parse(raw);
  const bytes = Buffer.from(canonicalize(signed.payload), 'utf8');
  const trusted = new Set(trustedKeys.map((k) => k.toLowerCase()));
  const good = signed.signatures.some((s) => {
    if (!trusted.has(s.publicKey)) return false;
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(s.publicKey, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    return verify(null, bytes, key, Buffer.from(s.signature, 'hex'));
  });
  if (!good) throw new Error('the snapshot is not signed by a trusted key');
  return payloadSchema.parse(signed.payload);
}

export interface Entry {
  manifest: Manifest;
  listing: Listing;
  functions: Map<Address, { selector: Hex; signature: string; description: string }[]>;
}

/** The projects section of a snapshot: every manifest whose listing still matches it. */
export function buildProjects(entries: readonly Entry[]): Payload['projects'] {
  return entries
    .filter((e) => manifestHash(e.manifest) === e.listing.manifestHash)
    .sort((a, b) => a.manifest.slug.localeCompare(b.manifest.slug))
    .map(({ manifest, listing, functions }) => ({
      slug: manifest.slug,
      name: manifest.name,
      category: manifest.category,
      website: manifest.website,
      tier: listing.tier,
      status: listing.status,
      contracts: manifest.contracts.map((c) => {
        const pinned = listing.contracts.find((l) => l.address === c.address);
        if (!pinned) throw new Error(`${manifest.slug}: listing has no record of ${c.address}`);
        return {
          address: c.address,
          label: c.label,
          codeHash: pinned.codeHash,
          implementation: pinned.implementation,
          implementationCodeHash: pinned.implementationCodeHash,
          functions: functions.get(c.address) ?? [],
        };
      }),
    }));
}

export function buildPayload(options: {
  chainId: number;
  sequence: number;
  now: Date;
  ttlDays: number;
  entries: readonly Entry[];
}): Payload {
  return {
    format: 'project-registry/1',
    chainId: options.chainId,
    sequence: options.sequence,
    issuedAt: options.now.toISOString(),
    expiresAt: new Date(options.now.getTime() + options.ttlDays * 86_400_000).toISOString(),
    projects: buildProjects(options.entries),
  };
}
