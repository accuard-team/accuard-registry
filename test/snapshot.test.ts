import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { manifestFromIssue } from '../src/issue.ts';
import { manifestSchema } from '../src/manifest.ts';
import type { Address, Hex } from '../src/manifest.ts';
import {
  buildPayload,
  manifestHash,
  openSigned,
  publicKeyHex,
  signPayload,
} from '../src/snapshot.ts';
import type { Entry, Listing } from '../src/snapshot.ts';
import { checkOffline } from '../src/verify.ts';

const POOL: Address = '0x1111111111111111111111111111111111111111';
const HASH = `0x${'ab'.repeat(32)}` as Hex;

const manifest = manifestSchema.parse({
  format: 'project-manifest/1',
  slug: 'example-staking',
  name: 'Example Staking',
  category: 'other',
  website: 'https://staking.example',
  description: 'Stake tokens and earn.',
  chainId: 4663,
  securityContact: 'security@staking.example',
  contracts: [
    {
      address: POOL,
      label: 'Staking pool',
      functions: [{ signature: 'stake(uint256 amount)', description: 'Stake tokens.' }],
    },
  ],
  audits: [],
  controlProofs: [],
});

function entry(overrides: Partial<Listing> = {}): Entry {
  return {
    manifest,
    functions: checkOffline(manifest, []).functions,
    listing: {
      format: 'project-listing/1',
      slug: manifest.slug,
      chainId: 4663,
      manifestHash: manifestHash(manifest),
      tier: 'listed',
      status: 'active',
      reason: '',
      verifiedAt: '2026-12-20T00:00:00.000Z',
      contracts: [
        {
          address: POOL,
          codeHash: HASH,
          implementation: null,
          implementationCodeHash: null,
          admin: null,
        },
      ],
      ...overrides,
    },
  };
}

const key = generateKeyPairSync('ed25519');
const pem = key.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
const now = new Date('2026-12-20T00:00:00.000Z');

test('a snapshot carries each verified project and opens only with a trusted key', () => {
  const payload = buildPayload({
    chainId: 4663,
    sequence: 3,
    now,
    ttlDays: 45,
    entries: [entry()],
  });
  assert.equal(payload.expiresAt, '2027-02-03T00:00:00.000Z');
  assert.deepEqual(payload.projects[0]!.contracts[0], {
    address: POOL,
    label: 'Staking pool',
    codeHash: HASH,
    implementation: null,
    implementationCodeHash: null,
    functions: [
      { selector: '0xa694fc3a', signature: 'stake(uint256)', description: 'Stake tokens.' },
    ],
  });
  const signed = signPayload(payload, pem);
  const publicKey = publicKeyHex(key.privateKey);
  assert.deepEqual(openSigned(signed, [publicKey]), payload);
  assert.throws(() => openSigned(signed, ['00'.repeat(32)]), /not signed by a trusted key/);
  const tampered = structuredClone(signed) as { payload: { sequence: number } };
  tampered.payload.sequence = 4;
  assert.throws(() => openSigned(tampered, [publicKey]), /not signed by a trusted key/);
});

test('a manifest edited after it was verified drops out of the snapshot', () => {
  const stale = entry({ manifestHash: `0x${'00'.repeat(32)}` as Hex });
  const payload = buildPayload({ chainId: 4663, sequence: 1, now, ttlDays: 45, entries: [stale] });
  assert.deepEqual(payload.projects, []);
});

test('a suspended listing stays in the snapshot, marked suspended', () => {
  const payload = buildPayload({
    chainId: 4663,
    sequence: 1,
    now,
    ttlDays: 45,
    entries: [entry({ status: 'suspended', reason: 'code changed' })],
  });
  assert.equal(payload.projects[0]!.status, 'suspended');
});

test('an application issue becomes a manifest', () => {
  const body = [
    '### Project name',
    '',
    'Example Staking',
    '',
    '### Slug',
    '',
    'example-staking',
    '',
    '### Category',
    '',
    'Other',
    '',
    '### Website',
    '',
    'https://staking.example',
    '',
    '### Description',
    '',
    'Stake tokens',
    'and earn.',
    '',
    '### Chain',
    '',
    'Robinhood Chain mainnet (4663)',
    '',
    '### Security contact',
    '',
    'security@staking.example',
    '',
    '### Contracts',
    '',
    '```text',
    `${POOL} | Staking pool`,
    'stake(uint256 amount) | Stake tokens.',
    '```',
    '',
    '### Audits',
    '',
    '_No response_',
    '',
    '### Control proofs',
    '',
    '_No response_',
    '',
    '### Confirmation',
    '',
    '- [x] I am authorised',
  ].join('\r\n');
  const parsed = manifestSchema.parse(manifestFromIssue(body));
  assert.deepEqual(parsed, { ...manifest, description: 'Stake tokens and earn.' });
});

test('junk in an application issue does not become a manifest', () => {
  assert.equal(manifestSchema.safeParse(manifestFromIssue('hello')).success, false);
  assert.throws(() => manifestFromIssue('### Contracts\n\nstake(uint256) | no contract first'));
});
