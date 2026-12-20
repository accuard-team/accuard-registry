import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keccak256 } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { controlMessage, manifestSchema, parseFunction } from '../src/manifest.ts';
import type { Address, Hex, Manifest } from '../src/manifest.ts';
import { skeleton } from '../src/names.ts';
import { verifyManifest } from '../src/verify.ts';
import type { ChainReader, Report } from '../src/verify.ts';

const POOL: Address = '0x1111111111111111111111111111111111111111';
const PROXY: Address = '0x2222222222222222222222222222222222222222';
const IMPL: Address = '0x3333333333333333333333333333333333333333';
const ADMIN: Address = '0x4444444444444444444444444444444444444444';
const STAKE = parseFunction('stake(uint256)').selector;
const POOL_CODE = `0x6080${STAKE.slice(2)}5b00` as Hex;
const SLOT_IMPL = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const SLOT_ADMIN = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8dee1178d6a717850b5d103';
const word = (a: Address) => `0x${'00'.repeat(12)}${a.slice(2)}` as Hex;
const EMPTY = `0x${'00'.repeat(32)}` as Hex;

function manifest(overrides: Record<string, unknown> = {}): Manifest {
  return manifestSchema.parse({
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
    ...overrides,
  });
}

interface World {
  chainId?: number;
  code?: Record<string, Hex>;
  storage?: Record<string, Hex>;
  owner?: Record<string, Address>;
  signatures?: (signer: Address, message: string, signature: Hex) => Promise<boolean>;
}

function chain(world: World = {}): ChainReader {
  const code = world.code ?? { [POOL]: POOL_CODE };
  return {
    chainId: async () => world.chainId ?? 4663,
    code: async (a) => code[a] ?? '0x',
    storage: async (a, slot) => world.storage?.[`${a}:${slot}`] ?? EMPTY,
    addressCall: async (a, fn) => (fn === 'owner' ? (world.owner?.[a] ?? null) : null),
    verifyMessage: world.signatures ?? (async () => false),
  };
}

const proofFor =
  (m: Manifest, contracts = m.contracts.map((c) => c.address)) =>
  async () => ({
    projects: [{ slug: m.slug, chainId: m.chainId, contracts }],
  });

const failed = (r: Report) => r.checks.filter((c) => c.level === 'fail').map((c) => c.id);

test('a complete application passes and pins the code hash', async () => {
  const m = manifest();
  const report = await verifyManifest(m, { chain: chain(), others: [], fetchProof: proofFor(m) });
  assert.equal(report.ok, true, JSON.stringify(report.checks));
  assert.equal(report.contracts[0]!.codeHash, keccak256(POOL_CODE));
  assert.deepEqual(report.contracts[0]!.functions, [
    { selector: STAKE, signature: 'stake(uint256)', description: 'Stake tokens.' },
  ]);
  assert.equal(report.contracts[0]!.implementation, null);
});

test('the website must vouch for every contract', async () => {
  const m = manifest();
  const missing = await verifyManifest(m, {
    chain: chain(),
    others: [],
    fetchProof: proofFor(m, []),
  });
  assert.deepEqual(failed(missing), ['domain']);
  const down = await verifyManifest(m, {
    chain: chain(),
    others: [],
    fetchProof: async () => {
      throw new Error('the server answered 404');
    },
  });
  assert.deepEqual(failed(down), ['domain']);
  // A proof for another project's slug on the same site does not count.
  const other = await verifyManifest(m, {
    chain: chain(),
    others: [],
    fetchProof: async () => ({
      projects: [{ slug: 'someone-else', chainId: 4663, contracts: [POOL] }],
    }),
  });
  assert.deepEqual(failed(other), ['domain']);
});

test('an address without code, a 7702 wallet, or the wrong chain fails', async () => {
  const m = manifest();
  const fetchProof = proofFor(m);
  const none = await verifyManifest(m, { chain: chain({ code: {} }), others: [], fetchProof });
  assert.deepEqual(failed(none), ['code']);
  const wallet = await verifyManifest(m, {
    chain: chain({ code: { [POOL]: `0xef0100${IMPL.slice(2)}` } }),
    others: [],
    fetchProof,
  });
  assert.deepEqual(failed(wallet), ['code']);
  const wrong = await verifyManifest(m, { chain: chain({ chainId: 1 }), others: [], fetchProof });
  assert.deepEqual(failed(wrong), ['chain']);
});

test('a proxy is followed to its implementation and flagged as upgradeable', async () => {
  const m = manifest({
    contracts: [
      {
        address: PROXY,
        label: 'Pool proxy',
        functions: [{ signature: 'stake(uint256)', description: 'Stake.' }],
      },
    ],
  });
  const report = await verifyManifest(m, {
    chain: chain({
      code: { [PROXY]: '0x60806040', [IMPL]: POOL_CODE },
      storage: { [`${PROXY}:${SLOT_IMPL}`]: word(IMPL), [`${PROXY}:${SLOT_ADMIN}`]: word(ADMIN) },
    }),
    others: [],
    fetchProof: proofFor(m),
  });
  assert.equal(report.ok, true);
  const c = report.contracts[0]!;
  assert.equal(c.implementation, IMPL);
  assert.equal(c.implementationCodeHash, keccak256(POOL_CODE));
  assert.equal(c.admin, ADMIN);
  assert.ok(report.checks.some((x) => x.id === 'proxy' && x.level === 'warn'));
  // The selector was looked for in the implementation, where it is.
  assert.ok(!report.checks.some((x) => x.id === 'selectors'));
});

test('a minimal proxy (EIP-1167) names its target', async () => {
  const m = manifest();
  const clone = `0x363d3d373d3d3d363d73${IMPL.slice(2)}5af43d82803e903d91602b57fd5bf3` as Hex;
  const report = await verifyManifest(m, {
    chain: chain({ code: { [POOL]: clone, [IMPL]: POOL_CODE } }),
    others: [],
    fetchProof: proofFor(m),
  });
  assert.equal(report.contracts[0]!.implementation, IMPL);
});

test('a declared function missing from the code is a warning, not a failure', async () => {
  const m = manifest({
    contracts: [
      {
        address: POOL,
        label: 'Staking pool',
        functions: [{ signature: 'unstake(uint256)', description: 'Unstake.' }],
      },
    ],
  });
  const report = await verifyManifest(m, { chain: chain(), others: [], fetchProof: proofFor(m) });
  assert.equal(report.ok, true);
  assert.ok(report.checks.some((c) => c.id === 'selectors' && c.level === 'warn'));
});

test('token and admin functions cannot be listed', async () => {
  for (const signature of [
    'approve(address spender, uint256 amount)',
    'transfer(address,uint256)',
    'upgradeTo(address)',
    'setApprovalForAll(address,bool)',
  ]) {
    const m = manifest({
      contracts: [{ address: POOL, label: 'Pool', functions: [{ signature, description: 'x' }] }],
    });
    const report = await verifyManifest(m, { chain: chain(), others: [], fetchProof: proofFor(m) });
    assert.deepEqual(failed(report), ['functions'], signature);
    assert.deepEqual(report.contracts[0]!.functions, []);
  }
});

test('a contract or a name already listed by someone else is refused', async () => {
  const listed = manifest();
  const copy = manifest({ slug: 'copycat', name: 'Copycat' });
  const a = await verifyManifest(copy, {
    chain: chain(),
    others: [listed],
    fetchProof: proofFor(copy),
  });
  assert.deepEqual(failed(a), ['contracts']);

  const lookalike = manifest({
    slug: 'examp1e-staking',
    name: 'Examp1e  Staklng',
    contracts: [{ address: PROXY, label: 'Pool', functions: [] }],
  });
  const b = await verifyManifest(lookalike, {
    chain: chain({ code: { [PROXY]: POOL_CODE } }),
    others: [listed],
    fetchProof: proofFor(lookalike),
  });
  assert.deepEqual(failed(b), ['name']);
  assert.equal(skeleton('Examp1e  Staklng'), skeleton('Example Staking'));
});

test('reserved names are refused unless the slug is the one allowed', async () => {
  const fake = manifest({ slug: 'accuard-official', name: 'Accuard Official' });
  const a = await verifyManifest(fake, { chain: chain(), others: [], fetchProof: proofFor(fake) });
  assert.deepEqual(failed(a), ['name']);
  const real = manifest({ slug: 'accuard', name: 'Accuard' });
  const b = await verifyManifest(real, { chain: chain(), others: [], fetchProof: proofFor(real) });
  assert.equal(b.ok, true);
});

test('a control proof must come from the owner or admin and verify', async () => {
  const account = privateKeyToAccount(`0x${'11'.repeat(32)}`);
  const signer = account.address.toLowerCase() as Address;
  const message = controlMessage('example-staking', 4663, POOL);
  const signature = await account.signMessage({ message });
  const m = manifest({ controlProofs: [{ contract: POOL, signer, signature }] });
  const { verifyMessage } = await import('viem');
  const signatures = (a: Address, msg: string, sig: Hex) =>
    verifyMessage({ address: a, message: msg, signature: sig });

  const good = await verifyManifest(m, {
    chain: chain({ owner: { [POOL]: signer }, signatures }),
    others: [],
    fetchProof: proofFor(m),
  });
  assert.equal(good.ok, true);
  assert.ok(good.checks.some((c) => c.id === 'control' && c.level === 'pass'));

  const notOwner = await verifyManifest(m, {
    chain: chain({ owner: { [POOL]: ADMIN }, signatures }),
    others: [],
    fetchProof: proofFor(m),
  });
  assert.deepEqual(failed(notOwner), ['control']);

  // A signature made for another project does not carry over.
  const elsewhere = manifest({
    slug: 'other-project',
    name: 'Other Project',
    controlProofs: [{ contract: POOL, signer, signature }],
  });
  const replay = await verifyManifest(elsewhere, {
    chain: chain({ owner: { [POOL]: signer }, signatures }),
    others: [],
    fetchProof: proofFor(elsewhere),
  });
  assert.deepEqual(failed(replay), ['control']);
});

test('the manifest schema refuses http sites, bad addresses and non-ASCII names', () => {
  const base = {
    format: 'project-manifest/1',
    slug: 'ok-slug',
    name: 'Ok',
    category: 'dex',
    website: 'https://ok.example',
    description: 'd',
    chainId: 4663,
    securityContact: 's@ok.example',
    contracts: [{ address: POOL, label: 'c', functions: [] }],
    audits: [],
    controlProofs: [],
  };
  assert.equal(manifestSchema.safeParse(base).success, true);
  for (const bad of [
    { website: 'http://ok.example' },
    { name: 'Uniswаp' }, // Cyrillic а
    { chainId: 1 },
    { slug: 'Bad_Slug' },
    { contracts: [] },
    { contracts: [{ address: '0x123', label: 'c', functions: [] }] },
    { extra: true },
  ]) {
    assert.equal(manifestSchema.safeParse({ ...base, ...bad }).success, false, JSON.stringify(bad));
  }
});
