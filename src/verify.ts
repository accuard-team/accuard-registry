import { createPublicClient, getAddress, http, keccak256, parseAbi } from 'viem';
import { chainOf } from './chains.ts';
import {
  FORBIDDEN_SELECTORS,
  controlMessage,
  parseFunction,
  proofFileSchema,
  proofUrl,
} from './manifest.ts';
import type { Address, Hex, ListedFunction, Manifest } from './manifest.ts';
import { reservedName, skeleton } from './names.ts';

export interface Check {
  id: string;
  level: 'pass' | 'warn' | 'fail';
  message: string;
}

/** What the chain said about one contract when it was verified. */
export interface VerifiedContract {
  address: Address;
  label: string;
  codeHash: Hex;
  /** The contract behind a proxy (EIP-1967, beacon or EIP-1167), and its code hash. */
  implementation: Address | null;
  implementationCodeHash: Hex | null;
  /** Who can swap the implementation, when the proxy says. */
  admin: Address | null;
  functions: ListedFunction[];
}

export interface Report {
  slug: string;
  chainId: number;
  ok: boolean;
  checks: Check[];
  contracts: VerifiedContract[];
}

/** The chain reads verification needs. An interface so tests can stand in for a node. */
export interface ChainReader {
  chainId(): Promise<number>;
  code(address: Address): Promise<Hex>;
  storage(address: Address, slot: Hex): Promise<Hex>;
  /** Result of a no-argument call that returns an address, or `null` if it reverts. */
  addressCall(address: Address, fn: 'owner' | 'implementation'): Promise<Address | null>;
  /** Checks an EOA signature, or asks a contract wallet through ERC-1271. */
  verifyMessage(signer: Address, message: string, signature: Hex): Promise<boolean>;
}

const SLOT_IMPLEMENTATION: Hex =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const SLOT_ADMIN: Hex = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8dee1178d6a717850b5d103';
const SLOT_BEACON: Hex = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';

const ZERO: Address = '0x0000000000000000000000000000000000000000';

function slotAddress(word: Hex): Address | null {
  if (word.length !== 66) return null;
  const a = `0x${word.slice(26)}`.toLowerCase() as Address;
  return a === ZERO ? null : a;
}

/** The target of an EIP-1167 minimal proxy, which is written into its code. */
function minimalProxyTarget(code: Hex): Address | null {
  const m = /^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/.exec(
    code.toLowerCase(),
  );
  return m ? (`0x${m[1]}` as Address) : null;
}

export function rpcReader(rpcUrl: string): ChainReader {
  const client = createPublicClient({
    transport: http(rpcUrl, { timeout: 15_000, retryCount: 2 }),
  });
  const abi = parseAbi([
    'function owner() view returns (address)',
    'function implementation() view returns (address)',
  ]);
  return {
    chainId: () => client.getChainId(),
    code: async (address) => (await client.getCode({ address })) ?? '0x',
    storage: async (address, slot) =>
      (await client.getStorageAt({ address, slot })) ?? (`0x${'00'.repeat(32)}` as Hex),
    async addressCall(address, fn) {
      try {
        const out = await client.readContract({ address, abi, functionName: fn });
        return out.toLowerCase() === ZERO ? null : (out.toLowerCase() as Address);
      } catch {
        return null;
      }
    },
    async verifyMessage(signer, message, signature) {
      try {
        return await client.verifyMessage({ address: getAddress(signer), message, signature });
      } catch {
        return false;
      }
    },
  };
}

/** Fetch a project's proof file. Refuses redirects, anything but https, and large bodies. */
export async function fetchProofFile(url: string): Promise<unknown> {
  const { protocol, hostname, port } = new URL(url);
  if (protocol !== 'https:' || port !== '') throw new Error('the proof must be served over https');
  if (!hostname.includes('.') || /^[\d.]+$/.test(hostname) || hostname.includes(':')) {
    throw new Error('the website must be a domain name, not an IP address or a local name');
  }
  const response = await fetch(url, {
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
    headers: { accept: 'application/json', 'user-agent': 'accuard-registry' },
  });
  if (!response.ok) throw new Error(`the server answered ${response.status}`);
  const text = await response.text();
  if (text.length > 65_536) throw new Error('the proof file is larger than 64 KiB');
  return JSON.parse(text);
}

/**
 * Checks that need nothing but the manifests: declared functions, reserved and look-alike
 * names, and contracts claimed by more than one project.
 */
export function checkOffline(
  manifest: Manifest,
  others: readonly Manifest[],
): { checks: Check[]; functions: Map<Address, ListedFunction[]> } {
  const checks: Check[] = [];
  const functions = new Map<Address, ListedFunction[]>();
  const rivals = others.filter((o) => o.slug !== manifest.slug || o.chainId !== manifest.chainId);

  const reserved = reservedName(manifest.name, manifest.slug);
  if (reserved) {
    checks.push({
      id: 'name',
      level: 'fail',
      message: `The name "${manifest.name}" uses or imitates the reserved name "${reserved}".`,
    });
  }
  const twin = rivals.find(
    (o) => skeleton(o.name) === skeleton(manifest.name) || o.slug === manifest.slug,
  );
  if (twin) {
    checks.push({
      id: 'name',
      level: 'fail',
      message: `The name "${manifest.name}" is the same as, or looks like, the listed project "${twin.name}" (${twin.slug}).`,
    });
  }
  if (!reserved && !twin) {
    checks.push({
      id: 'name',
      level: 'pass',
      message: 'The name does not imitate another listing.',
    });
  }

  const seen = new Set<Address>();
  for (const contract of manifest.contracts) {
    if (seen.has(contract.address)) {
      checks.push({
        id: 'contracts',
        level: 'fail',
        message: `Contract ${contract.address} appears twice in the manifest.`,
      });
    }
    seen.add(contract.address);
    const claimed = rivals.find(
      (o) =>
        o.chainId === manifest.chainId && o.contracts.some((c) => c.address === contract.address),
    );
    if (claimed) {
      checks.push({
        id: 'contracts',
        level: 'fail',
        message: `Contract ${contract.address} is already listed by ${claimed.name} (${claimed.slug}).`,
      });
    }

    const listed: ListedFunction[] = [];
    const selectors = new Set<Hex>();
    for (const fn of contract.functions) {
      try {
        const { signature, selector } = parseFunction(fn.signature);
        const forbidden = FORBIDDEN_SELECTORS.get(selector);
        if (forbidden) {
          checks.push({
            id: 'functions',
            level: 'fail',
            message: `${contract.label}: ${forbidden} is a token or admin function and cannot be listed.`,
          });
        } else if (selectors.has(selector)) {
          checks.push({
            id: 'functions',
            level: 'fail',
            message: `${contract.label}: ${signature} is declared twice.`,
          });
        } else {
          selectors.add(selector);
          listed.push({ selector, signature, description: fn.description });
        }
      } catch (error) {
        checks.push({
          id: 'functions',
          level: 'fail',
          message: `${contract.label}: ${(error as Error).message}.`,
        });
      }
    }
    functions.set(contract.address, listed);
  }
  if (!checks.some((c) => c.id === 'functions' || c.id === 'contracts')) {
    checks.push({
      id: 'functions',
      level: 'pass',
      message: 'Every declared function parses and none is a token or admin function.',
    });
  }
  return { checks, functions };
}

/** Read one contract's code, and whatever sits behind it if it is a proxy. */
export async function readContract(
  chain: ChainReader,
  address: Address,
): Promise<{
  code: Hex;
  implementation: Address | null;
  implementationCode: Hex | null;
  admin: Address | null;
}> {
  const code = await chain.code(address);
  if (code === '0x') return { code, implementation: null, implementationCode: null, admin: null };
  let implementation = minimalProxyTarget(code);
  let admin: Address | null = null;
  if (!implementation) {
    implementation = slotAddress(await chain.storage(address, SLOT_IMPLEMENTATION));
    const beacon = slotAddress(await chain.storage(address, SLOT_BEACON));
    if (!implementation && beacon)
      implementation = await chain.addressCall(beacon, 'implementation');
    admin = slotAddress(await chain.storage(address, SLOT_ADMIN)) ?? beacon;
  }
  const implementationCode = implementation ? await chain.code(implementation) : null;
  return { code, implementation, implementationCode, admin };
}

export interface VerifyOptions {
  chain: ChainReader;
  /** Other manifests in the registry, to catch a contract or name claimed twice. */
  others: readonly Manifest[];
  fetchProof?: (url: string) => Promise<unknown>;
}

/** Run every check on one application. `ok` is false if any check failed. */
export async function verifyManifest(manifest: Manifest, options: VerifyOptions): Promise<Report> {
  const { chain } = options;
  const fetchProof = options.fetchProof ?? fetchProofFile;
  const { checks, functions } = checkOffline(manifest, options.others);
  const contracts: VerifiedContract[] = [];

  // 1. The node really is the chain the manifest names.
  const actual = await chain.chainId();
  if (actual !== manifest.chainId) {
    checks.push({
      id: 'chain',
      level: 'fail',
      message: `The node answers for chain ${actual}, not ${manifest.chainId}.`,
    });
    return { slug: manifest.slug, chainId: manifest.chainId, ok: false, checks, contracts };
  }

  // 2. The project's own website vouches for these contracts.
  const url = proofUrl(manifest);
  try {
    const proof = proofFileSchema.parse(await fetchProof(url));
    const vouched = new Set(
      proof.projects
        .filter((p) => p.slug === manifest.slug && p.chainId === manifest.chainId)
        .flatMap((p) => p.contracts),
    );
    const missing = manifest.contracts.filter((c) => !vouched.has(c.address));
    checks.push(
      missing.length === 0
        ? { id: 'domain', level: 'pass', message: `${url} lists every contract in the manifest.` }
        : {
            id: 'domain',
            level: 'fail',
            message: `${url} does not list ${missing.map((c) => c.address).join(', ')} for "${manifest.slug}" on chain ${manifest.chainId}.`,
          },
    );
  } catch (error) {
    checks.push({
      id: 'domain',
      level: 'fail',
      message: `Could not read a valid proof file at ${url}: ${(error as Error).message.slice(0, 300)}`,
    });
  }

  // 3. Each address is a contract; pin its code and find what it delegates to.
  for (const declared of manifest.contracts) {
    const { address, label } = declared;
    const read = await readContract(chain, address);
    if (read.code === '0x') {
      checks.push({
        id: 'code',
        level: 'fail',
        message: `${label} (${address}) has no code on chain ${manifest.chainId}.`,
      });
      continue;
    }
    if (read.code.toLowerCase().startsWith('0xef0100')) {
      checks.push({
        id: 'code',
        level: 'fail',
        message: `${label} (${address}) is a wallet that delegates its code (EIP-7702), not a contract.`,
      });
      continue;
    }
    if (read.implementation && (!read.implementationCode || read.implementationCode === '0x')) {
      checks.push({
        id: 'code',
        level: 'fail',
        message: `${label} (${address}) is a proxy for ${read.implementation}, which has no code.`,
      });
      continue;
    }
    if (read.implementation) {
      checks.push({
        id: 'proxy',
        level: 'warn',
        message: read.admin
          ? `${label} is an upgradeable proxy for ${read.implementation}; ${read.admin} can change its code. The listing is suspended if it does.`
          : `${label} is a proxy for ${read.implementation}.`,
      });
    }
    const listed = functions.get(address) ?? [];
    const body = (read.implementationCode ?? read.code).toLowerCase();
    for (const fn of listed) {
      if (!body.includes(fn.selector.slice(2))) {
        checks.push({
          id: 'selectors',
          level: 'warn',
          message: `${label}: the selector of ${fn.signature} (${fn.selector}) was not found in the contract's code. Check the signature.`,
        });
      }
    }
    contracts.push({
      address,
      label,
      codeHash: keccak256(read.code),
      implementation: read.implementation,
      implementationCodeHash: read.implementationCode ? keccak256(read.implementationCode) : null,
      admin: read.admin,
      functions: listed,
    });
  }
  if (contracts.length === manifest.contracts.length) {
    checks.push({
      id: 'code',
      level: 'pass',
      message: `All ${contracts.length} contract(s) have code on ${chainOf(manifest.chainId).name}; code hashes recorded.`,
    });
  }

  // 4. Optional: the contract's owner or admin signed the application.
  for (const proof of manifest.controlProofs) {
    const target = contracts.find((c) => c.address === proof.contract);
    if (!target) {
      checks.push({
        id: 'control',
        level: 'fail',
        message: `A control proof names ${proof.contract}, which is not a verified contract in the manifest.`,
      });
      continue;
    }
    const owner = await chain.addressCall(proof.contract, 'owner');
    const controllers = [owner, target.admin].filter((a): a is Address => a !== null);
    if (!controllers.includes(proof.signer)) {
      checks.push({
        id: 'control',
        level: 'fail',
        message: `${proof.signer} is neither the owner() nor the proxy admin of ${target.label}.`,
      });
      continue;
    }
    const message = controlMessage(manifest.slug, manifest.chainId, proof.contract);
    const good = await chain.verifyMessage(proof.signer, message, proof.signature as Hex);
    checks.push(
      good
        ? {
            id: 'control',
            level: 'pass',
            message: `${target.label}: its ${proof.signer === owner ? 'owner' : 'proxy admin'} ${proof.signer} signed the application.`,
          }
        : {
            id: 'control',
            level: 'fail',
            message: `${target.label}: the signature by ${proof.signer} is not valid for this application.`,
          },
    );
  }
  if (manifest.controlProofs.length === 0) {
    checks.push({
      id: 'control',
      level: 'warn',
      message: "No control proof: nothing shows the applicant holds the contracts' owner keys.",
    });
  }

  const ok = !checks.some((c) => c.level === 'fail');
  return { slug: manifest.slug, chainId: manifest.chainId, ok, checks, contracts };
}

const MARK = { pass: '✅', warn: '⚠️', fail: '❌' } as const;

export function reportMarkdown(report: Report): string {
  const lines = [
    `### ${report.ok ? 'Automated checks passed' : 'Automated checks failed'}: \`${report.slug}\` on chain ${report.chainId}`,
    '',
    ...report.checks.map((c) => `- ${MARK[c.level]} **${c.id}**: ${c.message}`),
  ];
  if (report.contracts.length > 0) {
    lines.push(
      '',
      '| Contract | Address | Code hash | Implementation |',
      '| --- | --- | --- | --- |',
    );
    for (const c of report.contracts) {
      lines.push(
        `| ${c.label} | \`${c.address}\` | \`${c.codeHash.slice(0, 18)}…\` | ${c.implementation ? `\`${c.implementation}\`` : 'none'} |`,
      );
    }
  }
  return lines.join('\n');
}
