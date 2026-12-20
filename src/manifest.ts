import { isAddress, parseAbiItem, toFunctionSelector, toFunctionSignature } from 'viem';
import type { AbiFunction } from 'viem';
import { z } from 'zod';
import { CHAINS } from './chains.ts';

export type Address = `0x${string}`;
export type Hex = `0x${string}`;

export const CATEGORIES = [
  'dex',
  'lending',
  'bridge',
  'token',
  'launchpad',
  'payments',
  'wallet',
  'infrastructure',
  'other',
] as const;

export const TIERS = ['listed', 'reviewed'] as const;
export type Tier = (typeof TIERS)[number];

const address = z
  .string()
  .refine((s) => isAddress(s), 'not a valid address (bad length, characters or checksum)')
  .transform((s) => s.toLowerCase() as Address);

/** Printable ASCII only, so a name cannot hide look-alike letters from another alphabet. */
const plain = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[\x20-\x7e]+$/, 'printable ASCII only');

export const slugSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/, 'lower-case letters, digits and dashes, 3 to 40');

const httpsUrl = z
  .string()
  .max(200)
  .refine((s) => {
    try {
      return new URL(s).protocol === 'https:';
    } catch {
      return false;
    }
  }, 'must be an https:// URL');

/**
 * What a project submits to apply: who it is, which contracts are its own, and which functions
 * of those contracts an AI agent is meant to call.
 */
export const manifestSchema = z.strictObject({
  format: z.literal('project-manifest/1'),
  slug: slugSchema,
  name: plain(80),
  category: z.enum(CATEGORIES),
  /** The project's own site. Its host must serve the proof file (see the README). */
  website: httpsUrl,
  description: plain(500),
  chainId: z
    .number()
    .int()
    .refine((id) => CHAINS[id] !== undefined, 'chain is not supported by the registry'),
  /** Where to report a security problem: an https URL or an email address. */
  securityContact: plain(200),
  contracts: z
    .array(
      z.strictObject({
        address,
        label: plain(100),
        /**
         * Functions an agent is meant to call, as `name(type,type)`. A listing allows these and
         * nothing else. Leave empty to list a contract by name only (a token, for example).
         */
        functions: z
          .array(z.strictObject({ signature: plain(300), description: plain(300) }))
          .max(64),
      }),
    )
    .min(1)
    .max(64),
  audits: z.array(z.strictObject({ firm: plain(100), url: httpsUrl })).max(16),
  /**
   * Optional: a signature by each contract's owner or proxy admin over `controlMessage`, which
   * shows the applicant controls the contract and not only the website.
   */
  controlProofs: z
    .array(
      z.strictObject({
        contract: address,
        signer: address,
        signature: z.string().regex(/^0x[0-9a-fA-F]{2,4096}$/),
      }),
    )
    .max(64),
});
export type Manifest = z.infer<typeof manifestSchema>;

export interface ListedFunction {
  selector: Hex;
  signature: string;
  description: string;
}

/** Turn `swap(address tokenIn, uint256 amount)` into its canonical signature and selector. */
export function parseFunction(signature: string): { signature: string; selector: Hex } {
  if (!/^[A-Za-z_][A-Za-z0-9_]*\(.*\)$/.test(signature.trim())) {
    throw new Error(`"${signature}" is not a function signature such as swap(address,uint256)`);
  }
  let item: AbiFunction;
  try {
    item = parseAbiItem(`function ${signature.trim()}`) as AbiFunction;
  } catch {
    throw new Error(`"${signature}" could not be parsed as a function signature`);
  }
  return { signature: toFunctionSignature(item), selector: toFunctionSelector(item) };
}

/**
 * Functions a listing may never allow. Token transfers and approvals are judged by the owner's
 * own token rules, and nobody's agent should be upgrading or re-owning a listed contract.
 */
const FORBIDDEN_SIGNATURES = [
  'transfer(address,uint256)',
  'transferFrom(address,address,uint256)',
  'approve(address,uint256)',
  'increaseAllowance(address,uint256)',
  'decreaseAllowance(address,uint256)',
  'setApprovalForAll(address,bool)',
  'safeTransferFrom(address,address,uint256)',
  'safeTransferFrom(address,address,uint256,bytes)',
  'safeTransferFrom(address,address,uint256,uint256,bytes)',
  'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)',
  'upgradeTo(address)',
  'upgradeToAndCall(address,bytes)',
  'transferOwnership(address)',
  'renounceOwnership()',
  'changeAdmin(address)',
];
export const FORBIDDEN_SELECTORS: ReadonlyMap<Hex, string> = new Map(
  FORBIDDEN_SIGNATURES.map((s) => [parseFunction(s).selector, s]),
);

/** The text a contract's owner signs for a control proof. */
export function controlMessage(slug: string, chainId: number, contract: Address): string {
  return `Accuard registry application\nProject: ${slug}\nChain: ${chainId}\nContract: ${contract.toLowerCase()}`;
}

/** The host that must serve the proof file, and the file's URL. */
export function proofUrl(manifest: Pick<Manifest, 'website'>): string {
  return `https://${new URL(manifest.website).host}/.well-known/accuard.json`;
}

/** The proof file a project serves at `/.well-known/accuard.json` on its own site. */
export const proofFileSchema = z.object({
  projects: z
    .array(
      z.object({
        slug: slugSchema,
        chainId: z.number().int(),
        contracts: z.array(address).max(64),
      }),
    )
    .max(32),
});
