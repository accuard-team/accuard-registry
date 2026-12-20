import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { keccak256 } from 'viem';
import { CHAINS, chainOf } from './chains.ts';
import { manifestFromIssue } from './issue.ts';
import { TIERS, manifestSchema } from './manifest.ts';
import type { Manifest, Tier } from './manifest.ts';
import { Repo, readManifest, writeJson } from './repo.ts';
import {
  buildPayload,
  buildProjects,
  canonicalize,
  manifestHash,
  openSigned,
  publicKeyHex,
  signPayload,
} from './snapshot.ts';
import type { Entry, Listing } from './snapshot.ts';
import { checkOffline, readContract, reportMarkdown, rpcReader, verifyManifest } from './verify.ts';
import type { Report } from './verify.ts';

const HELP = `accuard-registry

  verify <manifest.json>        Run every check on one application (reads the chain and the site).
  verify-changed <dir>          Verify the manifests in <dir>/projects that differ from this repo.
  issue-report                  Verify the application in $ISSUE_BODY and print a Markdown report.
  import-issue <number>         Write the manifest from an application issue (uses the gh CLI).
  check                         Check the whole repository offline, including the signed snapshot.
  accept <slug> [--tier listed|reviewed]
                                Verify a project and record its listing.
  suspend <slug> --reason "…"   Mark a listing suspended.
  build [--ttl-days 45]         Write and sign the next snapshot.
  monitor                       Compare every listing with the chain; exit 1 if anything changed.
  keygen                        Create the snapshot signing key.

Options: --chain <id> (default 4663), --rpc <url>, --root <dir>, --key <file.pem>
The signing key is read from --key, $ACCUARD_REGISTRY_KEY, or ~/.accuard/registry/registry-ed25519.pem.
`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    chain: { type: 'string', default: '4663' },
    rpc: { type: 'string' },
    root: { type: 'string', default: process.cwd() },
    key: { type: 'string' },
    tier: { type: 'string', default: 'listed' },
    reason: { type: 'string' },
    'ttl-days': { type: 'string', default: '45' },
    help: { type: 'boolean', default: false },
  },
});

const [command, argument] = positionals;
const chainId = Number(values.chain);
const repo = new Repo(resolve(values.root));
const reader = () =>
  rpcReader(values.rpc ?? process.env['ACCUARD_REGISTRY_RPC'] ?? chainOf(chainId).rpcUrl);
const keyPath = () =>
  values.key ??
  process.env['ACCUARD_REGISTRY_KEY'] ??
  join(homedir(), '.accuard', 'registry', 'registry-ed25519.pem');

function fail(message: string): never {
  console.error(message);
  process.exit(1);
}

function entriesFor(chain: number): Entry[] {
  const manifests = repo.manifests(chain);
  const entries: Entry[] = [];
  for (const manifest of manifests) {
    const listing = repo.listing(chain, manifest.slug);
    if (!listing) continue;
    const { functions } = checkOffline(manifest, manifests);
    entries.push({ manifest, listing, functions });
  }
  return entries;
}

function printReport(report: Report): void {
  console.log(reportMarkdown(report));
}

async function verifyOne(manifest: Manifest, others: Manifest[]): Promise<Report> {
  return verifyManifest(manifest, { chain: reader(), others });
}

switch (values.help ? 'help' : command) {
  case 'verify': {
    if (!argument) fail('usage: verify <manifest.json>');
    const manifest = readManifest(resolve(argument));
    const report = await verifyOne(manifest, repo.manifests(manifest.chainId));
    printReport(report);
    process.exit(report.ok ? 0 : 1);
    break;
  }

  case 'verify-changed': {
    if (!argument) fail('usage: verify-changed <dir>');
    const other = new Repo(resolve(argument));
    let failed = false;
    let seen = 0;
    for (const id of Object.keys(CHAINS).map(Number)) {
      let incoming: Manifest[];
      try {
        incoming = other.manifests(id);
      } catch (error) {
        console.log(`### Malformed manifest\n\n❌ ${(error as Error).message}`);
        failed = true;
        continue;
      }
      for (const manifest of incoming) {
        const current = existsSync(repo.manifestPath(id, manifest.slug))
          ? repo.manifest(id, manifest.slug)
          : undefined;
        if (current && canonicalize(current) === canonicalize(manifest)) continue;
        seen += 1;
        const report = await verifyManifest(manifest, { chain: reader(), others: incoming });
        printReport(report);
        console.log('');
        if (!report.ok) failed = true;
      }
    }
    if (seen === 0 && !failed) console.log('No manifest was added or changed.');
    process.exit(failed ? 1 : 0);
    break;
  }

  case 'issue-report': {
    const body = process.env['ISSUE_BODY'];
    if (!body) fail('ISSUE_BODY is empty');
    let manifest: Manifest;
    try {
      const parsed = manifestSchema.safeParse(manifestFromIssue(body));
      if (!parsed.success) {
        const problems = parsed.error.issues
          .map((i) => `- \`${i.path.join('.') || '(root)'}\`: ${i.message}`)
          .join('\n');
        console.log(
          `### The application could not be read\n\n${problems}\n\nEdit the issue to fix these and the checks run again.`,
        );
        process.exit(0);
      }
      manifest = parsed.data;
    } catch (error) {
      console.log(`### The application could not be read\n\n${(error as Error).message}`);
      process.exit(0);
    }
    const report = await verifyOne(manifest, repo.manifests(manifest.chainId));
    printReport(report);
    console.log(
      report.ok
        ? '\nA maintainer will now review the application. Nothing more is needed from you.'
        : '\nFix the failed checks, then edit this issue (any edit) to run them again.',
    );
    console.log(
      `\n<details><summary>Manifest read from this issue</summary>\n\n\`\`\`json\n${JSON.stringify(manifest, null, 2)}\n\`\`\`\n\n</details>`,
    );
    break;
  }

  case 'import-issue': {
    if (!argument || !/^\d+$/.test(argument)) fail('usage: import-issue <number>');
    const { execFileSync } = await import('node:child_process');
    const body = execFileSync(
      'gh',
      ['issue', 'view', argument, '--json', 'body', '--jq', '.body'],
      {
        cwd: repo.root,
        encoding: 'utf8',
      },
    );
    const manifest = manifestSchema.parse(manifestFromIssue(body));
    console.log(`Wrote ${repo.writeManifest(manifest)}. Next: accept ${manifest.slug}`);
    break;
  }

  case 'check': {
    const problems: string[] = [];
    for (const id of Object.keys(CHAINS).map(Number)) {
      let manifests: Manifest[] = [];
      try {
        manifests = repo.manifests(id);
      } catch (error) {
        problems.push((error as Error).message);
        continue;
      }
      for (const manifest of manifests) {
        for (const c of checkOffline(manifest, manifests).checks) {
          if (c.level === 'fail') problems.push(`${manifest.slug}: ${c.message}`);
        }
      }
      for (const listing of repo.listings(id)) {
        if (!manifests.some((m) => m.slug === listing.slug)) {
          problems.push(`listings/${id}/${listing.slug}.json has no manifest`);
        }
      }
      const raw = repo.snapshot(id);
      if (raw === undefined) {
        problems.push(`registry/${chainOf(id).snapshot} is missing`);
        continue;
      }
      try {
        const payload = openSigned(raw, repo.trustedKeys());
        if (payload.chainId !== id) problems.push(`the snapshot is for chain ${payload.chainId}`);
        const expected = canonicalize(buildProjects(entriesFor(id)));
        if (canonicalize(payload.projects) !== expected) {
          problems.push(
            `registry/${chainOf(id).snapshot} does not match the manifests and listings: run build`,
          );
        }
        console.log(
          `chain ${id}: ${manifests.length} manifest(s), ${payload.projects.length} in snapshot #${payload.sequence}, expires ${payload.expiresAt}`,
        );
      } catch (error) {
        problems.push(`registry/${chainOf(id).snapshot}: ${(error as Error).message}`);
      }
    }
    if (problems.length > 0) fail(problems.map((p) => `✗ ${p}`).join('\n'));
    console.log('The repository is consistent.');
    break;
  }

  case 'accept': {
    if (!argument) fail('usage: accept <slug> [--tier listed|reviewed]');
    if (!(TIERS as readonly string[]).includes(values.tier)) fail('--tier is listed or reviewed');
    const manifest = repo.manifest(chainId, argument);
    const report = await verifyOne(manifest, repo.manifests(chainId));
    printReport(report);
    if (!report.ok) fail('\nNot accepted: a check failed.');
    const listing: Listing = {
      format: 'project-listing/1',
      slug: manifest.slug,
      chainId,
      manifestHash: manifestHash(manifest),
      tier: values.tier as Tier,
      status: 'active',
      reason: '',
      verifiedAt: new Date().toISOString(),
      contracts: report.contracts.map((c) => ({
        address: c.address,
        codeHash: c.codeHash,
        implementation: c.implementation,
        implementationCodeHash: c.implementationCodeHash,
        admin: c.admin,
      })),
    };
    console.log(`\nWrote ${repo.writeListing(listing)} (${listing.tier}). Next: build`);
    break;
  }

  case 'suspend': {
    if (!argument || !values.reason) fail('usage: suspend <slug> --reason "why"');
    const listing = repo.listing(chainId, argument) ?? fail(`${argument} has no listing`);
    repo.writeListing({ ...listing, status: 'suspended', reason: values.reason });
    console.log(`${argument} is suspended. Next: build`);
    break;
  }

  case 'build': {
    const path = keyPath();
    if (!existsSync(path)) fail(`no signing key at ${path}: run keygen, or pass --key`);
    const previous = repo.snapshot(chainId);
    const sequence =
      previous === undefined ? 1 : openSigned(previous, repo.trustedKeys()).sequence + 1;
    const payload = buildPayload({
      chainId,
      sequence,
      now: new Date(),
      ttlDays: Number(values['ttl-days']),
      entries: entriesFor(chainId),
    });
    const signed = signPayload(payload, readFileSync(path, 'utf8'));
    if (!repo.trustedKeys().includes(signed.signatures[0]!.publicKey)) {
      fail(`the key ${signed.signatures[0]!.publicKey} is not in registry/keys.json`);
    }
    writeJson(repo.snapshotPath(chainId), signed);
    console.log(
      `Signed snapshot #${sequence} for chain ${chainId}: ${payload.projects.length} project(s), expires ${payload.expiresAt}.`,
    );
    break;
  }

  case 'monitor': {
    const chain = reader();
    const findings: string[] = [];
    for (const listing of repo.listings(chainId)) {
      if (listing.status !== 'active') continue;
      for (const pinned of listing.contracts) {
        const now = await readContract(chain, pinned.address);
        const codeHash = now.code === '0x' ? null : keccak256(now.code);
        const implHash = now.implementationCode ? keccak256(now.implementationCode) : null;
        if (codeHash !== pinned.codeHash) {
          findings.push(`**${listing.slug}**: the code at \`${pinned.address}\` changed.`);
        } else if (
          now.implementation !== pinned.implementation ||
          implHash !== pinned.implementationCodeHash
        ) {
          findings.push(
            `**${listing.slug}**: the proxy \`${pinned.address}\` now points at \`${now.implementation ?? 'nothing'}\` (was \`${pinned.implementation ?? 'nothing'}\`).`,
          );
        }
      }
    }
    const raw = repo.snapshot(chainId);
    if (raw !== undefined) {
      const { expiresAt } = openSigned(raw, repo.trustedKeys());
      const days = (Date.parse(expiresAt) - Date.now()) / 86_400_000;
      if (days < 10) {
        findings.push(
          `The signed snapshot expires in ${Math.max(0, Math.floor(days))} day(s), on ${expiresAt}. Run \`build\` and push.`,
        );
      }
    }
    if (findings.length === 0) {
      console.log('Every active listing still matches the chain.');
      break;
    }
    console.log(
      `### Registry monitor: chain ${chainId}\n\n${findings.map((f) => `- ${f}`).join('\n')}\n\nSuspend an affected listing with \`pnpm registry suspend <slug> --reason "…"\`, then \`pnpm registry build\`.`,
    );
    process.exit(1);
    break;
  }

  case 'keygen': {
    const path = keyPath();
    if (existsSync(path)) fail(`${path} already exists; refusing to overwrite it`);
    const { privateKey } = generateKeyPairSync('ed25519');
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    chmodSync(path, 0o600);
    console.log(`Private key: ${path}\nPublic key:  ${publicKeyHex(privateKey)}`);
    console.log('Add the public key to registry/keys.json. Keep the private key off GitHub.');
    break;
  }

  default:
    console.log(HELP);
    if (command && command !== 'help' && !values.help) process.exit(1);
}
