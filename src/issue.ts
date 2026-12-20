import { CHAINS } from './chains.ts';

/**
 * Turn the body of an "Apply for a listing" issue into a manifest-shaped object. The result is
 * untrusted until `manifestSchema` has parsed it.
 */
export function manifestFromIssue(body: string): Record<string, unknown> {
  const sections = new Map<string, string>();
  let heading: string | null = null;
  let lines: string[] = [];
  const flush = () => {
    if (heading !== null) {
      // A text area with `render` set arrives wrapped in a code fence; drop the fence lines.
      const text = lines
        .filter((l) => !/^\s*```/.test(l))
        .join('\n')
        .trim();
      sections.set(heading, text === '_No response_' ? '' : text);
    }
  };
  for (const line of body.replace(/\r\n/g, '\n').split('\n')) {
    const m = /^### (.+?)\s*$/.exec(line);
    if (m) {
      flush();
      heading = m[1]!.toLowerCase();
      lines = [];
    } else {
      lines.push(line);
    }
  }
  flush();
  const get = (name: string) => sections.get(name) ?? '';

  // The form asks for a chain only when the registry covers more than one.
  const chainText = get('chain');
  const chains = Object.values(CHAINS);
  const chain =
    chainText === '' && chains.length === 1
      ? chains[0]
      : chains.find((c) => chainText.includes(String(c.id)));

  return {
    format: 'project-manifest/1',
    slug: get('slug'),
    name: get('project name'),
    category: get('category').toLowerCase(),
    website: get('website'),
    description: get('description').replace(/\s+/g, ' '),
    chainId: chain?.id ?? 0,
    securityContact: get('security contact'),
    contracts: parseContracts(get('contracts')),
    audits: get('audits')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const [firm, url] = split(l);
        return { firm, url };
      }),
    controlProofs: get('control proofs')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const [contract, signer, signature] = l.split('|').map((p) => p.trim());
        return { contract: contract ?? '', signer: signer ?? '', signature: signature ?? '' };
      }),
  };
}

function split(line: string): [string, string] {
  const at = line.indexOf('|');
  return at === -1 ? [line.trim(), ''] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
}

/**
 * One contract per block. A line that starts with `0x` begins a contract (`address | label`);
 * the lines under it are its functions (`signature | description`).
 */
export function parseContracts(text: string): unknown[] {
  const contracts: { address: string; label: string; functions: unknown[] }[] = [];
  for (const raw of text.split('\n')) {
    const line = raw
      .replace(/^[\s`*-]+/, '')
      .replace(/`/g, '')
      .trim();
    if (!line) continue;
    const [left, right] = split(line);
    if (/^0x[0-9a-fA-F]{40}$/.test(left)) {
      contracts.push({ address: left, label: right, functions: [] });
    } else {
      const current = contracts.at(-1);
      if (!current) throw new Error(`"${line}" comes before any contract address`);
      current.functions.push({ signature: left, description: right });
    }
  }
  return contracts;
}
