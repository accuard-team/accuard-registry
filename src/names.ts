/**
 * What a name looks like to a hurried reader: lower case, letters and digits only, with the
 * usual look-alikes folded together. Two projects with the same skeleton cannot both be listed.
 */
export function skeleton(text: string): string {
  return text
    .normalize('NFKD')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .replace(/0/g, 'o')
    .replace(/[1i]/g, 'l')
    .replace(/5/g, 's')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm');
}

/** Names nobody may use or imitate, with the one slug allowed to carry each. */
const RESERVED: readonly { name: string; slug: string }[] = [
  { name: 'accuard', slug: 'accuard' },
  { name: 'robinhood', slug: 'robinhood' },
];

/** The reserved name that `name` contains or imitates, unless `slug` is the one allowed to. */
export function reservedName(name: string, slug: string): string | undefined {
  const s = skeleton(name);
  return RESERVED.find((r) => s.includes(skeleton(r.name)) && r.slug !== slug)?.name;
}
