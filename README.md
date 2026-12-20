# Accuard Registry

**Verified contracts on Robinhood Chain that AI-agent firewalls can recognise.**

[![CI](https://github.com/accuard-team/accuard-registry/actions/workflows/ci.yml/badge.svg)](https://github.com/accuard-team/accuard-registry/actions/workflows/ci.yml)

[Accuard](https://github.com/accuard-team/accuard) is a firewall between an AI agent and its
wallet. By default an agent it protects may only call contracts its owner listed by hand. This
registry is the shared list: a project applies once, the checks here confirm the contracts are
its own, and every Accuard firewall whose owner opts in can then recognise them.

Chain: Robinhood Chain mainnet, chain ID 4663.

> **A listing says who a contract is. It does not say the contract is safe.** It is not an
> audit. Listed code is not reviewed for bugs unless the tier says `reviewed`, and even then
> the firewall's own limits, simulation and threat feed still decide every transaction.

## What a listing does

For an agent whose owner turned the registry on:

- The agent may call a listed contract through **the functions the listing declares**, without
  the owner adding the contract to their allowlist by hand.
- Nothing else changes. A listed contract is **not** a trusted recipient or spender. Spending
  limits, address rules, provenance checks, the threat feed and simulation all still apply.
- A function the listing does not declare is blocked.
- Token transfers, approvals, upgrades and ownership changes can never be listed.

For everyone else, nothing: the registry is off unless an owner turns it on.

## Apply

### 1. Publish the proof file

Serve this at `https://<your website>/.well-known/accuard.json`. It is how we know the
application comes from the project and not from someone using its name.

```json
{
  "projects": [
    {
      "slug": "example-staking",
      "chainId": 4663,
      "contracts": [
        "0x1111111111111111111111111111111111111111",
        "0x2222222222222222222222222222222222222222"
      ]
    }
  ]
}
```

It must be served over https from the exact host in your application, without a redirect.

### 2. Send the application

Either way works, and both run the same checks.

- **The form:** [open an application](https://github.com/accuard-team/accuard-registry/issues/new?template=apply.yml).
  The checks run in about a minute and answer in a comment. Edit the issue to run them again.
- **A pull request:** add one file, `projects/4663/<slug>.json`. See
  [`examples/accuard.json`](examples/accuard.json) for the format. You can run the checks
  yourself first:

  ```sh
  pnpm install
  pnpm registry verify projects/4663/<slug>.json
  ```

### 3. Wait for a maintainer

When the checks pass, a maintainer looks at the application, records the listing and signs a
new snapshot. Your project is then in the registry.

### Optional: prove you control the contracts

The proof file shows you control the website. To also show you control a contract, sign this
exact text with the contract's `owner()` or proxy admin (a wallet or a Safe; ERC-1271 works):

```text
Accuard registry application
Project: <slug>
Chain: 4663
Contract: <contract address, lower case>
```

Add it to the application as `contract | signer | signature`. It is not required, and it
makes review faster.

## What is checked

| Check       | What it confirms                                                                                             | If it fails               |
| ----------- | ------------------------------------------------------------------------------------------------------------ | ------------------------- |
| `domain`    | Your website's proof file lists every contract in the application.                                           | Rejected                  |
| `code`      | Each address is a contract on chain 4663. Its code hash is recorded.                                         | Rejected                  |
| `proxy`     | Proxies (EIP-1967, beacon, EIP-1167) are followed; the implementation, its code hash and admin are recorded. | Noted for review          |
| `functions` | Each declared function parses, and none is a token, approval, upgrade or ownership function.                 | Rejected                  |
| `selectors` | Each declared function's selector appears in the contract's code.                                            | Noted for review          |
| `name`      | The name is not the same as, or a look-alike of, another listing or a reserved name.                         | Rejected                  |
| `contracts` | No contract is claimed by two projects.                                                                      | Rejected                  |
| `control`   | If given, the signature is from the contract's owner or admin and is for this application.                   | Rejected if given and bad |

What is **not** checked automatically: whether the contract's code is correct, honest or safe
to use. Do your own review.

## Tiers

- **`listed`**: every automated check passed and a maintainer accepted the application.
- **`reviewed`**: a person also reviewed the project. Firewalls accept only `reviewed`
  listings unless their owner lowers the bar.

## Staying listed

- Every six hours a job compares each listed contract with the chain. If the code changed, or
  a proxy points at a new implementation, the maintainers are alerted and the listing is
  **suspended** until it is verified again.
- A suspended listing stays in the snapshot so its name still shows, but it allows nothing.
- Editing your manifest takes you out of the next snapshot until the new version is verified.
- Each snapshot expires 45 days after it is signed. A firewall holding an expired snapshot
  treats the registry as empty, so a firewall that cannot update fails closed.

Between a contract changing and the maintainers suspending it there is a gap of up to a few
hours. A firewall's simulation and spending limits are what protect an agent in that gap.

## Use the registry in a firewall

Download the signed snapshot:

```sh
curl -fsSLO https://raw.githubusercontent.com/accuard-team/accuard-registry/main/registry/robinhood-mainnet.json
```

Turn it on in the agent's policy, pinning the registry's public key:

```json
"projects": {
  "enabled": true,
  "registryKeys": ["bb457edefc9a089d8ee05f6cc819133b3ea543804ee3f462a8d067b8f4914194"],
  "minTier": "reviewed",
  "categories": [],
  "projects": []
}
```

`categories` and `projects` narrow what is accepted; empty means any. Then give the snapshot
to the firewall: `projectRegistry: "./robinhood-mainnet.json"` in the SDK options, or in the
agent's entry in the API server's config. Lookups happen on your machine. The firewall never
asks a server about an address.

The snapshot is signed with Ed25519 over its canonical JSON. The keys are in
[`registry/keys.json`](registry/keys.json). A snapshot that was edited after signing, or that
another key signed, is refused. Refresh the file at least every few weeks.

## How the repository is laid out

```text
projects/<chainId>/<slug>.json   what a project submitted
listings/<chainId>/<slug>.json   the maintainers' record: verified code hashes, tier, status
registry/robinhood-mainnet.json  the signed snapshot firewalls download
registry/keys.json               the public keys that sign snapshots
src/                             the checks, the snapshot builder and the CLI
```

CI fails if the signed snapshot does not match the manifests and listings, so the file
firewalls download always reflects what is in this repository.

## For maintainers

```sh
pnpm registry import-issue 12          # write the manifest from application issue #12
pnpm registry accept <slug>            # run the checks and record the listing (--tier reviewed)
pnpm registry suspend <slug> --reason "implementation changed"
pnpm registry build                    # sign the next snapshot
pnpm check                             # the repository is consistent
```

The signing key never goes on GitHub. `build` reads it from `--key`, `$ACCUARD_REGISTRY_KEY`
or `~/.accuard/registry/registry-ed25519.pem`.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
