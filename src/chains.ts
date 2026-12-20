/** The chains the registry lists projects on, and where each signed snapshot is written. */
export interface ChainConfig {
  id: number;
  name: string;
  rpcUrl: string;
  explorerUrl: string;
  /** File name of the signed snapshot under `registry/`. */
  snapshot: string;
}

export const CHAINS: Readonly<Record<number, ChainConfig>> = {
  4663: {
    id: 4663,
    name: 'Robinhood Chain',
    rpcUrl: 'https://rpc.mainnet.chain.robinhood.com',
    explorerUrl: 'https://robinhoodchain.blockscout.com',
    snapshot: 'robinhood-mainnet.json',
  },
};

export function chainOf(id: number): ChainConfig {
  const chain = CHAINS[id];
  if (!chain) throw new Error(`chain ${id} is not supported by the registry`);
  return chain;
}
