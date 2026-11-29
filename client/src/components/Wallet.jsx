import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { connectWallet, disconnectWallet, onWalletChange, rememberedWallet, rememberWallet, shortAddress, watchWallets } from '../lib/wallet.js';

const WalletContext = createContext(null);

export function WalletProvider({ children }) {
  const [wallets, setWallets] = useState([]);
  const [wallet, setWallet] = useState(null);
  const [account, setAccount] = useState(null);
  const [error, setError] = useState('');
  const [restoring, setRestoring] = useState(() => Boolean(rememberedWallet()));
  const tried = useRef(false);

  useEffect(() => watchWallets(setWallets), []);

  // Reconnect the wallet chosen on an earlier page (e.g. the landing page) without a prompt.
  useEffect(() => {
    const name = rememberedWallet();
    if (tried.current || !name) return undefined;
    const w = wallets.find((x) => x.name === name);
    if (!w) {
      // Wallet extensions register within a moment of page load; stop waiting after that.
      const t = setTimeout(() => setRestoring(false), 1500);
      return () => clearTimeout(t);
    }
    tried.current = true;
    connectWallet(w, { silent: true })
      .then((a) => {
        if (a) {
          setWallet(w);
          setAccount(a);
        }
      })
      .catch(() => {})
      .finally(() => setRestoring(false));
    return undefined;
  }, [wallets]);

  useEffect(() => {
    if (!wallet) return undefined;
    return onWalletChange(wallet, () => {
      const next = wallet.accounts?.[0] ?? null;
      setAccount(next);
      if (!next) setWallet(null);
    });
  }, [wallet]);

  const connect = useCallback(async (w) => {
    setError('');
    try {
      const a = await connectWallet(w);
      setWallet(w);
      setAccount(a);
      rememberWallet(w.name);
      return a;
    } catch (err) {
      setError(err?.message ?? 'Connection was rejected.');
      return null;
    }
  }, []);

  const disconnect = useCallback(async () => {
    try {
      await disconnectWallet(wallet);
    } finally {
      rememberWallet(null);
      setWallet(null);
      setAccount(null);
    }
  }, [wallet]);

  return (
    <WalletContext.Provider value={{ wallets, wallet, account, address: account?.address ?? null, error, restoring, connect, disconnect }}>
      {children}
    </WalletContext.Provider>
  );
}

export const useWallet = () => useContext(WalletContext);

export function WalletButton() {
  const { wallets, wallet, address, error, connect, disconnect } = useWallet();
  const [open, setOpen] = useState(false);

  if (address) {
    return (
      <div className="wallet">
        {wallet.icon && <img src={wallet.icon} alt="" width="18" height="18" />}
        <code title={address}>{shortAddress(address)}</code>
        <button type="button" onClick={disconnect}>Disconnect</button>
      </div>
    );
  }
  if (!wallets.length) {
    return (
      <a className="button wallet-link" href="https://phantom.com/download" target="_blank" rel="noreferrer noopener" title="No Solana wallet extension detected">
        Get Phantom
      </a>
    );
  }
  const phantom = wallets.find((w) => /phantom/i.test(w.name));
  return (
    <div className="wallet">
      {wallets.length === 1 || (phantom && !open) ? (
        <button type="button" className="primary" onClick={() => connect(phantom ?? wallets[0])}>Connect {(phantom ?? wallets[0]).name}</button>
      ) : null}
      {wallets.length > 1 && (
        open ? (
          <div className="wallet-menu" role="menu">
            {wallets.map((w) => (
              <button key={w.name} type="button" role="menuitem" onClick={() => { setOpen(false); connect(w); }}>
                {w.icon && <img src={w.icon} alt="" width="16" height="16" />} {w.name}
              </button>
            ))}
          </div>
        ) : <button type="button" className="link" onClick={() => setOpen(true)}>Other wallets</button>
      )}
      {error && <span className="error small" role="alert">{error}</span>}
    </div>
  );
}
