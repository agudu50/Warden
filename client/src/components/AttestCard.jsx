import { useCallback, useEffect, useState } from 'react';
import { getAttestations, getSignatureStatus, prepareAttestation } from '../lib/api.js';
import { base64ToBytes, explorerUrl, inspectAttestationTx, shortAddress, signAndSend } from '../lib/wallet.js';
import { useWallet, WalletButton } from './Wallet.jsx';

const NETWORKS = ['devnet', 'testnet', 'localnet', 'mainnet'];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/** Poll the signature until it is confirmed, failed, or ~40 s pass. */
async function confirm(signature, network) {
  for (let i = 0; i < 20; i++) {
    const { status } = await getSignatureStatus(signature, network);
    if (status?.error) throw new Error(`the transaction failed on-chain: ${status.error}`);
    if (status && ['confirmed', 'finalized'].includes(status.confirmationStatus)) return status;
    await wait(2000);
  }
  throw new Error(`not confirmed on ${network} yet. If your wallet is set to a different network, switch it to ${network} (Phantom: Settings → Developer Settings → Testnet Mode) and try again.`);
}

/**
 * Record an audit report on-chain with the connected wallet, and list the
 * wallet's attestations. Only hashes and severity counts go on-chain.
 */
export function AttestCard({ reports }) {
  const { wallet, account, address } = useWallet();
  const [network, setNetwork] = useState('devnet');
  const [list, setList] = useState({ loading: false, items: [], error: '', programId: '' });
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState(null); // {kind: 'ok'|'error', text, link?}

  const load = useCallback(async () => {
    if (!address) return;
    setList((l) => ({ ...l, loading: true, error: '' }));
    try {
      const r = await getAttestations(address, network);
      setList({ loading: false, items: r.attestations, error: '', programId: r.programId });
    } catch (err) {
      setList({ loading: false, items: [], error: err.message, programId: '' });
    }
  }, [address, network]);
  useEffect(() => { load(); }, [load]);

  async function attest(name) {
    setBusy(name);
    setMessage(null);
    try {
      const p = await prepareAttestation(address, name, network);
      if (p.alreadyAttested) {
        setMessage({ kind: 'ok', text: `This report is already attested by ${shortAddress(address)} on ${network}.`, link: explorerUrl('address', p.attestation, network) });
        return;
      }
      if (!account.chains?.includes(p.chain)) throw new Error(`${wallet.name} does not offer ${p.chain} for this account.`);
      const bytes = base64ToBytes(p.transaction);
      const check = inspectAttestationTx(bytes, { wallet: address, programId: p.programId, attestation: p.attestation });
      if (!check.ok) throw new Error(`Refusing to sign: ${check.reason}`);
      const signature = await signAndSend(wallet, account, p.chain, bytes);
      setMessage({ kind: 'ok', text: 'Sent. Waiting for confirmation…', link: explorerUrl('tx', signature, network) });
      await confirm(signature, network);
      setMessage({ kind: 'ok', text: `Attested on ${network}.`, link: explorerUrl('tx', signature, network) });
      load();
    } catch (err) {
      setMessage({ kind: 'error', text: err?.message ?? String(err) });
    } finally {
      setBusy('');
    }
  }

  const attested = new Set(list.items.map((a) => a.report).filter(Boolean));
  const pending = reports.filter((r) => !r.error && !attested.has(r.name)).slice(0, 10);

  return (
    <div className="card">
      <h2>On-chain attestations</h2>
      <p className="muted">
        Sign a record of an audit report with your wallet. The <code>warden-attest</code> program stores the SHA-256 of the
        report file, a hash of the commit and the finding counts per severity, never code or findings. Anyone can then verify
        that this wallet ran this check on this commit. Each attestation costs the account rent (about 0.002 SOL, refunded if you close it) plus the fee.
      </p>
      {!address ? (
        <div className="row"><WalletButton /><span className="muted small">Connect a wallet to attest reports.</span></div>
      ) : (
        <>
          <div className="row wrap">
            <label>Network
              <select value={network} onChange={(e) => setNetwork(e.target.value)}>
                {NETWORKS.map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
            </label>
            {network === 'mainnet' && <span className="warn small">Mainnet spends real SOL.</span>}
            <button type="button" onClick={load} disabled={list.loading}>Refresh</button>
          </div>
          {message && (
            <p className={message.kind === 'error' ? 'error' : 'pass-text'} role={message.kind === 'error' ? 'alert' : 'status'}>
              {message.text} {message.link && <a href={message.link} target="_blank" rel="noreferrer noopener">View in explorer</a>}
            </p>
          )}

          {pending.length > 0 && (
            <>
              <p className="label">Reports you can attest</p>
              <ul className="attest-list">
                {pending.map((r) => (
                  <li key={r.name}>
                    <span className={`pill ${r.verdict === 'PASS' ? 'pass' : 'blocked'}`}>{r.verdict}</span>
                    <code>{r.name}</code>
                    <button type="button" onClick={() => attest(r.name)} disabled={Boolean(busy)}>{busy === r.name ? 'Waiting for wallet…' : 'Attest'}</button>
                  </li>
                ))}
              </ul>
            </>
          )}

          <p className="label">Attested by {shortAddress(address)} on {network}</p>
          {list.loading ? <p className="muted">Loading…</p> : list.error ? <p className="error">{list.error}</p> : list.items.length === 0 ? (
            <p className="muted">None yet.</p>
          ) : (
            <ul className="attest-list">
              {list.items.map((a) => (
                <li key={a.address}>
                  <span className="muted small">{new Date(a.createdAt).toLocaleString()}</span>
                  {a.report ? <code>{a.report}</code> : <span className="muted small">report {a.reportHash.slice(0, 12)}… (not in this project)</span>}
                  <span className="small">{a.counts.critical} crit · {a.counts.high} high · {a.counts.medium} med</span>
                  <a href={explorerUrl('address', a.address, network)} target="_blank" rel="noreferrer noopener">explorer</a>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
