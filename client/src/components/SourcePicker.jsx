import { useRef, useState } from 'react';
import { collectFiles, isZip, PASTE_TYPES, pastedFile } from '../lib/files.js';

const folderProps = { webkitdirectory: '', directory: '' };

/**
 * State for choosing what to analyze: a folder, a .zip, or pasted code.
 * `run(withFiles, withZip)` calls the right API for the current choice.
 */
export function useSource() {
  const [mode, setMode] = useState('folder');
  const [picked, setPicked] = useState(null); // {kind: 'files'|'zip', files, zip, skipped, label}
  const [paste, setPaste] = useState({ type: 'rust', content: '' });

  async function pick(list, label) {
    const arr = [...list];
    if (arr.length === 1 && isZip(arr[0])) {
      setPicked({ kind: 'zip', zip: arr[0], label: `${arr[0].name} (${Math.ceil(arr[0].size / 1024)} KB)`, skipped: [] });
      return;
    }
    const r = await collectFiles(arr);
    setPicked({ kind: 'files', files: r.files, skipped: r.skipped, label: `${label}: ${r.files.length} scannable file(s)` });
  }

  function run(withFiles, withZip) {
    if (mode === 'paste') {
      if (!paste.content.trim()) throw new Error('Paste some code first.');
      return withFiles([pastedFile(paste.type, paste.content)]);
    }
    if (picked?.kind === 'zip') return withZip(picked.zip);
    if (picked?.files?.length) return withFiles(picked.files);
    throw new Error('Choose a folder, a .zip or files first.');
  }

  return { mode, setMode, picked, pick, paste, setPaste, run };
}

export function SourcePicker({ source, pasteTypes = PASTE_TYPES, placeholder = 'Paste a Solana program, client code or a manifest…' }) {
  const [dragging, setDragging] = useState(false);
  const folderInput = useRef(null);
  const zipInput = useRef(null);
  const { mode, setMode, picked, pick, paste, setPaste } = source;

  const onDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    if (e.dataTransfer.files.length) pick(e.dataTransfer.files, 'Dropped');
  };

  return (
    <>
      <div className="segmented" role="tablist" aria-label="What to analyze">
        {[['folder', 'Folder or .zip'], ['paste', 'Paste code']].map(([id, label]) => (
          <button key={id} role="tab" aria-selected={mode === id} className={mode === id ? 'on' : ''} onClick={() => setMode(id)} type="button">{label}</button>
        ))}
      </div>

      {mode === 'folder' ? (
        <div className={`dropzone ${dragging ? 'over' : ''}`} onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
          <p>Drop a <strong>.zip</strong> or files here, or</p>
          <div className="row">
            <button type="button" onClick={() => folderInput.current.click()}>Choose folder</button>
            <button type="button" onClick={() => zipInput.current.click()}>Choose .zip</button>
          </div>
          <input ref={folderInput} type="file" multiple hidden {...folderProps} onChange={(e) => e.target.files.length && pick(e.target.files, 'Folder')} />
          <input ref={zipInput} type="file" accept=".zip,application/zip" hidden onChange={(e) => e.target.files.length && pick(e.target.files, 'Zip')} />
          {picked && <p className="picked">{picked.label}{picked.skipped?.length ? ` · ${picked.skipped.length} skipped` : ''}</p>}
          <p className="muted small">Only Rust, JS/TS, manifests, lockfiles, .env and .json files are read; node_modules and build output are ignored. Code is analyzed in memory and never executed.</p>
        </div>
      ) : (
        <div className="paste">
          <label>File type
            <select value={paste.type} onChange={(e) => setPaste({ ...paste, type: e.target.value })}>
              {pasteTypes.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
          </label>
          <textarea spellCheck="false" rows={14} placeholder={placeholder} value={paste.content} onChange={(e) => setPaste({ ...paste, content: e.target.value })} aria-label="Code to analyze" />
        </div>
      )}
    </>
  );
}
