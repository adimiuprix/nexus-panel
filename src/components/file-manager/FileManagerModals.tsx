import { useEffect, useRef, useState, type DragEvent, type FormEvent, type ReactNode } from 'react';
import type { FileEntry } from '../../types/nexus';
import { formatBytes } from '../../utils/nexusRules';
import { FaIcon } from '../FaIcon';
import { ActionButton, CheckboxField } from '../ui';

interface FmModalFrameProps {
  open: boolean;
  title: ReactNode;
  subtitle?: ReactNode;
  maxWidthClass?: string;
  onClose: () => void;
  children: ReactNode;
}

export function FmModalFrame({
  open,
  title,
  subtitle,
  maxWidthClass = 'max-w-lg',
  onClose,
  children,
}: FmModalFrameProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`w-full ${maxWidthClass} rounded-2xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] shadow-2xl overflow-hidden flex flex-col max-h-[90vh]`}
      >
        <div className="px-5 py-4 border-b border-stone-200 dark:border-white/[0.08] flex items-start justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <h3 className="text-base font-semibold text-stone-900 dark:text-[#F3F1EE] truncate">
              {title}
            </h3>
            {subtitle && (
              <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-0.5 truncate">
                {subtitle}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-lg text-stone-500 dark:text-[#8E8D8A] hover:text-stone-900 dark:hover:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] cursor-pointer shrink-0"
          >
            <FaIcon icon="xmark" className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto flex-1">{children}</div>
      </div>
    </div>
  );
}

const INPUT_CLASS =
  'w-full px-3 py-2 text-sm font-mono rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]';

/* 1. New File / Folder Modal */
export function CreateEntryModal({
  open,
  type,
  currentPath,
  onClose,
  onSubmit,
}: {
  open: boolean;
  type: 'file' | 'dir';
  currentPath: string;
  onClose: () => void;
  onSubmit: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) setName('');
  }, [open, type]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSubmitting(true);
    await onSubmit(name.trim());
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={open}
      title={type === 'file' ? 'New File' : 'New Folder'}
      subtitle={
        <>
          Create inside <span className="font-mono">{currentPath}</span>
        </>
      }
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label
            htmlFor="fm-create-name"
            className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1.5"
          >
            {type === 'file' ? 'New File Name:' : 'New Folder Name:'}
          </label>
          <input
            id="fm-create-name"
            type="text"
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={type === 'file' ? 'index.php' : 'assets'}
            className={INPUT_CLASS}
          />
        </div>
        <div className="text-xs text-stone-500 dark:text-[#8E8D8A]">
          New {type === 'file' ? 'file' : 'folder'} will be created in:{' '}
          <span className="font-mono text-stone-800 dark:text-[#F3F1EE]">{currentPath}</span>
        </div>
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            type="submit"
            variant="primary"
            size="sm"
            disabled={!name.trim() || submitting}
          >
            {submitting ? 'Creating...' : type === 'file' ? 'Create New File' : 'Create New Folder'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 2. Rename Modal */
export function RenameModal({
  entry,
  onClose,
  onSubmit,
}: {
  entry: FileEntry | null;
  onClose: () => void;
  onSubmit: (newName: string) => Promise<void>;
}) {
  const [newName, setNewName] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (entry) setNewName(entry.name);
  }, [entry]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setSubmitting(true);
    await onSubmit(newName.trim());
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={Boolean(entry)}
      title="Rename"
      subtitle={entry ? <span className="font-mono">{entry.path}</span> : undefined}
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label
            htmlFor="fm-rename-input"
            className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1.5"
          >
            New File Name:
          </label>
          <input
            id="fm-rename-input"
            type="text"
            autoFocus
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            className={INPUT_CLASS}
          />
        </div>
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            type="submit"
            variant="primary"
            size="sm"
            disabled={!newName.trim() || submitting}
          >
            {submitting ? 'Renaming...' : 'Rename File'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 3. Copy / Move Modal */
export function TransferModal({
  mode,
  selectedEntries,
  currentPath,
  onClose,
  onSubmit,
}: {
  mode: 'copy' | 'move' | null;
  selectedEntries: FileEntry[];
  currentPath: string;
  onClose: () => void;
  onSubmit: (targetDir: string) => Promise<void>;
}) {
  const [targetDir, setTargetDir] = useState(currentPath);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (mode) setTargetDir(currentPath);
  }, [mode, currentPath]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!targetDir.trim()) return;
    setSubmitting(true);
    await onSubmit(targetDir.trim());
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={Boolean(mode)}
      title={mode === 'copy' ? 'Copy' : 'Move'}
      subtitle={`${selectedEntries.length} selected item(s) from ${currentPath}`}
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#1D1D20] p-3 max-h-28 overflow-y-auto space-y-1">
          {selectedEntries.map((item) => (
            <div key={item.path} className="text-xs font-mono text-stone-700 dark:text-[#D5D3CE] truncate">
              {item.path}
            </div>
          ))}
        </div>
        <div>
          <label
            htmlFor="fm-transfer-dest"
            className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1.5"
          >
            Enter the file path that you want to {mode === 'copy' ? 'copy' : 'move'} the selected item(s) to:
          </label>
          <input
            id="fm-transfer-dest"
            type="text"
            autoFocus
            value={targetDir}
            onChange={(e) => setTargetDir(e.target.value)}
            placeholder="/var/www"
            className={INPUT_CLASS}
          />
        </div>
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            type="submit"
            variant="primary"
            size="sm"
            disabled={!targetDir.trim() || submitting}
          >
            {submitting
              ? mode === 'copy'
                ? 'Copying...'
                : 'Moving...'
              : mode === 'copy'
                ? 'Copy File(s)'
                : 'Move File(s)'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 4. Upload Modal */
interface QueuedUploadFile {
  name: string;
  sizeBytes: number;
  contentBase64: string;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function UploadModal({
  open,
  currentPath,
  onClose,
  onSubmit,
}: {
  open: boolean;
  currentPath: string;
  onClose: () => void;
  onSubmit: (files: QueuedUploadFile[]) => Promise<void>;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [queued, setQueued] = useState<QueuedUploadFile[]>([]);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);

  useEffect(() => {
    if (open) setQueued([]);
  }, [open]);

  const readFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const loaded: QueuedUploadFile[] = [];
    for (const file of Array.from(fileList)) {
      const buffer = await file.arrayBuffer().catch(() => new ArrayBuffer(0));
      loaded.push({
        name: file.name,
        sizeBytes: file.size,
        contentBase64: arrayBufferToBase64(buffer),
      });
    }
    setQueued((prev) => {
      const map = new Map(prev.map((f) => [f.name, f]));
      for (const item of loaded) map.set(item.name, item);
      return Array.from(map.values());
    });
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    await readFiles(e.dataTransfer.files);
  };

  const handleUpload = async () => {
    if (queued.length === 0) return;
    setUploading(true);
    await onSubmit(queued);
    setUploading(false);
  };

  return (
    <FmModalFrame
      open={open}
      title="Upload Files"
      subtitle={
        <>
          Uploading to <span className="font-mono">{currentPath}</span>
        </>
      }
      onClose={onClose}
    >
      <div className="space-y-4">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`rounded-2xl border-2 border-dashed p-6 text-center transition-colors ${
            dragging
              ? 'border-[#EA4C18] bg-[#EA4C18]/10'
              : 'border-stone-300 dark:border-white/[0.15] bg-stone-50 dark:bg-[#0E0E10]'
          }`}
        >
          <FaIcon icon="upload" className="w-6 h-6 mx-auto text-[#EA4C18] mb-2" />
          <p className="text-sm font-medium text-stone-800 dark:text-[#F3F1EE]">
            Drop files here to start uploading
          </p>
          <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-1">
            Or select files from your computer
          </p>
          <input
            ref={inputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => readFiles(e.target.files)}
          />
          <div className="mt-3">
            <ActionButton
              variant="secondary"
              size="sm"
              onClick={() => inputRef.current?.click()}
            >
              Select File
            </ActionButton>
          </div>
        </div>

        {queued.length > 0 && (
          <div className="rounded-xl border border-stone-200 dark:border-white/[0.08] divide-y divide-stone-200 dark:divide-white/[0.06] max-h-40 overflow-y-auto">
            {queued.map((file) => (
              <div
                key={file.name}
                className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
              >
                <span className="font-mono text-stone-800 dark:text-[#F3F1EE] truncate">
                  {file.name}
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="font-mono tabular-nums text-stone-500 dark:text-[#8E8D8A]">
                    {formatBytes(file.sizeBytes)}
                  </span>
                  <button
                    type="button"
                    onClick={() => setQueued((prev) => prev.filter((f) => f.name !== file.name))}
                    className="text-stone-400 hover:text-red-500 cursor-pointer"
                    aria-label={`Remove ${file.name}`}
                  >
                    <FaIcon icon="xmark" className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            variant="primary"
            size="sm"
            disabled={queued.length === 0 || uploading}
            onClick={handleUpload}
          >
            {uploading ? 'Uploading...' : `Upload ${queued.length > 0 ? `(${queued.length})` : ''}`}
          </ActionButton>
        </div>
      </div>
    </FmModalFrame>
  );
}

/* 5. Delete Confirmation Modal (with cPanel Trash vs Permanent option) */
export function DeleteFilesModal({
  open,
  entries,
  inTrash,
  onClose,
  onConfirm,
}: {
  open: boolean;
  entries: FileEntry[];
  inTrash: boolean;
  onClose: () => void;
  onConfirm: (permanent: boolean) => Promise<void>;
}) {
  const [skipTrash, setSkipTrash] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) setSkipTrash(inTrash);
  }, [open, inTrash]);

  const handleConfirm = async () => {
    setSubmitting(true);
    await onConfirm(inTrash || skipTrash);
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={open}
      title="Delete"
      subtitle="Confirm deletion of selected filesystem item(s)"
      onClose={onClose}
    >
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-xl bg-red-50 dark:bg-red-950/60 text-red-600 dark:text-red-400 flex items-center justify-center shrink-0">
            <FaIcon icon="triangle-exclamation" className="w-4 h-4" />
          </div>
          <div className="min-w-0 flex-1 text-sm text-stone-700 dark:text-[#D5D3CE]">
            {inTrash
              ? 'Are you sure you want to permanently delete the following item(s) from Trash?'
              : 'Are you sure you want to move the following item(s) to the trash?'}
          </div>
        </div>

        <div className="rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#1D1D20] p-3 max-h-32 overflow-y-auto space-y-1">
          {entries.map((entry) => (
            <div key={entry.path} className="text-xs font-mono text-stone-800 dark:text-[#F3F1EE] truncate">
              {entry.path}
            </div>
          ))}
        </div>

        {!inTrash && (
          <CheckboxField
            id="fm-skip-trash"
            checked={skipTrash}
            onChange={(e) => setSkipTrash(e.target.checked)}
            label="Skip the trash and permanently delete the files"
          />
        )}

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            variant="danger"
            size="sm"
            disabled={submitting}
            onClick={handleConfirm}
          >
            {submitting ? 'Deleting...' : 'Confirm'}
          </ActionButton>
        </div>
      </div>
    </FmModalFrame>
  );
}

/* 6. Change Permissions Modal (cPanel 3x3 POSIX matrix) */
function parseOctalBits(octal: string) {
  const clean = octal.replace(/^0+/, '').padStart(3, '0').slice(-3);
  const [u = 6, g = 4, w = 4] = clean.split('').map((c) => Number.parseInt(c, 8) || 0);
  return {
    ur: Boolean(u & 4),
    uw: Boolean(u & 2),
    ux: Boolean(u & 1),
    gr: Boolean(g & 4),
    gw: Boolean(g & 2),
    gx: Boolean(g & 1),
    wr: Boolean(w & 4),
    ww: Boolean(w & 2),
    wx: Boolean(w & 1),
  };
}

export function PermissionsModal({
  open,
  entries,
  onClose,
  onSubmit,
}: {
  open: boolean;
  entries: FileEntry[];
  onClose: () => void;
  onSubmit: (octal: string) => Promise<void>;
}) {
  const initialPerm = entries[0]?.permissions ?? '0644';
  const [octal, setOctal] = useState(initialPerm);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) setOctal(entries[0]?.permissions ?? '0644');
  }, [open, entries]);

  const bits = parseOctalBits(octal);

  const toggleBit = (
    group: 'u' | 'g' | 'w',
    bit: 4 | 2 | 1,
  ) => {
    const clean = octal.replace(/^0+/, '').padStart(3, '0').slice(-3);
    const digits = clean.split('').map((c) => Number.parseInt(c, 8) || 0);
    const idx = group === 'u' ? 0 : group === 'g' ? 1 : 2;
    digits[idx] = digits[idx] ^ bit;
    setOctal(`0${digits.join('')}`);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    await onSubmit(octal);
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={open}
      title="Change Permissions"
      subtitle={
        entries.length === 1 ? (
          <span className="font-mono">{entries[0].path}</span>
        ) : (
          `${entries.length} selected items`
        )
      }
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="rounded-xl border border-stone-200 dark:border-white/[0.08] overflow-hidden">
          <table className="w-full text-xs text-center border-collapse">
            <thead>
              <tr className="bg-stone-50 dark:bg-[#1D1D20] border-b border-stone-200 dark:border-white/[0.08] text-stone-600 dark:text-[#B8B6B2]">
                <th className="py-2.5 px-3 text-left font-semibold">Mode</th>
                <th className="py-2.5 px-3 font-semibold">User</th>
                <th className="py-2.5 px-3 font-semibold">Group</th>
                <th className="py-2.5 px-3 font-semibold">World</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-100 dark:divide-white/[0.06]">
              <tr>
                <td className="py-2.5 px-3 text-left font-medium text-stone-700 dark:text-[#D5D3CE]">
                  Read
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="User Read"
                    checked={bits.ur}
                    onChange={() => toggleBit('u', 4)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="Group Read"
                    checked={bits.gr}
                    onChange={() => toggleBit('g', 4)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="World Read"
                    checked={bits.wr}
                    onChange={() => toggleBit('w', 4)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 text-left font-medium text-stone-700 dark:text-[#D5D3CE]">
                  Write
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="User Write"
                    checked={bits.uw}
                    onChange={() => toggleBit('u', 2)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="Group Write"
                    checked={bits.gw}
                    onChange={() => toggleBit('g', 2)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="World Write"
                    checked={bits.ww}
                    onChange={() => toggleBit('w', 2)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 text-left font-medium text-stone-700 dark:text-[#D5D3CE]">
                  Execute
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="User Execute"
                    checked={bits.ux}
                    onChange={() => toggleBit('u', 1)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="Group Execute"
                    checked={bits.gx}
                    onChange={() => toggleBit('g', 1)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
                <td className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    aria-label="World Execute"
                    checked={bits.wx}
                    onChange={() => toggleBit('w', 1)}
                    className="w-4 h-4 accent-[#EA4C18] cursor-pointer"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between gap-3">
          <label
            htmlFor="fm-chmod-octal"
            className="text-xs font-medium text-stone-600 dark:text-[#B8B6B2]"
          >
            Octal Permission Mode:
          </label>
          <input
            id="fm-chmod-octal"
            type="text"
            value={octal}
            onChange={(e) => setOctal(e.target.value)}
            className="w-28 px-3 py-1.5 text-sm font-mono tabular-nums text-center rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE]"
          />
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton type="submit" variant="primary" size="sm" disabled={submitting}>
            {submitting ? 'Applying...' : 'Change Permissions'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 7. Compress Modal */
export function CompressModal({
  open,
  entries,
  currentPath,
  onClose,
  onSubmit,
}: {
  open: boolean;
  entries: FileEntry[];
  currentPath: string;
  onClose: () => void;
  onSubmit: (archiveName: string, format: 'zip' | 'tar.gz') => Promise<void>;
}) {
  const [format, setFormat] = useState<'zip' | 'tar.gz'>('zip');
  const [archiveName, setArchiveName] = useState('archive');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) {
      setFormat('zip');
      setArchiveName(entries.length === 1 ? entries[0].name : 'archive');
    }
  }, [open, entries]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!archiveName.trim()) return;
    setSubmitting(true);
    await onSubmit(archiveName.trim(), format);
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={open}
      title="Compress"
      subtitle={`Create archive inside ${currentPath}`}
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="space-y-2">
          <div className="text-xs font-medium text-stone-600 dark:text-[#B8B6B2]">
            Compression Type:
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <label className="flex items-center gap-2 p-2.5 rounded-xl border border-stone-200 dark:border-white/[0.1] cursor-pointer text-xs">
              <input
                type="radio"
                name="compress-format"
                checked={format === 'zip'}
                onChange={() => setFormat('zip')}
                className="accent-[#EA4C18]"
              />
              <span>Zip Archive (.zip)</span>
            </label>
            <label className="flex items-center gap-2 p-2.5 rounded-xl border border-stone-200 dark:border-white/[0.1] cursor-pointer text-xs">
              <input
                type="radio"
                name="compress-format"
                checked={format === 'tar.gz'}
                onChange={() => setFormat('tar.gz')}
                className="accent-[#EA4C18]"
              />
              <span>GZiped Tar (.tar.gz)</span>
            </label>
          </div>
        </div>

        <div>
          <label
            htmlFor="fm-compress-name"
            className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1.5"
          >
            Archive File Name:
          </label>
          <div className="flex items-center gap-2">
            <input
              id="fm-compress-name"
              type="text"
              value={archiveName}
              onChange={(e) => setArchiveName(e.target.value)}
              className={INPUT_CLASS}
            />
            <span className="text-xs font-mono text-stone-500 dark:text-[#8E8D8A] shrink-0">
              .{format}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton type="submit" variant="primary" size="sm" disabled={submitting}>
            {submitting ? 'Compressing...' : 'Compress File(s)'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 8. Extract Modal */
export function ExtractModal({
  entry,
  currentPath,
  onClose,
  onSubmit,
}: {
  entry: FileEntry | null;
  currentPath: string;
  onClose: () => void;
  onSubmit: (targetDir: string) => Promise<void>;
}) {
  const [targetDir, setTargetDir] = useState(currentPath);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (entry) setTargetDir(currentPath);
  }, [entry, currentPath]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!targetDir.trim()) return;
    setSubmitting(true);
    await onSubmit(targetDir.trim());
    setSubmitting(false);
  };

  return (
    <FmModalFrame
      open={Boolean(entry)}
      title="Extract"
      subtitle={entry ? <span className="font-mono">{entry.path}</span> : undefined}
      onClose={onClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label
            htmlFor="fm-extract-dir"
            className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1.5"
          >
            Enter the path to extract the archive contents into:
          </label>
          <input
            id="fm-extract-dir"
            type="text"
            value={targetDir}
            onChange={(e) => setTargetDir(e.target.value)}
            className={INPUT_CLASS}
          />
        </div>
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton type="submit" variant="primary" size="sm" disabled={submitting}>
            {submitting ? 'Extracting...' : 'Extract File(s)'}
          </ActionButton>
        </div>
      </form>
    </FmModalFrame>
  );
}

/* 9. Code Editor Modal Dialog */
export function CodeEditorModal({
  entry,
  onClose,
  onSave,
}: {
  entry: FileEntry | null;
  onClose: () => void;
  onSave: (content: string, closeAfter: boolean) => Promise<void>;
}) {
  const [draft, setDraft] = useState('');
  const [encoding, setEncoding] = useState('utf-8');
  const [saving, setSaving] = useState(false);
  const [savedFlag, setSavedFlag] = useState(false);

  useEffect(() => {
    if (entry) {
      setDraft(entry.content ?? '');
      setSavedFlag(false);
    }
  }, [entry]);

  const lines = draft.split('\n');

  const handleSave = async (closeAfter: boolean) => {
    setSaving(true);
    setSavedFlag(false);
    await onSave(draft, closeAfter);
    setSaving(false);
    if (!closeAfter) {
      setSavedFlag(true);
      setTimeout(() => setSavedFlag(false), 2500);
    }
  };

  return (
    <FmModalFrame
      open={Boolean(entry)}
      title={
        <span className="inline-flex items-center gap-2 font-mono text-sm">
          <FaIcon icon="file-code" className="w-4 h-4 text-[#EA4C18]" />
          {entry?.path}
        </span>
      }
      subtitle={`Encoding: ${encoding.toUpperCase()} · ${lines.length} lines · ${formatBytes(draft.length)}`}
      maxWidthClass="max-w-5xl"
      onClose={onClose}
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="fm-editor-encoding" className="text-stone-500 dark:text-[#8E8D8A]">
              Encoding:
            </label>
            <select
              id="fm-editor-encoding"
              value={encoding}
              onChange={(e) => setEncoding(e.target.value)}
              className="px-2.5 py-1 rounded-lg border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-xs font-mono text-stone-800 dark:text-[#F3F1EE]"
            >
              <option value="utf-8">utf-8</option>
              <option value="ascii">us-ascii</option>
              <option value="iso-8859-1">iso-8859-1</option>
            </select>
            {savedFlag && (
              <span className="text-emerald-600 dark:text-emerald-400 font-medium inline-flex items-center gap-1">
                <FaIcon icon="circle-check" className="w-3.5 h-3.5" />
                Saved
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <ActionButton
              variant="secondary"
              size="xs"
              disabled={saving}
              onClick={() => handleSave(false)}
            >
              Save Changes
            </ActionButton>
            <ActionButton
              variant="primary"
              size="xs"
              disabled={saving}
              onClick={() => handleSave(true)}
            >
              {saving ? 'Saving...' : 'Save & Close'}
            </ActionButton>
          </div>
        </div>

        <div className="rounded-xl border border-stone-200 dark:border-white/[0.1] bg-[#0B0B0C] overflow-hidden flex min-h-[420px] max-h-[58vh]">
          <div
            aria-hidden="true"
            className="py-3 px-2.5 bg-[#121215] border-r border-white/[0.06] text-right font-mono tabular-nums text-[11px] leading-[1.6] text-stone-500 select-none overflow-hidden min-w-[44px]"
          >
            {lines.map((_, idx) => (
              <div key={idx}>{idx + 1}</div>
            ))}
          </div>
          <textarea
            aria-label="Code editor content"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            spellCheck={false}
            className="flex-1 p-3 bg-transparent text-[#F3F1EE] font-mono text-xs leading-[1.6] resize-none focus:outline-none overflow-auto"
          />
        </div>
      </div>
    </FmModalFrame>
  );
}

/* 10. HTML Editor Modal Dialog (Split Source + Live Preview) */
export function HtmlEditorModal({
  entry,
  onClose,
  onSave,
}: {
  entry: FileEntry | null;
  onClose: () => void;
  onSave: (content: string, closeAfter: boolean) => Promise<void>;
}) {
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (entry) setDraft(entry.content ?? '');
  }, [entry]);

  const handleSave = async (closeAfter: boolean) => {
    setSaving(true);
    await onSave(draft, closeAfter);
    setSaving(false);
  };

  return (
    <FmModalFrame
      open={Boolean(entry)}
      title={
        <span className="inline-flex items-center gap-2 font-mono text-sm">
          <FaIcon icon="code" className="w-4 h-4 text-[#EA4C18]" />
          HTML Editor · {entry?.path}
        </span>
      }
      subtitle="Live HTML preview alongside source markup"
      maxWidthClass="max-w-5xl"
      onClose={onClose}
    >
      <div className="space-y-3">
        <div className="flex items-center justify-end gap-2">
          <ActionButton variant="secondary" size="xs" onClick={onClose}>
            Close
          </ActionButton>
          <ActionButton
            variant="primary"
            size="xs"
            disabled={saving}
            onClick={() => handleSave(true)}
          >
            {saving ? 'Saving...' : 'Save'}
          </ActionButton>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 min-h-[400px]">
          <div className="flex flex-col rounded-xl border border-stone-200 dark:border-white/[0.1] overflow-hidden">
            <div className="px-3 py-1.5 text-[11px] font-medium bg-stone-100 dark:bg-[#1D1D20] border-b border-stone-200 dark:border-white/[0.08] text-stone-600 dark:text-[#B8B6B2]">
              HTML Source
            </div>
            <textarea
              aria-label="HTML source editor"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              spellCheck={false}
              className="flex-1 min-h-[360px] p-3 bg-[#0B0B0C] text-[#F3F1EE] font-mono text-xs leading-relaxed resize-none focus:outline-none"
            />
          </div>

          <div className="flex flex-col rounded-xl border border-stone-200 dark:border-white/[0.1] overflow-hidden bg-white">
            <div className="px-3 py-1.5 text-[11px] font-medium bg-stone-100 dark:bg-[#1D1D20] border-b border-stone-200 dark:border-white/[0.08] text-stone-600 dark:text-[#B8B6B2]">
              Rendered Preview
            </div>
            <iframe
              title="HTML Preview"
              sandbox=""
              srcDoc={draft}
              className="flex-1 min-h-[360px] w-full bg-white"
            />
          </div>
        </div>
      </div>
    </FmModalFrame>
  );
}

/* 11. Settings Modal (Preferences) */
export function FileManagerSettingsModal({
  open,
  showHidden,
  onToggleHidden,
  onClose,
}: {
  open: boolean;
  showHidden: boolean;
  onToggleHidden: (next: boolean) => void;
  onClose: () => void;
}) {
  const [hiddenDraft, setHiddenDraft] = useState(showHidden);

  useEffect(() => {
    if (open) setHiddenDraft(showHidden);
  }, [open, showHidden]);

  return (
    <FmModalFrame
      open={open}
      title="Preferences"
      subtitle="Configure File Manager visibility options"
      onClose={onClose}
    >
      <div className="space-y-4">
        <CheckboxField
          id="fm-show-hidden"
          checked={hiddenDraft}
          onChange={(e) => setHiddenDraft(e.target.checked)}
          label="Show Hidden Files (dotfiles such as .htaccess, .env.production, .trash)"
        />
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <ActionButton variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </ActionButton>
          <ActionButton
            variant="primary"
            size="sm"
            onClick={() => {
              onToggleHidden(hiddenDraft);
              onClose();
            }}
          >
            Save
          </ActionButton>
        </div>
      </div>
    </FmModalFrame>
  );
}
