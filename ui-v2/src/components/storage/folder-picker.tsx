import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowUp, FolderOpen, Loader2 } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatBytes } from '@/lib/utils';
import {
  archiveFolders,
  underAllowedRoot,
  type ArchiveFoldersResponse,
} from '@/lib/archive-settings';

export interface FolderPickerProps {
  /** The field the picker fills. */
  fieldKey: string;
  /** The path the picker opens at ("" = the allowed root). */
  initialPath?: string;
  /** ARCHIVE_ALLOWED_ROOT: the picker's root. */
  allowedRoot?: string;
  /** The operator chose this path. */
  onChoose: (path: string) => void;
  /** The operator closed the picker. */
  onClose: () => void;
}

/**
 * The folder picker.
 *
 * The server's answer carries `dirs` — the subdirectories as
 * `{name, path}` pairs — plus the parent, the root, the filesystem type,
 * whether the root is a mount point, the note (why the picker started
 * somewhere else) and the message (why the listing failed).
 *
 * The V2 console read `folders`, which the server never sends, so no
 * subdirectory was ever listed and there was no way up.
 */
export function FolderPicker({
  fieldKey,
  initialPath = '',
  allowedRoot = '',
  onChoose,
  onClose,
}: FolderPickerProps) {
  // The picker starts at the root for anything outside it: the server lists
  // only the directories under the root.
  const [path, setPath] = useState(
    underAllowedRoot(initialPath, allowedRoot) ? initialPath : '',
  );

  const pathQuery = useQuery({
    queryKey: ['archive-folders', path],
    queryFn: () => {
      const q = path ? `?path=${encodeURIComponent(path)}` : '';
      return apiFetch<ArchiveFoldersResponse>(
        `/admin/api/archive/settings/folders${q}`,
      );
    },
  });

  const folders = archiveFolders(pathQuery.data);

  return (
    <div
      className="mt-2 rounded-md border border-border bg-bg-panel p-2.5 space-y-2"
      role="group"
      aria-label={`Folder picker for ${fieldKey}`}
    >
      <div className="flex items-center justify-between gap-2 text-xs">
        <code className="min-w-0 truncate font-mono text-accent">
          {folders.path || folders.root || '—'}
        </code>
        <div className="flex items-center gap-1.5">
          {folders.fsType ? (
            <span className="rounded bg-bg-card px-1.5 py-0.5 font-mono text-[10px] text-text-faint">
              {folders.fsType}
              {folders.freeBytes !== undefined
                ? ` · ${formatBytes(folders.freeBytes)} free`
                : ''}
            </span>
          ) : null}
          <button
            type="button"
            onClick={onClose}
            className="rounded px-2 py-0.5 text-[11px] text-text-faint hover:text-text"
          >
            Close
          </button>
        </div>
      </div>

      {pathQuery.isError ? (
        <p className="text-[11px] text-sig-crit-text" role="alert">
          The folder listing could not be read:{' '}
          {pathQuery.error instanceof Error ? pathQuery.error.message : 'unknown error'}
        </p>
      ) : null}

      {folders.rootMounted === false ? (
        <p className="text-[11px] text-sig-warn-text" role="alert">
          {folders.root} is not a mount point: bind-mount the host&rsquo;s archive volume there
          first.
        </p>
      ) : null}

      {folders.ok === false && folders.message ? (
        <p className="text-[11px] text-sig-crit-text" role="alert">
          {folders.message}
        </p>
      ) : null}

      {folders.note ? (
        <p className="text-[11px] text-text-faint">{folders.note}</p>
      ) : null}

      {pathQuery.isLoading ? (
        <div className="flex items-center gap-1.5 text-[11px] text-text-faint">
          <Loader2
            className="h-3 w-3 animate-spin motion-reduce:animate-none"
            aria-hidden="true"
          />
          Listing the directories…
        </div>
      ) : (
        <>
          <div className="max-h-40 space-y-1 overflow-y-auto">
            {folders.parent ? (
              <button
                type="button"
                onClick={() => setPath(folders.parent as string)}
                className="inline-flex items-center gap-1 rounded border border-border bg-bg-card px-2 py-1 text-[11px] text-text hover:border-accent"
              >
                <ArrowUp className="h-3 w-3" aria-hidden="true" />
                Up
              </button>
            ) : null}
            {folders.dirs.map((dir) => (
              <button
                key={dir.path}
                type="button"
                onClick={() => setPath(dir.path)}
                className="flex w-full items-center gap-1.5 rounded border border-border bg-bg-card px-2 py-1 text-left font-mono text-[11px] text-text hover:border-accent"
              >
                <FolderOpen className="h-3 w-3 text-accent" aria-hidden="true" />
                <span className="truncate">{dir.name}/</span>
              </button>
            ))}
            {folders.dirs.length === 0 && !pathQuery.isError ? (
              <p className="text-[11px] text-text-faint">No subdirectories.</p>
            ) : null}
          </div>

          {folders.truncated ? (
            <p className="text-[11px] text-text-faint">Only the first 500 are listed.</p>
          ) : null}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={folders.ok === false || !folders.path}
              onClick={() => onChoose(folders.path)}
              className={cn(
                'rounded-md bg-accent px-2.5 py-1 text-[11px] font-semibold text-on-accent',
                'disabled:cursor-not-allowed disabled:opacity-50',
              )}
            >
              Choose {folders.path}
            </button>
          </div>
        </>
      )}
    </div>
  );
}
