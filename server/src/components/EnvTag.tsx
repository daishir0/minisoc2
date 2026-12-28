'use client';
// Lifecycle environment tag (prod / stag / dev). Display only. With a project URL the tag becomes a link
// that opens in a new tab and shows the URL on hover; 'unknown' renders nothing. Under demo masking the
// URL is withheld (it would reveal the host), so the tag falls back to a plain label.
import { useMask } from '@/components/Mask';
import { ENVIRONMENT, validSystemUrl } from '@/lib/systemmeta';

const ENV_TAG: Record<string, string> = {
  prod: 'bg-slate-800 text-white dark:bg-slate-200 dark:text-slate-900',
  stag: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200',
  dev: 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-200',
};

export function EnvTag({ env, url = '', className = 'px-1.5 text-[11px]' }: { env: string; url?: string | null; className?: string }) {
  const masked = useMask();
  const cls = ENV_TAG[env];
  if (!cls) return null;
  const base = `rounded ${className} ${cls}`;
  const href = !masked && url && validSystemUrl(url) ? url : '';
  if (!href) return <span title={ENVIRONMENT[env]} className={base}>{env}</span>;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" title={`${ENVIRONMENT[env]}：${href}`}
      aria-label={`${ENVIRONMENT[env]} ${href} を新しいタブで開く`}
      className={`${base} inline-flex items-center gap-0.5 hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent`}>
      {env}
      <svg aria-hidden="true" viewBox="0 0 12 12" className="h-2.5 w-2.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M4.5 2.5h5v5M9.5 2.5l-6 6" /></svg>
    </a>
  );
}
