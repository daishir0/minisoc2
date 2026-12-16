// Small badge for a system's framework/application (stack). Known applications get a distinct colour so
// EC-CUBE / WordPress stand out in the lists; anything else shows muted. Generic/portable (no host specifics).
const TONE: Record<string, string> = {
  'EC-CUBE': 'bg-orange-100 text-orange-800 dark:bg-orange-950 dark:text-orange-200',
  WordPress: 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-200',
};

export function StackBadge({ stack, version, className = '' }: { stack?: string | null; version?: string | null; className?: string }) {
  if (!stack) return null;
  const tone = TONE[stack] ?? 'bg-bg text-muted';
  return <span className={`rounded px-1.5 py-0.5 text-[11px] ${tone} ${className}`}>{stack}{version ? ` ${version}` : ''}</span>;
}
