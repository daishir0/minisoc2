// Labels and detection helpers for system attributes.
export const EXPOSURE: Record<string, string> = { public: '外部公開', internal: '非公開', unknown: '未設定' };
// Lifecycle environment — display/classification label only; NOT wired to detection, scoring, filtering or SBOM.
export const ENVIRONMENT: Record<string, string> = { prod: '本番 (prod)', stag: 'ステージング (stag)', dev: '開発 (dev)', unknown: '未設定' };
// A project URL is optional; when present it must be an absolute http(s) URL (it is rendered as a link).
export function validSystemUrl(u: string): boolean {
  return u === '' || (u.length <= 500 && /^https?:\/\/[^\s/]+(\/\S*)?$/i.test(u));
}
export const CRITICALITY: Record<string, string> = { high: '重要度 高', normal: '重要度 中', low: '重要度 低' };

// Package names that identify a framework/application, checked in order.
const STACK_MARKERS: [string, string][] = [
  ['Packagist:ec-cube/ec-cube', 'EC-CUBE'],
  ['npm:next', 'Next.js'], ['npm:expo', 'Expo'], ['npm:react-native', 'React Native'], ['npm:react', 'React'], ['npm:vue', 'Vue'],
  ['npm:express', 'Express'], ['PyPI:fastapi', 'FastAPI'], ['PyPI:flask', 'Flask'], ['PyPI:django', 'Django'], ['PyPI:streamlit', 'Streamlit'],
  ['Packagist:laravel/framework', 'Laravel'], ['Packagist:symfony/symfony', 'Symfony'],
];
export const STACK_KEYS = STACK_MARKERS.map(([k]) => k);

export function detectStack(markers: string[], ecosystems: string[]): string {
  // Specific application identity wins over the generic language (WordPress is detected by its own
  // ecosystem, not a package-name marker, since core/plugins/themes come in as ecosystem "WordPress*").
  if (ecosystems.some((e) => e === 'WordPress' || e.startsWith('WordPress:'))) return 'WordPress';
  const have = new Set(markers);
  const found = STACK_MARKERS.filter(([k]) => have.has(k)).map(([, v]) => v);
  // React is implied by Next.js / Expo / React Native
  const uniq = found.filter((v) => !(v === 'React' && found.some((x) => ['Next.js', 'Expo', 'React Native'].includes(x))));
  if (uniq.length) return uniq.slice(0, 3).join(' / ');
  if (ecosystems.includes('PyPI')) return 'Python';
  if (ecosystems.includes('npm')) return 'Node.js';
  if (ecosystems.includes('Packagist')) return 'PHP';
  return '';
}
