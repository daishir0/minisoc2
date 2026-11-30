import { SubTabs } from './SubTabs';
import { navCounts } from '@/lib/navcounts';

// Sub-navigation for the 資産 section: the things being monitored. ホスト (and their projects), the
// fleet-wide SBOM component inventory, running プロセス, and 暗号/鍵 (TLS certs & SSH keys) — all are
// inventories of assets, so they live here, not under 脅威. The 暗号/鍵 badge counts open crypto alerts.
export async function AssetTabs() {
  const c = await navCounts();
  return (
    <SubTabs tabs={[
      { href: '/hosts', label: 'ホスト' },
      { href: '/sbom', label: 'SBOM' },
      { href: '/processes', label: 'プロセス' },
      { href: '/crypto', label: '暗号/鍵', badge: c.cryptoIssues, tone: 'amber' },
    ]} />
  );
}
