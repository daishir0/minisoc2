import { SubTabs } from './SubTabs';
import { navCounts } from '@/lib/navcounts';

// Sub-navigation for the 資産 section: the things being monitored. ホスト (and their projects, kept first
// as the overview/entry point), then the fleet-wide inventories — running プロセス, ストレージ (per-host
// filesystem usage), 暗号/鍵 (TLS certs & SSH keys), the SBOM component inventory, and 一括設定 (classify every
// project of every host on one screen). All are inventories of
// assets, so they live here, not under 脅威. The 暗号/鍵 badge counts open crypto alerts. The four inventory
// tabs share a third-level host switcher (HostSubTabs) driven by ?host=.
export async function AssetTabs() {
  const c = await navCounts();
  return (
    <SubTabs tabs={[
      { href: '/hosts', label: 'ホスト', badge: c.staleHosts, tone: 'amber' },
      { href: '/processes', label: 'プロセス' },
      { href: '/storage', label: 'ストレージ', badge: c.diskRed, tone: 'red' },
      { href: '/crypto', label: '暗号/鍵', badge: c.cryptoIssues, tone: 'amber' },
      { href: '/sbom', label: 'SBOM' },
      { href: '/systems/bulk', label: '一括設定' },
    ]} />
  );
}
