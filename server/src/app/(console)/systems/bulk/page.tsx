import { AssetTabs } from '@/components/AssetTabs';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { BulkSystems, type BulkRow } from '@/components/BulkSystems';
import { q } from '@/lib/db';

// 資産 ▸ 一括設定: every registered project (not auto-detected candidates) of every host on one screen, so exposure / environment / criticality / URL
// can be classified in one pass instead of opening each project's form.
export const dynamic = 'force-dynamic';

export default async function BulkSystemsPage() {
  const rows = await q<BulkRow>(
    `SELECT s.id, s.host_id, h.name AS host, s.root, s.name, s.exposure, s.environment, s.criticality, s.url
     FROM systems s JOIN hosts h ON h.id = s.host_id
     WHERE NOT h.disabled AND NOT s.ignored AND s.origin = 'manual' AND s.root <> '__os__'
     ORDER BY h.name, s.name`, // same order as the host tree on /findings
  );
  return (
    <>
      <AssetTabs />
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, { label: '一括設定' }]} />
      <BulkSystems rows={rows} />
    </>
  );
}
