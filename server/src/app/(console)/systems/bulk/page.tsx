import { redirect } from 'next/navigation';

// The bulk project settings moved under 設定 ▸ ホスト別 ▸ プロジェクト; keep the old address working.
export default function BulkSystemsMoved() {
  redirect('/settings/host?host=all&tab=projects');
}
