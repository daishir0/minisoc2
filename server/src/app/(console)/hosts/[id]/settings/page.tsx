import { notFound, redirect } from 'next/navigation';

// Host settings moved under 設定 ▸ ホスト別; keep the old address working.
export default async function HostSettingsMoved({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) notFound();
  redirect(`/settings/host?host=${id}`);
}
