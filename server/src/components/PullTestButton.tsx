'use client';

import { useState } from 'react';
import { PullTestLive } from '@/components/PullTestLive';

// On-demand live connection test on a pull host's page: a button that reveals PullTestLive (which runs the
// SSH collection with streamed progress). Does not redirect — shows the result in place and refreshes.
export function PullTestButton({ hostId }: { hostId: string }) {
  const [open, setOpen] = useState(false);
  if (open) return <div className="mt-3"><PullTestLive hostId={hostId} /></div>;
  return (
    <button type="button" onClick={() => setOpen(true)} className="btn mt-3 text-xs">接続テスト（ライブ）を実行</button>
  );
}
