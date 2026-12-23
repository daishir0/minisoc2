import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';

// Latest outbound connections for a host (host_netconn is a latest-snapshot table), used to correlate
// live processes with their network activity on the /processes live view (join by pid client-side).
export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const host = new URL(req.url).searchParams.get('host');
  if (!host || !/^[0-9a-f-]{36}$/.test(host)) return Response.json({ error: 'bad host' }, { status: 400 });
  const conns = await q<{ raddr: string; rport: number; pid: number | null; exe: string | null; cmd: string | null }>(
    'SELECT raddr, rport, pid, exe, cmd FROM host_netconn WHERE host_id=$1 ORDER BY pid NULLS LAST LIMIT 2000', [host]);
  return Response.json({ conns });
}
