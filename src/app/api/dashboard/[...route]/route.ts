import { NextRequest, NextResponse } from 'next/server';
import { fetchDashboardOverview } from '@/server/k8s-client';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';

export async function GET(
  req: NextRequest,
  props: { params: Promise<{ route: string[] }> }
) {
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const session = await verifySessionToken(token);
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  try {
    const { route } = await props.params;

    // Route matching:
    // /api/dashboard/fleet -> ['fleet']
    // /api/dashboard/clusters/:id -> ['clusters', ':id']
    const clusterId = route.length >= 2 && route[0] === 'clusters' ? route[1] : 'fleet';
    const overview = await fetchDashboardOverview(clusterId);
    return NextResponse.json(overview);
  } catch (err) {
    console.error('[Dashboard API] Error:', err);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
