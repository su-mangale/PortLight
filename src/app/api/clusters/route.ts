import { NextRequest, NextResponse } from 'next/server';
import { getAllClustersAsync } from '@/server/cluster-vault';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const session = await verifySessionToken(token);
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  try {
    const clusters = await getAllClustersAsync();
    return NextResponse.json(clusters);
  } catch (err) {
    console.error('[Clusters API] Error:', err);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}
