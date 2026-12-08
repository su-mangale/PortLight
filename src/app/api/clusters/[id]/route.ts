import { NextRequest, NextResponse } from 'next/server';
import { getAllClustersAsync, deleteClusterFromVaultAsync } from '@/server/cluster-vault';
import { logServer } from '@/server/logger';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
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
    const { id } = await params;
    const clusters = await getAllClustersAsync();
    const cluster = clusters.find((c) => c.id === id);
    if (!cluster) {
      return NextResponse.json({ error: 'Cluster not found.' }, { status: 404 });
    }
    return NextResponse.json(cluster);
  } catch (err) {
    console.error('[Cluster GET API] Error:', err);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function DELETE(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json({ success: false, error: 'Unauthorized' }, { status: 401 });
  }
  const session = await verifySessionToken(token);
  if (!session) {
    return NextResponse.json({ success: false, error: 'Unauthorized' }, { status: 401 });
  }
  if (session.role === 'viewer') {
    return NextResponse.json(
      { success: false, error: 'Forbidden: viewer role cannot remove clusters.' },
      { status: 403 }
    );
  }

  try {
    const { id } = await params;
    const deleted = await deleteClusterFromVaultAsync(id);
    if (!deleted) {
      logServer('Cluster', 'warn', 'disconnect.not_found', { id });
      return NextResponse.json({ success: false, error: 'Cluster not found or already deleted.' }, { status: 404 });
    }
    logServer('Cluster', 'info', 'disconnect.ok', { id });
    return NextResponse.json({ success: true, message: `Cluster ${id} removed.` });
  } catch (err) {
    console.error('[Cluster DELETE API] Error:', err);
    return NextResponse.json({ success: false, error: 'Internal server error' }, { status: 500 });
  }
}
