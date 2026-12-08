import { NextRequest, NextResponse } from 'next/server';
import { testClusterConnection } from '@/server/cluster-vault';
import { logServer } from '@/server/logger';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';

export async function POST(req: NextRequest) {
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
      { success: false, error: 'Forbidden: viewer role cannot test cluster connections.' },
      { status: 403 }
    );
  }

  try {
    const body = await req.json();
    const { method } = body;

    if (!method) {
      return NextResponse.json({ success: false, error: 'Connection method is required.' }, { status: 400 });
    }

    if (method === 'kubeconfig' && !body.kubeconfigRaw) {
      return NextResponse.json({ success: false, error: 'Kubeconfig YAML content is required.' }, { status: 400 });
    }

    if (method === 'serviceToken') {
      if (!body.serverUrl || !body.serviceToken) {
        return NextResponse.json(
          { success: false, error: 'Both API Server URL and ServiceAccount Token are required.' },
          { status: 400 }
        );
      }
    }

    const result = await testClusterConnection(body);
    logServer('Cluster', result.success ? 'info' : 'warn', 'test-connection', {
      method,
      success: result.success,
      version: result.version,
      latencyMs: result.latencyMs,
      error: result.error,
    });
    return NextResponse.json(result, { status: result.success ? 200 : 400 });
  } catch (err) {
    console.error('[Cluster Test-Connection API] Error:', err);
    return NextResponse.json(
      { success: false, error: 'Internal server error' },
      { status: 500 }
    );
  }
}
