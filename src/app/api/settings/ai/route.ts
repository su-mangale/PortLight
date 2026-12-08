import { NextRequest, NextResponse } from 'next/server';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';
import { parseUserAgent, recordAuditEvent } from '@/server/audit';
import {
  deleteAiSettings,
  getSanitizedAiSettings,
  saveAiSettings,
  testAiConnection,
} from '@/server/ai-diagnostics';
import { AiProviderType } from '@/shared/types/dashboard.types';

async function authenticate(req: NextRequest) {
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) return null;
  return verifySessionToken(token);
}

const VALID_PROVIDERS: AiProviderType[] = ['gemini', 'openai', 'anthropic', 'openai-compatible'];

async function auditAiEvent(
  req: NextRequest,
  username: string,
  opts: {
    action: string;
    details: string;
    status: 'SUCCESS' | 'FAILED';
    errorMessage?: string;
    resourceName?: string;
  }
) {
  const ip =
    req.headers.get('x-forwarded-for')?.split(',')[0].trim() ||
    req.headers.get('x-real-ip') ||
    '127.0.0.1';
  const userAgent = req.headers.get('user-agent') || '';
  await recordAuditEvent({
    clusterId: 'all',
    user: username,
    action: opts.action,
    resourceType: 'AISettings',
    resourceName: opts.resourceName || 'llm-config',
    namespace: 'global',
    details: opts.details,
    status: opts.status,
    errorMessage: opts.errorMessage,
    ip,
    device: parseUserAgent(userAgent),
    userAgent,
  });
}

export async function GET(req: NextRequest) {
  const user = await authenticate(req);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.role === 'viewer') {
    return NextResponse.json(
      { error: 'Forbidden: viewers cannot access AI provider configuration.' },
      { status: 403 }
    );
  }
  const settings = await getSanitizedAiSettings();
  return NextResponse.json(settings);
}

export async function PUT(req: NextRequest) {
  const user = await authenticate(req);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.role === 'viewer') {
    return NextResponse.json(
      { error: 'Viewers cannot modify AI diagnostics configuration.' },
      { status: 403 }
    );
  }

  try {
    const body = await req.json();
    const provider: AiProviderType = VALID_PROVIDERS.includes(body?.provider)
      ? body.provider
      : 'gemini';
    const model = String(body?.model || '');

    console.info(`[Portlight][AI-API] PUT /api/settings/ai user=${user.username} provider=${provider} model=${model}`);

    const updated = await saveAiSettings({
      enabled: true,
      provider,
      model,
      baseUrl: body?.baseUrl !== undefined ? String(body.baseUrl) : undefined,
      apiKey: typeof body?.apiKey === 'string' ? body.apiKey : undefined,
      clearApiKey: Boolean(body?.clearApiKey),
    });

    await auditAiEvent(req, user.username, {
      action: 'AI_SETTINGS_SAVE',
      resourceName: `${updated.provider}/${updated.model}`,
      details: `Saved read-only BYOK LLM settings (${updated.provider} / ${updated.model})`,
      status: 'SUCCESS',
    });

    return NextResponse.json(updated);
  } catch (err: any) {
    const message = err?.message || 'Failed to save AI diagnostics settings.';
    console.error(`[Portlight][AI-API] PUT /api/settings/ai failed user=${user.username}:`, message);
    await auditAiEvent(req, user.username, {
      action: 'AI_SETTINGS_SAVE',
      details: 'Failed to save BYOK LLM settings',
      status: 'FAILED',
      errorMessage: message,
    });
    return NextResponse.json({ error: message }, { status: 400 });
  }
}

export async function POST(req: NextRequest) {
  const user = await authenticate(req);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.role === 'viewer') {
    return NextResponse.json({ error: 'Viewers cannot run AI connection tests.' }, { status: 403 });
  }

  try {
    const body = await req.json();
    const provider: AiProviderType = VALID_PROVIDERS.includes(body?.provider)
      ? body.provider
      : 'gemini';
    const model = String(body?.model || '');

    console.info(`[Portlight][AI-API] POST /api/settings/ai user=${user.username} provider=${provider} model=${model}`);

    const result = await testAiConnection({
      provider,
      model,
      baseUrl: body?.baseUrl ? String(body.baseUrl) : undefined,
      apiKey: typeof body?.apiKey === 'string' ? body.apiKey : undefined,
    });

    await auditAiEvent(req, user.username, {
      action: 'AI_CONNECTION_TEST',
      resourceName: `${provider}/${result.model || model}`,
      details: result.success
        ? `LLM connection check passed (${provider}/${result.model}) in ${result.latencyMs}ms`
        : `LLM connection check failed (${provider}/${result.model || model})`,
      status: result.success ? 'SUCCESS' : 'FAILED',
      errorMessage: result.error,
    });

    return NextResponse.json(result, { status: result.success ? 200 : 400 });
  } catch (err: any) {
    const message = err?.message || 'Connection test failed.';
    console.error(`[Portlight][AI-API] POST /api/settings/ai failed user=${user.username}:`, message);
    return NextResponse.json(
      { success: false, latencyMs: 0, error: message },
      { status: 400 }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const user = await authenticate(req);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.role === 'viewer') {
    return NextResponse.json(
      { error: 'Viewers cannot delete AI diagnostics credentials.' },
      { status: 403 }
    );
  }

  console.info(`[Portlight][AI-API] DELETE /api/settings/ai user=${user.username}`);
  const settings = await deleteAiSettings();
  await auditAiEvent(req, user.username, {
    action: 'AI_SETTINGS_DELETE',
    details: 'Cleared stored BYOK LLM API key',
    status: 'SUCCESS',
  });
  return NextResponse.json(settings);
}
