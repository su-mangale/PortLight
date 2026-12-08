import { NextRequest, NextResponse } from 'next/server';
import { AUTH_COOKIE_NAME, verifySessionToken } from '@/server/jwt';
import { listProviderModels } from '@/server/ai-diagnostics';
import { AiProviderType } from '@/shared/types/dashboard.types';

const VALID_PROVIDERS: AiProviderType[] = ['gemini', 'openai', 'anthropic', 'openai-compatible'];

export async function POST(req: NextRequest) {
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const user = await verifySessionToken(token);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.role === 'viewer') {
    return NextResponse.json(
      { error: 'Forbidden: viewer role cannot configure AI provider models.' },
      { status: 403 }
    );
  }

  try {
    const body = await req.json();
    const provider: AiProviderType = VALID_PROVIDERS.includes(body?.provider)
      ? body.provider
      : 'gemini';

    console.info(`[Portlight][AI-API] POST /api/settings/ai/models user=${user.username} provider=${provider}`);

    const result = await listProviderModels({
      provider,
      apiKey: typeof body?.apiKey === 'string' ? body.apiKey : undefined,
      baseUrl: body?.baseUrl ? String(body.baseUrl) : undefined,
    });

    if (!result.success) {
      console.warn(
        `[Portlight][AI-API] Model discovery failed user=${user.username} provider=${provider}: ${result.error}`
      );
    }

    return NextResponse.json(result, { status: result.success ? 200 : 400 });
  } catch (err: any) {
    const message = err?.message || 'Failed to discover models.';
    console.error(`[Portlight][AI-API] POST /api/settings/ai/models error user=${user.username}:`, message);
    return NextResponse.json(
      { success: false, models: [], error: message },
      { status: 400 }
    );
  }
}
