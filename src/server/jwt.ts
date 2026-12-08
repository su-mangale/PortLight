import { SignJWT, jwtVerify } from 'jose';

export interface UserSession {
  username: string;
  role: 'admin' | 'operator' | 'viewer';
  displayName?: string;
  email?: string;
}

export const AUTH_COOKIE_NAME = 'portlight_session';

// Per-process CSPRNG fallback when PORTLIGHT_AUTH_SECRET is unset (Edge & Node compatible).
const globalForJwt = globalThis as typeof globalThis & {
  __portlightJwtSecret?: Uint8Array;
};

function getSecretKey(): Uint8Array {
  const envSecret = process.env.PORTLIGHT_AUTH_SECRET;
  if (envSecret && envSecret.length > 0) {
    return new TextEncoder().encode(envSecret);
  }
  if (!globalForJwt.__portlightJwtSecret) {
    const bytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(bytes);
    globalForJwt.__portlightJwtSecret = bytes;
  }
  return globalForJwt.__portlightJwtSecret;
}

/**
 * Creates a signed JWT session token valid for 12 hours.
 */
export async function createSessionToken(user: UserSession): Promise<string> {
  return new SignJWT({
    username: user.username,
    role: user.role,
    displayName: user.displayName || user.username,
    email: user.email || '',
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('12h')
    .sign(getSecretKey());
}

/**
 * Verifies a JWT session token and returns the payload.
 * Fully compatible with Edge Runtime (Web Crypto API).
 */
export async function verifySessionToken(token: string): Promise<UserSession | null> {
  try {
    const { payload } = await jwtVerify(token, getSecretKey());
    return {
      username: payload.username as string,
      role: (payload.role as 'admin' | 'operator' | 'viewer') || 'viewer',
      displayName: payload.displayName as string | undefined,
      email: payload.email as string | undefined,
    };
  } catch {
    return null;
  }
}
