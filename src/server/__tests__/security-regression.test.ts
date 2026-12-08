import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { registerHooks } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import bcrypt from 'bcryptjs';
import { SignJWT } from 'jose';

// Register lightweight ESM resolution + TypeScript transpile hooks so Next.js `@/` aliases,
// `next/server`, and type-only imports without `import type` resolve cleanly under `node --test`.
const srcRoot = path.resolve(process.cwd(), 'src');
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'next/server') {
      return nextResolve('next/server.js', context);
    }
    if (specifier.startsWith('@/')) {
      const rel = specifier.slice(2);
      const candidates = [
        path.join(srcRoot, `${rel}.ts`),
        path.join(srcRoot, `${rel}.tsx`),
        path.join(srcRoot, rel, 'index.ts'),
        path.join(srcRoot, rel),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return nextResolve(pathToFileURL(candidate).href, context);
        }
      }
    }
    if (
      (specifier.startsWith('./') || specifier.startsWith('../')) &&
      context.parentURL?.startsWith('file://') &&
      !path.extname(specifier)
    ) {
      const parentDir = path.dirname(new URL(context.parentURL).pathname);
      const candidates = [
        path.resolve(parentDir, `${specifier}.ts`),
        path.resolve(parentDir, `${specifier}.tsx`),
        path.resolve(parentDir, specifier, 'index.ts'),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return nextResolve(pathToFileURL(candidate).href, context);
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith('file://') && (url.endsWith('.ts') || url.endsWith('.tsx'))) {
      const filePath = fileURLToPath(url);
      if (filePath.startsWith(srcRoot)) {
        const source = fs.readFileSync(filePath, 'utf-8');
        const result = ts.transpileModule(source, {
          fileName: filePath,
          compilerOptions: {
            module: ts.ModuleKind.ESNext,
            target: ts.ScriptTarget.ES2022,
            jsx: ts.JsxEmit.ReactJSX,
            esModuleInterop: true,
          },
        });
        return {
          format: 'module',
          shortCircuit: true,
          source: result.outputText,
        };
      }
    }
    return nextLoad(url, context);
  },
});

const portlightDir = path.join(process.cwd(), '.portlight');
const usersFile = path.join(portlightDir, 'users.json');
const auditFile = path.join(portlightDir, 'audit.jsonl');

let hadPortlightDir = false;
let originalUsersContent: string | null = null;
let originalAuditContent: string | null = null;

before(() => {
  hadPortlightDir = fs.existsSync(portlightDir);
  if (fs.existsSync(usersFile)) {
    originalUsersContent = fs.readFileSync(usersFile, 'utf-8');
  }
  if (fs.existsSync(auditFile)) {
    originalAuditContent = fs.readFileSync(auditFile, 'utf-8');
  }
});

after(() => {
  if (!hadPortlightDir) {
    fs.rmSync(portlightDir, { recursive: true, force: true });
    return;
  }
  if (originalUsersContent !== null) {
    fs.writeFileSync(usersFile, originalUsersContent, 'utf-8');
  } else if (fs.existsSync(usersFile)) {
    fs.rmSync(usersFile, { force: true });
  }
  if (originalAuditContent !== null) {
    fs.writeFileSync(auditFile, originalAuditContent, 'utf-8');
  } else if (fs.existsSync(auditFile)) {
    fs.rmSync(auditFile, { force: true });
  }
});

describe('Security Regression Suite', () => {
  describe('JWT signing and verification (src/server/jwt.ts)', () => {
    it('signs and verifies valid sessions without hardcoded default secret and rejects legacy static secret', async () => {
      const prevSecret = process.env.PORTLIGHT_AUTH_SECRET;
      delete process.env.PORTLIGHT_AUTH_SECRET;

      try {
        const { createSessionToken, verifySessionToken } = await import('../jwt');

        const token = await createSessionToken({
          username: 'alice',
          role: 'operator',
          displayName: 'Alice',
        });
        const verified = await verifySessionToken(token);
        assert.ok(verified);
        assert.equal(verified.username, 'alice');
        assert.equal(verified.role, 'operator');

        // Attempt to forge using the removed hardcoded default secret
        const legacySecret = new TextEncoder().encode('portlight-super-secure-jwt-auth-secret-32chars!');
        const forgedToken = await new SignJWT({
          username: 'admin',
          role: 'admin',
          displayName: 'Forged Admin',
        })
          .setProtectedHeader({ alg: 'HS256' })
          .setIssuedAt()
          .setExpirationTime('12h')
          .sign(legacySecret);

        const forgedResult = await verifySessionToken(forgedToken);
        assert.equal(forgedResult, null);

        // Tampered token should also fail
        const parts = token.split('.');
        const tampered = `${parts[0]}.${parts[1]}.invalid-signature`;
        assert.equal(await verifySessionToken(tampered), null);
      } finally {
        if (prevSecret !== undefined) {
          process.env.PORTLIGHT_AUTH_SECRET = prevSecret;
        } else {
          delete process.env.PORTLIGHT_AUTH_SECRET;
        }
      }
    });
  });

  describe('Auth bcrypt enforcement (src/server/auth.ts)', () => {
    it('rejects plaintext password hashes and accepts valid bcrypt hashes', async () => {
      fs.mkdirSync(portlightDir, { recursive: true, mode: 0o700 });
      const validHash = bcrypt.hashSync('correct-horse-battery', 10);
      fs.writeFileSync(
        usersFile,
        JSON.stringify(
          [
            {
              username: 'legacy-plain',
              hash: 'plaintext-secret',
              role: 'admin',
              displayName: 'Plaintext User',
            },
            {
              username: 'valid-bcrypt',
              hash: validHash,
              role: 'operator',
              displayName: 'Bcrypt User',
            },
          ],
          null,
          2
        ),
        'utf-8'
      );

      const { authenticateCredentials, changeUserPassword } = await import('../auth');

      // Plaintext hash must be rejected on login and password change
      const plainLogin = await authenticateCredentials('legacy-plain', 'plaintext-secret');
      assert.equal(plainLogin.success, false);

      const plainChange = await changeUserPassword('legacy-plain', 'plaintext-secret', 'new-secure-pw');
      assert.equal(plainChange.success, false);

      // Valid bcrypt hash must succeed with right password and fail with wrong password
      const badPass = await authenticateCredentials('valid-bcrypt', 'wrong-password');
      assert.equal(badPass.success, false);

      const goodPass = await authenticateCredentials('valid-bcrypt', 'correct-horse-battery');
      assert.equal(goodPass.success, true);
      assert.equal(goodPass.user?.username, 'valid-bcrypt');
      assert.equal(goodPass.user?.role, 'operator');
    });
  });

  describe('SSRF guard (src/server/ssrf-guard.ts)', () => {
    it('blocks cloud metadata, loopback, and RFC1918 when allowPrivate is false, and allows valid public/private targets appropriately', async () => {
      const { validateOutboundUrl } = await import('../ssrf-guard');

      const alwaysBlocked = [
        'http://169.254.169.254/latest/meta-data/',
        'https://169.254.169.254/latest/meta-data/',
        'https://[::ffff:169.254.169.254]/',
        'https://metadata.google.internal/computeMetadata/v1/',
        'https://0.0.0.0/',
        'file:///etc/passwd',
      ];

      for (const badUrl of alwaysBlocked) {
        assert.throws(() => validateOutboundUrl(badUrl, { allowPrivate: false, allowHttp: true }));
        assert.throws(() => validateOutboundUrl(badUrl, { allowPrivate: true, allowHttp: true }));
      }

      const privateBlockedByDefault = [
        'https://127.0.0.1:8080/api',
        'https://localhost:3000/api',
        'https://[::1]:8443/api',
        'https://10.0.0.1:6443',
        'https://172.16.5.4:6443',
        'https://192.168.1.50:6443',
      ];

      for (const privUrl of privateBlockedByDefault) {
        assert.throws(() => validateOutboundUrl(privUrl, { allowPrivate: false }));
      }

      // Valid public HTTPS URL allowed
      const publicParsed = validateOutboundUrl('https://api.openai.com/v1/models');
      assert.equal(publicParsed.hostname, 'api.openai.com');

      // Private cluster URLs allowed when allowPrivate: true
      const clusterHttps = validateOutboundUrl('https://10.96.0.1:443/api', { allowPrivate: true });
      assert.equal(clusterHttps.hostname, '10.96.0.1');

      const localOllama = validateOutboundUrl('http://127.0.0.1:11434/api/tags', {
        allowPrivate: true,
        allowHttp: true,
      });
      assert.equal(localOllama.hostname, '127.0.0.1');
    });
  });

  describe('Open redirect prevention (src/middleware.ts) and audit log sanitization (src/server/audit.ts)', () => {
    it('rejects external and protocol-relative callbackUrl redirects and allows safe relative paths', async () => {
      const { NextRequest } = await import('next/server.js');
      const { middleware } = await import('../../middleware');
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');

      const token = await createSessionToken({ username: 'alice', role: 'admin' });

      const maliciousCallbacks = ['//evil.com', 'https://evil.com/phish', '/\\evil.com'];
      for (const cb of maliciousCallbacks) {
        const req = new NextRequest(`http://localhost:3000/login?callbackUrl=${encodeURIComponent(cb)}`, {
          headers: { cookie: `${AUTH_COOKIE_NAME}=${token}` },
        });
        const res = await middleware(req);
        assert.equal(res.status, 307);
        assert.equal(res.headers.get('location'), 'http://localhost:3000/clusters');
      }

      const validReq = new NextRequest(
        `http://localhost:3000/login?callbackUrl=${encodeURIComponent('/clusters/default')}`,
        { headers: { cookie: `${AUTH_COOKIE_NAME}=${token}` } }
      );
      const validRes = await middleware(validReq);
      assert.equal(validRes.status, 307);
      assert.equal(validRes.headers.get('location'), 'http://localhost:3000/clusters/default');
    });

    it('strips control characters and newlines from audit log fields', async () => {
      const { recordAuditEvent } = await import('../audit');

      const entry = await recordAuditEvent({
        clusterId: 'default\r\nFAKE=1',
        user: 'alice\n\x1b[31madmin',
        action: 'APPLY_MANIFEST',
        resourceType: 'Deployment\x00',
        resourceName: 'web-app\r\n',
        namespace: 'prod\tns',
        details: 'Scaled\nreplicas\rto 3',
        status: 'SUCCESS',
      });

      assert.equal(/\p{Cc}/u.test(entry.clusterId), false);
      assert.equal(/\p{Cc}/u.test(entry.user), false);
      assert.equal(/\p{Cc}/u.test(entry.resourceType), false);
      assert.equal(/\p{Cc}/u.test(entry.resourceName), false);
      assert.equal(/\p{Cc}/u.test(entry.namespace), false);
      assert.equal(/\p{Cc}/u.test(entry.details || ''), false);
      assert.equal(entry.action, 'APPLY_MANIFEST');
    });
  });

  describe('Port-forward 127.0.0.1 binding, WebSocket origin/RBAC, and API RBAC guards', () => {
    it('binds port-forward listeners strictly to 127.0.0.1 in port-forward-manager.ts', async () => {
      const source = fs.readFileSync(
        path.join(process.cwd(), 'src/server/port-forward-manager.ts'),
        'utf-8'
      );
      assert.equal(source.includes("'0.0.0.0'"), false);
      const localhostBinds = source.match(/\.listen\([^)]*'127\.0\.0\.1'/g) || [];
      assert.equal(localhostBinds.length >= 3, true);
    });

    it('enforces Origin check and viewer/admin RBAC on WebSocket upgrades (src/server/terminal-ws.ts)', async () => {
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');
      const { attachTerminalWebSocket } = await import('../terminal-ws');

      const server = http.createServer((_req, res) => {
        res.writeHead(200);
        res.end('ok');
      });
      server.on('upgrade', () => {});
      attachTerminalWebSocket(server);

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const address = server.address() as net.AddressInfo;
      const port = address.port;

      const sendUpgrade = (reqPath: string, headers: Record<string, string>): Promise<string> =>
        new Promise((resolve, reject) => {
          const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
            const rawHeaders = Object.entries({
              Host: `127.0.0.1:${port}`,
              Connection: 'Upgrade',
              Upgrade: 'websocket',
              'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
              'Sec-WebSocket-Version': '13',
              ...headers,
            })
              .map(([k, v]) => `${k}: ${v}`)
              .join('\r\n');
            socket.write(`GET ${reqPath} HTTP/1.1\r\n${rawHeaders}\r\n\r\n`);
          });
          let data = '';
          socket.on('data', (chunk) => {
            data += chunk.toString('utf-8');
            if (data.includes('\r\n\r\n')) {
              socket.destroy();
              resolve(data.split('\r\n')[0] || '');
            }
          });
          socket.on('close', () => resolve(data.split('\r\n')[0] || ''));
          socket.on('error', reject);
        });

      try {
        const viewerToken = await createSessionToken({ username: 'viewer1', role: 'viewer' });
        const operatorToken = await createSessionToken({ username: 'op1', role: 'operator' });

        // Mismatched Origin -> 403
        const badOrigin = await sendUpgrade('/api/clusters/c1/pods/default/p1/exec', {
          Origin: 'https://evil.example',
          Cookie: `${AUTH_COOKIE_NAME}=${operatorToken}`,
        });
        assert.match(badOrigin, /403 Forbidden/);

        // Missing auth cookie -> 401
        const noAuth = await sendUpgrade('/api/clusters/c1/pods/default/p1/exec', {
          Origin: `http://127.0.0.1:${port}`,
        });
        assert.match(noAuth, /401 Unauthorized/);

        // Viewer on /exec -> 403
        const viewerExec = await sendUpgrade('/api/clusters/c1/pods/default/p1/exec', {
          Origin: `http://127.0.0.1:${port}`,
          Cookie: `${AUTH_COOKIE_NAME}=${viewerToken}`,
        });
        assert.match(viewerExec, /403 Forbidden/);

        // Operator on /shell (admin-only) -> 403
        const opShell = await sendUpgrade('/api/clusters/c1/shell', {
          Origin: `http://127.0.0.1:${port}`,
          Cookie: `${AUTH_COOKIE_NAME}=${operatorToken}`,
        });
        assert.match(opShell, /403 Forbidden/);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });

    it('blocks viewer role on mutating cluster routes, Secret YAML GET, and /api/users GET', async () => {
      const { NextRequest } = await import('next/server.js');
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');
      const resourceRoute = await import('../../app/api/clusters/[id]/[...resource]/route');
      const usersRoute = await import('../../app/api/users/route');

      const viewerToken = await createSessionToken({ username: 'viewer1', role: 'viewer' });
      const headers = { cookie: `${AUTH_COOKIE_NAME}=${viewerToken}` };
      const ctx = { params: Promise.resolve({ id: 'default', resource: ['resources', 'secrets', 'db-pass', 'yaml'] }) };

      // Secret YAML GET blocked for viewer
      const secretYamlRes = await resourceRoute.GET(
        new NextRequest('http://localhost:3000/api/clusters/default/resources/secrets/db-pass/yaml', { headers }),
        ctx
      );
      assert.equal(secretYamlRes.status, 403);

      // Mutating POST/PUT/DELETE blocked for viewer
      const postRes = await resourceRoute.POST(
        new NextRequest('http://localhost:3000/api/clusters/default/resources/apply', {
          method: 'POST',
          headers,
          body: JSON.stringify({ yaml: 'apiVersion: v1\nkind: ConfigMap' }),
        }),
        { params: Promise.resolve({ id: 'default', resource: ['resources', 'apply'] }) }
      );
      assert.equal(postRes.status, 403);

      const putRes = await resourceRoute.PUT(
        new NextRequest('http://localhost:3000/api/clusters/default/resources/configmaps/cm1/yaml', {
          method: 'PUT',
          headers,
          body: JSON.stringify({ yaml: 'apiVersion: v1\nkind: ConfigMap' }),
        }),
        { params: Promise.resolve({ id: 'default', resource: ['resources', 'configmaps', 'cm1', 'yaml'] }) }
      );
      assert.equal(putRes.status, 403);

      const delRes = await resourceRoute.DELETE(
        new NextRequest('http://localhost:3000/api/clusters/default/resources/pods/p1', {
          method: 'DELETE',
          headers,
        }),
        { params: Promise.resolve({ id: 'default', resource: ['resources', 'pods', 'p1'] }) }
      );
      assert.equal(delRes.status, 403);

      // /api/users GET blocked for viewer
      const usersRes = await usersRoute.GET(
        new NextRequest('http://localhost:3000/api/users', { headers })
      );
      assert.equal(usersRes.status, 403);
    });
  });

  describe('Concurrency mutexes, K8s Secret 409 retry, and immutable build tags', () => {
    it('serializes concurrent createNewUser writes without lost updates (src/server/auth.ts)', async () => {
      fs.mkdirSync(portlightDir, { recursive: true, mode: 0o700 });
      const adminHash = bcrypt.hashSync('admin-pass-123', 10);
      fs.writeFileSync(
        usersFile,
        JSON.stringify([{ username: 'admin', hash: adminHash, role: 'admin' }], null, 2),
        'utf-8'
      );

      const { createNewUser } = await import('../auth');
      const [resA, resB] = await Promise.all([
        createNewUser({ username: 'concurrent-a', password: 'password-a-123', role: 'operator' }),
        createNewUser({ username: 'concurrent-b', password: 'password-b-123', role: 'viewer' }),
      ]);

      assert.equal(resA.success, true);
      assert.equal(resB.success, true);

      const persisted = JSON.parse(fs.readFileSync(usersFile, 'utf-8')) as Array<{ username: string }>;
      const names = persisted.map((u) => u.username);
      assert.ok(names.includes('concurrent-a'));
      assert.ok(names.includes('concurrent-b'));
    });

    it('uses write mutex and atomic rename in cluster-vault.ts and retries 409 Conflict in k8s-secret-vault.ts', async () => {
      const vaultSource = fs.readFileSync(
        path.join(process.cwd(), 'src/server/cluster-vault.ts'),
        'utf-8'
      );
      assert.ok(vaultSource.includes('withVaultWriteLock'));
      assert.ok(vaultSource.includes('fs.renameSync('));

      // Mock cachedCoreApi on globalThis to simulate a 409 Conflict followed by success
      const g = globalThis as typeof globalThis & {
        __portlightSecretVaultState?: {
          cachedCoreApi: unknown;
          initChecked: boolean;
          rbacForbidden: boolean;
          rbacCooldownUntil: number;
          warnedRbac: boolean;
          lastVaultError?: string;
        };
      };
      const prevState = g.__portlightSecretVaultState;
      let readCount = 0;
      let replaceCount = 0;

      g.__portlightSecretVaultState = {
        cachedCoreApi: {
          readNamespacedSecret: async () => {
            readCount++;
            return {
              apiVersion: 'v1',
              kind: 'Secret',
              metadata: { name: 'portlight-vault', resourceVersion: String(readCount) },
              data: {},
            };
          },
          replaceNamespacedSecret: async () => {
            replaceCount++;
            if (replaceCount === 1) {
              const conflictErr = new Error('Conflict') as Error & { statusCode?: number };
              conflictErr.statusCode = 409;
              throw conflictErr;
            }
            return {};
          },
        },
        initChecked: true,
        rbacForbidden: false,
        rbacCooldownUntil: 0,
        warnedRbac: false,
      };

      try {
        const { writeKubeSecretKeyDetailed } = await import('../k8s-secret-vault');
        const result = await writeKubeSecretKeyDetailed('test.json', '{"ok":true}');
        assert.equal(result.ok, true);
        assert.equal(readCount, 2);
        assert.equal(replaceCount, 2);
      } finally {
        g.__portlightSecretVaultState = prevState;
      }
    });

    it('does not push mutable :latest Docker tag in .github/workflows/_reusable-build.yml', () => {
      const workflow = fs.readFileSync(
        path.join(process.cwd(), '.github/workflows/_reusable-build.yml'),
        'utf-8'
      );
      assert.equal(workflow.includes('value=latest'), false);
      assert.ok(workflow.includes('type=raw,value=${{ steps.prep.outputs.tag }}'));
    });
  });

  describe('Pass-2 Security Regression Suite', () => {
    it('requires currentPassword on PATCH /api/users/[username] for self-service password change', async () => {
      const gAuth = globalThis as typeof globalThis & {
        __portlightAuthUsersCache?: unknown;
      };
      gAuth.__portlightAuthUsersCache = undefined;
      fs.mkdirSync(portlightDir, { recursive: true, mode: 0o700 });
      const opHash = bcrypt.hashSync('old-operator-pw', 10);
      fs.writeFileSync(
        usersFile,
        JSON.stringify([{ username: 'op-self', hash: opHash, role: 'operator' }], null, 2),
        'utf-8'
      );

      const { NextRequest } = await import('next/server.js');
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');
      const userByIdRoute = await import('../../app/api/users/[username]/route');

      const opToken = await createSessionToken({ username: 'op-self', role: 'operator' });
      const headers = {
        cookie: `${AUTH_COOKIE_NAME}=${opToken}`,
        'content-type': 'application/json',
      };
      const ctx = { params: Promise.resolve({ username: 'op-self' }) };

      // Missing currentPassword -> 400
      const missingRes = await userByIdRoute.PATCH(
        new NextRequest('http://localhost:3000/api/users/op-self', {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ password: 'new-operator-pw' }),
        }),
        ctx
      );
      assert.equal(missingRes.status, 400);

      // Wrong currentPassword -> 403
      const wrongRes = await userByIdRoute.PATCH(
        new NextRequest('http://localhost:3000/api/users/op-self', {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ currentPassword: 'wrong-pw', password: 'new-operator-pw' }),
        }),
        ctx
      );
      assert.equal(wrongRes.status, 403);

      // Valid currentPassword -> 200
      const okRes = await userByIdRoute.PATCH(
        new NextRequest('http://localhost:3000/api/users/op-self', {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ currentPassword: 'old-operator-pw', password: 'new-operator-pw' }),
        }),
        ctx
      );
      assert.equal(okRes.status, 200);
    });

    it('sets security headers and blocks cross-origin state-changing API requests in middleware', async () => {
      const { NextRequest } = await import('next/server.js');
      const { middleware } = await import('../../middleware');
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');

      const token = await createSessionToken({ username: 'alice', role: 'admin' });

      // Cross-origin POST -> 403
      const csrfReq = new NextRequest('http://localhost:3000/api/clusters/connect', {
        method: 'POST',
        headers: {
          cookie: `${AUTH_COOKIE_NAME}=${token}`,
          origin: 'https://evil.example',
        },
      });
      const csrfRes = await middleware(csrfReq);
      assert.equal(csrfRes.status, 403);
      assert.equal(csrfRes.headers.get('X-Frame-Options'), 'DENY');
      assert.equal(csrfRes.headers.get('X-Content-Type-Options'), 'nosniff');
      assert.equal(csrfRes.headers.get('Content-Security-Policy'), "frame-ancestors 'none'");

      // Same-origin POST -> allowed (200 next) with security headers
      const sameOriginReq = new NextRequest('http://localhost:3000/api/clusters/connect', {
        method: 'POST',
        headers: {
          cookie: `${AUTH_COOKIE_NAME}=${token}`,
          origin: 'http://localhost:3000',
        },
      });
      const sameOriginRes = await middleware(sameOriginReq);
      assert.equal(sameOriginRes.status, 200);
      assert.equal(sameOriginRes.headers.get('X-Frame-Options'), 'DENY');
    });

    it('blocks viewer on test-connection, clone-preview, export-yaml, helmreleases values, audit, and AI settings GET', async () => {
      const { NextRequest } = await import('next/server.js');
      const { AUTH_COOKIE_NAME, createSessionToken } = await import('../jwt');
      const testConnRoute = await import('../../app/api/clusters/test-connection/route');
      const resourceRoute = await import('../../app/api/clusters/[id]/[...resource]/route');
      const aiSettingsRoute = await import('../../app/api/settings/ai/route');

      const viewerToken = await createSessionToken({ username: 'viewer1', role: 'viewer' });
      const headers = { cookie: `${AUTH_COOKIE_NAME}=${viewerToken}` };

      const unauthTestConn = await testConnRoute.POST(
        new NextRequest('http://localhost:3000/api/clusters/test-connection', {
          method: 'POST',
          body: JSON.stringify({ method: 'kubeconfig', kubeconfigRaw: 'test' }),
        })
      );
      assert.equal(unauthTestConn.status, 401);

      const viewerTestConn = await testConnRoute.POST(
        new NextRequest('http://localhost:3000/api/clusters/test-connection', {
          method: 'POST',
          headers,
          body: JSON.stringify({ method: 'kubeconfig', kubeconfigRaw: 'test' }),
        })
      );
      assert.equal(viewerTestConn.status, 403);

      const viewerPaths: string[][] = [
        ['namespaces', 'default', 'clone-preview'],
        ['namespaces', 'default', 'export-yaml'],
        ['helmreleases', 'my-release', 'values'],
        ['audit'],
      ];
      for (const resource of viewerPaths) {
        const res = await resourceRoute.GET(
          new NextRequest(`http://localhost:3000/api/clusters/default/${resource.join('/')}`, { headers }),
          { params: Promise.resolve({ id: 'default', resource }) }
        );
        assert.equal(res.status, 403, `Expected 403 for viewer on ${resource.join('/')}`);
      }

      const aiRes = await aiSettingsRoute.GET(
        new NextRequest('http://localhost:3000/api/settings/ai', { headers })
      );
      assert.equal(aiRes.status, 403);
    });

    it('validates async DNS SSRF, redirect:error in ai-diagnostics, K8s selector/tailLines guards, WS scheme/maxPayload, and deploy hardening', async () => {
      const { resolveAndValidateOutboundUrl } = await import('../ssrf-guard');
      await assert.rejects(() => resolveAndValidateOutboundUrl('https://localhost/v1/models'));
      await assert.rejects(() => resolveAndValidateOutboundUrl('https://169.254.169.254/latest'));

      const aiSource = fs.readFileSync(
        path.join(process.cwd(), 'src/server/ai-diagnostics.ts'),
        'utf-8'
      );
      assert.ok(aiSource.includes('resolveAndValidateOutboundUrl'));
      assert.ok(aiSource.includes("redirect: 'error'"));

      const k8sSource = fs.readFileSync(
        path.join(process.cwd(), 'src/server/k8s-client.ts'),
        'utf-8'
      );
      assert.ok(k8sSource.includes('clampTailLines'));
      assert.ok(k8sSource.includes('assertValidK8sName'));

      const wsSource = fs.readFileSync(
        path.join(process.cwd(), 'src/server/terminal-ws.ts'),
        'utf-8'
      );
      assert.ok(wsSource.includes('maxPayload: 1024 * 1024'));
      assert.ok(wsSource.includes('expectedProto'));

      const deployYaml = fs.readFileSync(
        path.join(process.cwd(), 'deploy/portlight.yaml'),
        'utf-8'
      );
      assert.ok(deployYaml.includes('runAsNonRoot: true'));
      assert.ok(deployYaml.includes('allowPrivilegeEscalation: false'));
      assert.ok(deployYaml.includes('RuntimeDefault'));
      assert.ok(deployYaml.includes('readinessProbe:'));
      assert.ok(deployYaml.includes('livenessProbe:'));
    });
  });
});
