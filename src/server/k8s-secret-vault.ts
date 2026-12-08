import * as k8s from '@kubernetes/client-node';
import fs from 'fs';

const SECRET_NAME = 'portlight-vault';
const KUBE_TIMEOUT_MS = 5000;
const RBAC_COOLDOWN_MS = 10 * 60 * 1000; // 10 minutes backoff after 403 Forbidden

interface VaultGlobalState {
  cachedCoreApi: k8s.CoreV1Api | null;
  initChecked: boolean;
  rbacForbidden: boolean;
  rbacCooldownUntil: number;
  warnedRbac: boolean;
  lastVaultError?: string;
}

const globalForVault = globalThis as typeof globalThis & {
  __portlightSecretVaultState?: VaultGlobalState;
};

function getState(): VaultGlobalState {
  if (!globalForVault.__portlightSecretVaultState) {
    globalForVault.__portlightSecretVaultState = {
      cachedCoreApi: null,
      initChecked: false,
      rbacForbidden: false,
      rbacCooldownUntil: 0,
      warnedRbac: false,
      lastVaultError: undefined,
    };
  }
  return globalForVault.__portlightSecretVaultState;
}

export interface KubeSecretWriteResult {
  ok: boolean;
  inCluster: boolean;
  forbidden?: boolean;
  error?: string;
}

export interface KubeSecretVaultStatus {
  inCluster: boolean;
  namespace: string;
  secretName: string;
  rbacForbidden: boolean;
  lastError?: string;
}

function getVaultNamespace(): string {
  if (process.env.PORTLIGHT_VAULT_NAMESPACE) {
    return process.env.PORTLIGHT_VAULT_NAMESPACE;
  }
  try {
    const nsPath = '/var/run/secrets/kubernetes.io/serviceaccount/namespace';
    if (fs.existsSync(nsPath)) {
      return fs.readFileSync(nsPath, 'utf-8').trim() || 'default';
    }
  } catch {
    // ignore
  }
  return 'default';
}

function getCoreApi(): k8s.CoreV1Api | null {
  const state = getState();
  if (state.initChecked) return state.cachedCoreApi;
  state.initChecked = true;

  try {
    const saTokenPath = '/var/run/secrets/kubernetes.io/serviceaccount/token';
    if (!fs.existsSync(saTokenPath)) {
      return null;
    }
    const kc = new k8s.KubeConfig();
    kc.loadFromCluster();
    state.cachedCoreApi = kc.makeApiClient(k8s.CoreV1Api);
    return state.cachedCoreApi;
  } catch {
    return null;
  }
}

function getStatusCode(err: any): number | undefined {
  return (
    err?.code ??
    err?.statusCode ??
    err?.response?.statusCode ??
    (typeof err?.body === 'string' && err.body.includes('"code":403') ? 403 : undefined)
  );
}

function withVaultTimeout<T>(promise: Promise<T>, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Kubernetes vault secret timeout (${KUBE_TIMEOUT_MS}ms) during ${label}`));
    }, KUBE_TIMEOUT_MS);
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

function recordRbacForbidden(operation: string, ns: string): void {
  const state = getState();
  state.rbacForbidden = true;
  state.rbacCooldownUntil = Date.now() + RBAC_COOLDOWN_MS;
  state.lastVaultError = `ServiceAccount in "${ns}" lacks RBAC permissions for Secret "${SECRET_NAME}" (403 Forbidden).`;

  if (!state.warnedRbac) {
    state.warnedRbac = true;
    console.warn(
      `[K8sSecretVault] RBAC 403 Forbidden during ${operation} on secret "${SECRET_NAME}" in namespace "${ns}". ` +
        `Multi-replica Secret sync paused for 10m; using local vault storage. Apply deploy/portlight-rbac.yaml to enable shared Secret persistence.`
    );
  }
}

function clearRbacForbidden(): void {
  const state = getState();
  state.rbacForbidden = false;
  state.rbacCooldownUntil = 0;
  state.warnedRbac = false;
  state.lastVaultError = undefined;
}

export function isKubeSecretRbacCooldown(): boolean {
  const state = getState();
  return state.rbacForbidden && Date.now() < state.rbacCooldownUntil;
}

export function getKubeSecretVaultStatus(): KubeSecretVaultStatus {
  const client = getCoreApi();
  const state = getState();
  return {
    inCluster: Boolean(client),
    namespace: getVaultNamespace(),
    secretName: SECRET_NAME,
    rbacForbidden: state.rbacForbidden,
    lastError: state.lastVaultError,
  };
}

export async function readKubeSecretKey(key: string): Promise<string | null> {
  const client = getCoreApi();
  if (!client) return null;
  if (isKubeSecretRbacCooldown()) return null;

  const ns = getVaultNamespace();
  try {
    const secret = await withVaultTimeout(
      client.readNamespacedSecret({ name: SECRET_NAME, namespace: ns }),
      `read/${key}`
    );
    clearRbacForbidden();
    const rawB64 = secret.data?.[key];
    if (!rawB64) return null;
    return Buffer.from(rawB64, 'base64').toString('utf-8');
  } catch (err: any) {
    const code = getStatusCode(err);
    if (code === 404) return null;
    if (code === 403) {
      recordRbacForbidden(`read/${key}`, ns);
      return null;
    }
    const errMsg = err?.message || String(err);
    getState().lastVaultError = errMsg;
    console.warn(`[K8sSecretVault] Could not read ${SECRET_NAME}/${key}:`, errMsg);
    return null;
  }
}

let kubeSecretWriteChain: Promise<unknown> = Promise.resolve();

function withKubeSecretWriteLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = kubeSecretWriteChain.then(fn, fn);
  kubeSecretWriteChain = next.catch(() => undefined);
  return next;
}

export async function writeKubeSecretKeyDetailed(key: string, value: string): Promise<KubeSecretWriteResult> {
  const client = getCoreApi();
  if (!client) {
    return { ok: false, inCluster: false };
  }

  return withKubeSecretWriteLock(async () => {
    const ns = getVaultNamespace();
    const b64 = Buffer.from(value, 'utf-8').toString('base64');
    const maxConflictRetries = 4;

    for (let attempt = 1; attempt <= maxConflictRetries; attempt++) {
      try {
        let existingSecret: k8s.V1Secret | null = null;
        try {
          existingSecret = await withVaultTimeout(
            client.readNamespacedSecret({ name: SECRET_NAME, namespace: ns }),
            `read-before-write/${key}`
          );
        } catch (readErr: any) {
          const code = getStatusCode(readErr);
          if (code === 403) {
            recordRbacForbidden(`write/${key}`, ns);
            return { ok: false, inCluster: true, forbidden: true, error: getState().lastVaultError };
          }
          if (code !== 404) {
            throw readErr;
          }
        }

        if (existingSecret) {
          const updatedData = { ...(existingSecret.data || {}), [key]: b64 };
          await withVaultTimeout(
            client.replaceNamespacedSecret({
              name: SECRET_NAME,
              namespace: ns,
              body: {
                ...existingSecret,
                data: updatedData,
              },
            }),
            `replace/${key}`
          );
        } else {
          await withVaultTimeout(
            client.createNamespacedSecret({
              namespace: ns,
              body: {
                apiVersion: 'v1',
                kind: 'Secret',
                metadata: {
                  name: SECRET_NAME,
                  namespace: ns,
                  labels: {
                    'app.kubernetes.io/managed-by': 'portlight',
                  },
                },
                type: 'Opaque',
                data: { [key]: b64 },
              },
            }),
            `create/${key}`
          );
        }

        clearRbacForbidden();
        return { ok: true, inCluster: true };
      } catch (err: any) {
        const code = getStatusCode(err);
        if (code === 403) {
          recordRbacForbidden(`write/${key}`, ns);
          return { ok: false, inCluster: true, forbidden: true, error: getState().lastVaultError };
        }
        if (code === 409 && attempt < maxConflictRetries) {
          console.warn(
            `[K8sSecretVault] 409 Conflict writing ${SECRET_NAME}/${key} (attempt ${attempt}/${maxConflictRetries}); retrying with latest resourceVersion.`
          );
          await new Promise((r) => setTimeout(r, 50 * attempt));
          continue;
        }
        const errMsg = err?.message || String(err);
        getState().lastVaultError = errMsg;
        console.warn(`[K8sSecretVault] Could not write ${SECRET_NAME}/${key}:`, errMsg);
        return { ok: false, inCluster: true, error: errMsg };
      }
    }

    return { ok: false, inCluster: true, error: 'Exceeded 409 Conflict retries writing Kubernetes Secret vault.' };
  });
}

export async function writeKubeSecretKey(key: string, value: string): Promise<boolean> {
  const result = await writeKubeSecretKeyDetailed(key, value);
  return result.ok;
}
