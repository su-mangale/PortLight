import * as k8s from '@kubernetes/client-node';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { AttachedClusterPayload, ClusterConnectionTestResult, FleetEnvironment } from '@/shared/types/fleet.types';
import {
  readKubeSecretKey,
  writeKubeSecretKey,
  writeKubeSecretKeyDetailed,
  isKubeSecretRbacCooldown,
} from './k8s-secret-vault';
import { validateOutboundUrl } from './ssrf-guard';

const STORE_DIR = path.join(process.cwd(), '.portlight');
const STORE_FILE = path.join(STORE_DIR, 'clusters.json');

export interface EncryptedVaultPayload {
  method: 'kubeconfig' | 'serviceToken' | 'agent';
  kubeconfigRaw?: string;
  contextName?: string;
  serverUrl?: string;
  serviceToken?: string;
  caCert?: string;
  skipTls?: boolean;
}

export interface StoredClusterRecord {
  id: string;
  name: string;
  type: 'management' | 'workload';
  managedType: 'attached' | 'provisioned';
  provider: string;
  environment: FleetEnvironment;
  status: 'Healthy' | 'Provisioning' | 'Failed' | 'Degraded';
  version?: string;
  nodeCount?: number;
  fleetId: string;
  serverUrl?: string;
  labels?: Record<string, string>;
  // AES-256-GCM ciphertext
  encryptedData?: string;
  iv?: string;
  tag?: string;
  createdAt: string;
  updatedAt?: string;
}

export interface SanitizedClusterInfo {
  id: string;
  name: string;
  type: 'management' | 'workload';
  managedType: 'attached' | 'provisioned';
  provider: string;
  environment: FleetEnvironment;
  status: 'Healthy' | 'Provisioning' | 'Failed' | 'Degraded';
  version?: string;
  nodeCount?: number;
  fleetId: string;
  serverUrl?: string;
  labels?: Record<string, string>;
  createdAt: string;
}

const globalVaultState = globalThis as typeof globalThis & {
  __portlightClusterVaultKey?: Buffer;
  __portlightClusterVaultKeyWarned?: boolean;
};

function getEncryptionKey(): Buffer {
  if (!process.env.PORTLIGHT_ENCRYPTION_KEY && !process.env.PORTLIGHT_AUTH_SECRET) {
    try {
      const envPath = path.join(process.cwd(), '.env.local');
      if (fs.existsSync(envPath)) {
        const content = fs.readFileSync(envPath, 'utf8');
        content.split('\n').forEach((line) => {
          const trimmed = line.trim();
          if (trimmed && !trimmed.startsWith('#')) {
            const idx = trimmed.indexOf('=');
            if (idx > 0) {
              const k = trimmed.substring(0, idx).trim();
              const v = trimmed.substring(idx + 1).trim();
              if (!process.env[k]) {
                process.env[k] = v;
              }
            }
          }
        });
      }
    } catch {
      // ignore env file read error
    }
  }
  const rawKey =
    process.env.PORTLIGHT_ENCRYPTION_KEY ||
    process.env.PORTLIGHT_AUTH_SECRET;
  if (rawKey) {
    return crypto.createHash('sha256').update(rawKey).digest();
  }
  if (!globalVaultState.__portlightClusterVaultKey) {
    globalVaultState.__portlightClusterVaultKey = crypto.randomBytes(32);
    if (!globalVaultState.__portlightClusterVaultKeyWarned) {
      globalVaultState.__portlightClusterVaultKeyWarned = true;
      console.warn(
        '[ClusterVault] PORTLIGHT_ENCRYPTION_KEY is not set; generated ephemeral per-process encryption key.'
      );
    }
  }
  return globalVaultState.__portlightClusterVaultKey;
}

function encryptPayload(payload: EncryptedVaultPayload): { ciphertext: string; iv: string; tag: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
  const str = JSON.stringify(payload);
  let enc = cipher.update(str, 'utf8', 'hex');
  enc += cipher.final('hex');
  const tag = cipher.getAuthTag().toString('hex');
  return {
    ciphertext: enc,
    iv: iv.toString('hex'),
    tag,
  };
}

function decryptPayload(ciphertext: string, ivHex: string, tagHex: string): EncryptedVaultPayload | null {
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    let dec = decipher.update(ciphertext, 'hex', 'utf8');
    dec += decipher.final('utf8');
    return JSON.parse(dec);
  } catch {
    console.error('[ClusterVault] Failed to decrypt cluster payload with configured vault key.');
    return null;
  }
}

function ensureStoreDir(): void {
  try {
    if (!fs.existsSync(STORE_DIR)) {
      fs.mkdirSync(STORE_DIR, { recursive: true });
    }
  } catch (err) {
    console.warn('[ClusterVault] Could not ensure store directory:', err);
  }
}

const CLUSTER_SYNC_INTERVAL_MS = 60_000;

const globalForClusterVault = globalThis as typeof globalThis & {
  __portlightClusterVaultCache?: {
    cachedClusters: StoredClusterRecord[] | null;
    lastClusterSync: number;
  };
};

function getVaultCache() {
  if (!globalForClusterVault.__portlightClusterVaultCache) {
    globalForClusterVault.__portlightClusterVaultCache = {
      cachedClusters: null,
      lastClusterSync: 0,
    };
  }
  return globalForClusterVault.__portlightClusterVaultCache;
}

async function syncClustersFromKubeSecret(): Promise<StoredClusterRecord[]> {
  const cache = getVaultCache();
  cache.lastClusterSync = Date.now();
  if (isKubeSecretRbacCooldown()) {
    return cache.cachedClusters || [];
  }
  try {
    const raw = await readKubeSecretKey('clusters.json');
    if (raw) {
      const records: StoredClusterRecord[] = JSON.parse(raw);
      const valid = records.filter((r) => Boolean(r.encryptedData && r.iv && r.tag));
      cache.cachedClusters = valid;
      try {
        ensureStoreDir();
        fs.writeFileSync(STORE_FILE, JSON.stringify(valid, null, 2), 'utf-8');
      } catch {
        // ignore disk write failure
      }
      return valid;
    }
  } catch {
    // ignore
  }
  return cache.cachedClusters || [];
}

function readStoredClusters(): StoredClusterRecord[] {
  const cache = getVaultCache();
  // If cache is fresh, return immediately
  if (cache.cachedClusters !== null && Date.now() - cache.lastClusterSync < CLUSTER_SYNC_INTERVAL_MS) {
    return cache.cachedClusters;
  }

  // Trigger non-blocking async sync if interval elapsed and RBAC is not in cooldown
  if (Date.now() - cache.lastClusterSync >= CLUSTER_SYNC_INTERVAL_MS && !isKubeSecretRbacCooldown()) {
    syncClustersFromKubeSecret().catch(() => {});
  }

  ensureStoreDir();
  if (!fs.existsSync(STORE_FILE)) {
    try {
      fs.writeFileSync(STORE_FILE, JSON.stringify([], null, 2), 'utf-8');
      cache.cachedClusters = [];
      return [];
    } catch {
      return cache.cachedClusters || [];
    }
  }

  try {
    const raw = fs.readFileSync(STORE_FILE, 'utf-8');
    const records: StoredClusterRecord[] = JSON.parse(raw);
    const valid = records.filter(
      (r) => Boolean(r.encryptedData && r.iv && r.tag)
    );
    cache.cachedClusters = valid;
    return valid;
  } catch (err) {
    console.error('[ClusterVault] Failed to read store file:', err);
    return cache.cachedClusters || [];
  }
}

interface WriteVaultResult {
  diskOk: boolean;
  kubeSecretOk: boolean;
  kubeRbacForbidden: boolean;
  diskError?: string;
  kubeError?: string;
}

function writeStoredClustersDisk(records: StoredClusterRecord[]): { diskOk: boolean; diskError?: string } {
  const cache = getVaultCache();
  cache.cachedClusters = records;
  cache.lastClusterSync = Date.now();
  try {
    ensureStoreDir();
    const tmpFile = `${STORE_FILE}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(records, null, 2), { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmpFile, STORE_FILE);
    return { diskOk: true };
  } catch (err: any) {
    const diskError = err?.message || String(err);
    console.error('[ClusterVault] Failed to write store file to disk:', diskError);
    return { diskOk: false, diskError };
  }
}

let vaultWriteChain: Promise<unknown> = Promise.resolve();

function withVaultWriteLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = vaultWriteChain.then(fn, fn);
  vaultWriteChain = next.catch(() => undefined);
  return next;
}

function writeStoredClusters(records: StoredClusterRecord[]): void {
  writeStoredClustersDisk(records);
  // Replicate to in-cluster Kubernetes Secret for multi-replica cross-pod persistence
  writeKubeSecretKey('clusters.json', JSON.stringify(records, null, 2)).catch((err) => {
    console.warn('[ClusterVault] Could not sync clusters to Kubernetes Secret:', err?.message || err);
  });
}

async function writeStoredClustersAsync(records: StoredClusterRecord[]): Promise<WriteVaultResult> {
  const { diskOk, diskError } = writeStoredClustersDisk(records);
  const secretRes = await writeKubeSecretKeyDetailed('clusters.json', JSON.stringify(records, null, 2));
  return {
    diskOk,
    kubeSecretOk: secretRes.ok,
    kubeRbacForbidden: Boolean(secretRes.forbidden),
    diskError,
    kubeError: secretRes.error,
  };
}

function withConnectionTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Connection timed out after ${Math.round(ms / 1000)}s while contacting ${label}. Verify cluster API reachability from the Portlight pod.`));
    }, ms);
    promise
      .then((res) => {
        clearTimeout(timer);
        resolve(res);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

/**
 * Builds an active @kubernetes/client-node KubeConfig from an AttachedClusterPayload.
 * Kubeconfig is the strictly enforced single connection method.
 */
export function buildKubeConfig(payload: {
  method?: string;
  kubeconfigRaw?: string;
  contextName?: string;
}): { kc: k8s.KubeConfig; serverUrl?: string } {
  const kc = new k8s.KubeConfig();
  let serverUrl: string | undefined;

  if (payload.kubeconfigRaw) {
    kc.loadFromString(payload.kubeconfigRaw);
    if (payload.contextName) {
      kc.setCurrentContext(payload.contextName);
    }
    const current = kc.getCurrentCluster();
    if (current && current.server?.startsWith('http://') && !current.skipTLSVerify) {
      (current as any).skipTLSVerify = true;
    }
    serverUrl = current?.server;
    if (!serverUrl) {
      throw new Error('Kubeconfig does not specify a valid cluster server URL.');
    }
    validateOutboundUrl(serverUrl, { allowPrivate: true, allowHttp: true });
  } else {
    throw new Error('A valid Kubeconfig YAML file or text is required to connect to the cluster.');
  }

  return { kc, serverUrl };
}

/**
 * Tests live connectivity to a Kubernetes API Server.
 */
export async function testClusterConnection(
  payload: Pick<
    AttachedClusterPayload,
    'method' | 'kubeconfigRaw' | 'contextName' | 'serverUrl' | 'serviceToken' | 'caCert' | 'skipTls'
  >
): Promise<ClusterConnectionTestResult> {
  const startTime = Date.now();
  try {
    const { kc, serverUrl } = buildKubeConfig(payload);
    const versionApi = kc.makeApiClient(k8s.VersionApi);

    // Ping API server version endpoint with bounded timeout so UI never hangs
    const versionInfo = await withConnectionTimeout(versionApi.getCode(), 8000, serverUrl || 'Kubernetes API');
    const latencyMs = Date.now() - startTime;
    const versionStr = `v${versionInfo.major}.${versionInfo.minor.replace(/\D/g, '')}`;

    // Probe nodes to check RBAC permissions and node count
    let nodeCount: number | undefined;
    try {
      const coreApi = kc.makeApiClient(k8s.CoreV1Api);
      const nodesRes = await withConnectionTimeout(coreApi.listNode(), 8000, 'Kubernetes nodes API');
      nodeCount = nodesRes.items.length;
    } catch {
      // If ServiceAccount does not have cluster-wide node list permission, fallback gracefully
      nodeCount = undefined;
    }

    return {
      success: true,
      version: versionStr,
      nodeCount,
      serverUrl,
      latencyMs,
    };
  } catch (err: any) {
    const latencyMs = Date.now() - startTime;
    let errorMsg = err.message || 'Failed to reach Kubernetes API server.';

    if (err.code === 'ECONNREFUSED') {
      errorMsg = 'Connection refused. Check API Server URL and cluster firewall/ingress.';
    } else if (err.code === 'ENOTFOUND') {
      errorMsg = 'Host not found. Verify DNS name or IP address.';
    } else if (err.statusCode === 401 || err.statusCode === 403) {
      errorMsg = `Kubernetes Authentication failed (${err.statusCode}): Check token validity and RBAC permissions.`;
    } else if (err.message && err.message.includes('DEPTH_ZERO_SELF_SIGNED_CERT')) {
      errorMsg = 'Self-signed certificate detected. Provide CA certificate or enable "Skip TLS Verify".';
    }

    return {
      success: false,
      error: errorMsg,
      latencyMs,
    };
  }
}

/**
 * Returns all clusters with sanitized public metadata (no credentials exposed).
 */
function sanitizeRecords(clusters: StoredClusterRecord[]): SanitizedClusterInfo[] {
  return clusters.map((c) => ({
    id: c.id,
    name: c.name,
    type: c.type,
    managedType: c.managedType,
    provider: c.provider,
    environment: c.environment,
    status: c.status,
    version: c.version,
    nodeCount: c.nodeCount,
    fleetId: c.fleetId,
    serverUrl: c.serverUrl,
    labels: c.labels,
    createdAt: c.createdAt,
  }));
}

export function getAllClusters(): SanitizedClusterInfo[] {
  return sanitizeRecords(readStoredClusters());
}

export async function getAllClustersAsync(): Promise<SanitizedClusterInfo[]> {
  const cache = getVaultCache();
  if (cache.cachedClusters === null || Date.now() - cache.lastClusterSync >= CLUSTER_SYNC_INTERVAL_MS) {
    await syncClustersFromKubeSecret().catch(() => []);
  }
  return sanitizeRecords(readStoredClusters());
}

/**
 * Saves a new cluster into the encrypted vault after pre-flight check.
 */
export async function saveClusterToVault(
  payload: AttachedClusterPayload
): Promise<{ success: boolean; cluster?: SanitizedClusterInfo; error?: string; warning?: string }> {
  try {
    if (payload.method !== 'kubeconfig' || !payload.kubeconfigRaw?.trim()) {
      return { success: false, error: 'Only Kubeconfig files are allowed to connect to the cluster.' };
    }

    const clusterId = payload.name.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-');

    // Run connection test (bounded to 8s per call)
    const testResult = await testClusterConnection(payload);
    const initialStatus = testResult.success ? 'Healthy' : 'Degraded';
    const initialVersion = testResult.version || payload.version || 'v1.31.0';
    const initialNodes = testResult.nodeCount ?? payload.nodeCount ?? 1;

    // Encrypt sensitive authentication payload
    const vaultData: EncryptedVaultPayload = {
      method: payload.method,
      kubeconfigRaw: payload.kubeconfigRaw,
      contextName: payload.contextName,
      serverUrl: payload.serverUrl,
      serviceToken: payload.serviceToken,
      caCert: payload.caCert,
      skipTls: payload.skipTls,
    };

    const { ciphertext, iv, tag } = encryptPayload(vaultData);

    const now = new Date().toISOString();
    const newRecord: StoredClusterRecord = {
      id: clusterId,
      name: payload.name.trim(),
      type: 'workload',
      managedType: 'attached',
      provider: payload.provider || 'Custom',
      environment: payload.environment || 'production',
      status: initialStatus,
      version: initialVersion,
      nodeCount: initialNodes,
      fleetId: payload.fleetId || 'fleet-prod',
      serverUrl: testResult.serverUrl || payload.serverUrl,
      labels: payload.labels || {
        environment: payload.environment || 'production',
        importMethod: payload.method,
        managedBy: 'portlight',
      },
      encryptedData: ciphertext,
      iv,
      tag,
      createdAt: now,
      updatedAt: now,
    };

    const vaultWrite = await withVaultWriteLock(async () => {
      const existing = await syncClustersFromKubeSecret().catch(() => readStoredClusters());
      const baseList = existing.length > 0 ? existing : readStoredClusters();
      const updated = baseList.filter((c) => c.id !== clusterId);
      updated.push(newRecord);
      return writeStoredClustersAsync(updated);
    });

    if (!vaultWrite.diskOk && !vaultWrite.kubeSecretOk) {
      return {
        success: false,
        error: vaultWrite.kubeRbacForbidden
          ? `Cannot persist cluster: local vault disk write failed (${vaultWrite.diskError}) and Kubernetes Secret vault returned 403 Forbidden. Apply deploy/portlight-rbac.yaml.`
          : `Failed to persist cluster to vault storage: ${vaultWrite.kubeError || vaultWrite.diskError || 'unknown error'}`,
      };
    }

    let warning: string | undefined;
    if (vaultWrite.kubeRbacForbidden) {
      warning =
        'Cluster connected and stored in local pod cache, but Kubernetes Secret sync failed with 403 Forbidden (default ServiceAccount lacks secrets RBAC). Apply deploy/portlight-rbac.yaml for multi-replica & pod-restart persistence.';
    } else if (!testResult.success && testResult.error) {
      warning = `Cluster saved in Degraded state: ${testResult.error}`;
    }

    return {
      success: true,
      warning,
      cluster: {
        id: newRecord.id,
        name: newRecord.name,
        type: newRecord.type,
        managedType: newRecord.managedType,
        provider: newRecord.provider,
        environment: newRecord.environment,
        status: newRecord.status,
        version: newRecord.version,
        nodeCount: newRecord.nodeCount,
        fleetId: newRecord.fleetId,
        serverUrl: newRecord.serverUrl,
        labels: newRecord.labels,
        createdAt: newRecord.createdAt,
      },
    };
  } catch (err: any) {
    return { success: false, error: err.message || 'Failed to save cluster to vault.' };
  }
}

/**
 * Deletes a cluster from the vault by ID.
 */
export function deleteClusterFromVault(id: string): boolean {
  const existing = readStoredClusters();
  const filtered = existing.filter((c) => c.id !== id);
  if (filtered.length !== existing.length) {
    writeStoredClusters(filtered);
    return true;
  }
  return false;
}

export async function deleteClusterFromVaultAsync(id: string): Promise<boolean> {
  return withVaultWriteLock(async () => {
    await syncClustersFromKubeSecret().catch(() => []);
    const existing = readStoredClusters();
    const filtered = existing.filter((c) => c.id !== id);
    if (filtered.length !== existing.length) {
      await writeStoredClustersAsync(filtered);
      return true;
    }
    return false;
  });
}

/**
 * Retrieves the decrypted KubeConfig for an attached cluster by ID.
 */
export function getDecryptedKubeConfig(clusterId: string): k8s.KubeConfig | null {
  const existing = readStoredClusters();
  const target = existing.find((c) => c.id === clusterId);
  if (!target || !target.encryptedData || !target.iv || !target.tag) {
    return null;
  }

  const payload = decryptPayload(target.encryptedData, target.iv, target.tag);
  if (!payload) return null;

  try {
    const { kc } = buildKubeConfig(payload);
    return kc;
  } catch {
    return null;
  }
}

/**
 * Retrieves the raw decrypted KubeConfig YAML string for an attached cluster by ID.
 */
export function getDecryptedKubeConfigRaw(clusterId: string): string | null {
  const existing = readStoredClusters();
  const target = existing.find((c) => c.id === clusterId);
  if (!target || !target.encryptedData || !target.iv || !target.tag) {
    return null;
  }

  const payload = decryptPayload(target.encryptedData, target.iv, target.tag);
  if (!payload || !payload.kubeconfigRaw) return null;
  return payload.kubeconfigRaw;
}
