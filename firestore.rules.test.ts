/**
 * Security Rules Verification Contract for /lostItems/{itemId}
 * Covers the Dirty Dozen adversarial payloads defined in security_spec.md.
 */

export interface LostItemPayload {
  itemName: string;
  category: string;
  foundLocation: string;
  status: '보관중' | '반환 완료';
  ownerId: string;
  createdAt: number;
  updatedAt: number;
  [extra: string]: unknown;
}

export interface MockAuthContext {
  uid: string | null;
  emailVerified: boolean;
  email?: string;
}

const VALID_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;
const ALLOWED_KEYS = [
  'itemName',
  'category',
  'foundLocation',
  'status',
  'ownerId',
  'createdAt',
  'updatedAt',
] as const;

export function simulateLostItemCreate(
  auth: MockAuthContext,
  itemId: string,
  data: Record<string, unknown>,
  serverTime: number
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth.uid || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (!VALID_ID_REGEX.test(itemId)) return 'PERMISSION_DENIED';

  const keys = Object.keys(data);
  if (!ALLOWED_KEYS.every((k) => keys.includes(k))) return 'PERMISSION_DENIED';
  if (!keys.every((k) => (ALLOWED_KEYS as readonly string[]).includes(k))) {
    return 'PERMISSION_DENIED';
  }

  if (typeof data.itemName !== 'string' || data.itemName.length < 1 || data.itemName.length > 100) {
    return 'PERMISSION_DENIED';
  }
  if (typeof data.category !== 'string' || data.category.length < 1 || data.category.length > 50) {
    return 'PERMISSION_DENIED';
  }
  if (
    typeof data.foundLocation !== 'string' ||
    data.foundLocation.length < 1 ||
    data.foundLocation.length > 120
  ) {
    return 'PERMISSION_DENIED';
  }
  if (data.status !== '보관중') return 'PERMISSION_DENIED';
  if (data.ownerId !== auth.uid) return 'PERMISSION_DENIED';
  if (data.createdAt !== serverTime || data.updatedAt !== serverTime) return 'PERMISSION_DENIED';

  return 'ALLOW';
}

export function simulateLostItemReturnUpdate(
  auth: MockAuthContext,
  itemId: string,
  existing: LostItemPayload,
  incoming: Record<string, unknown>,
  serverTime: number
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth.uid || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (!VALID_ID_REGEX.test(itemId)) return 'PERMISSION_DENIED';
  if (existing.ownerId !== auth.uid) return 'PERMISSION_DENIED';
  if (existing.status !== '보관중') return 'PERMISSION_DENIED';

  const changedKeys = Object.keys(incoming).filter(
    (k) => incoming[k] !== (existing as Record<string, unknown>)[k]
  );
  if (!changedKeys.every((k) => k === 'status' || k === 'updatedAt')) {
    return 'PERMISSION_DENIED';
  }
  if (incoming.status !== '반환 완료') return 'PERMISSION_DENIED';
  if (incoming.updatedAt !== serverTime) return 'PERMISSION_DENIED';

  return 'ALLOW';
}
