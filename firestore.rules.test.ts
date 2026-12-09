/**
 * Security Rules Verification Contract for /lostItems/{itemId}
 * Validates strict schema bounds, Base64 image size/prefix limits, and terminal status lock.
 */

export interface LostItemPayload {
  itemName: string;
  category: string;
  foundLocation: string;
  acquiredDate: string;
  custodyDays: number;
  storageLocation: string;
  memo: string;
  photoDataUrl: string;
  status: '보관중' | '반환 완료';
  createdAt: number;
  updatedAt: number;
  [extra: string]: unknown;
}

const VALID_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;
const VALID_DATE_REGEX = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const VALID_PHOTO_REGEX = /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/;
const ALLOWED_KEYS = [
  'itemName',
  'category',
  'foundLocation',
  'acquiredDate',
  'custodyDays',
  'storageLocation',
  'memo',
  'photoDataUrl',
  'status',
  'createdAt',
  'updatedAt',
] as const;

export function simulateLostItemCreate(
  itemId: string,
  data: Record<string, unknown>,
  serverTime: number
): 'ALLOW' | 'PERMISSION_DENIED' {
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
  if (typeof data.acquiredDate !== 'string' || !VALID_DATE_REGEX.test(data.acquiredDate)) {
    return 'PERMISSION_DENIED';
  }
  if (
    typeof data.custodyDays !== 'number' ||
    !Number.isInteger(data.custodyDays) ||
    data.custodyDays < 0 ||
    data.custodyDays > 36500
  ) {
    return 'PERMISSION_DENIED';
  }
  if (typeof data.storageLocation !== 'string' || data.storageLocation.length > 120) {
    return 'PERMISSION_DENIED';
  }
  if (typeof data.memo !== 'string' || data.memo.length > 300) {
    return 'PERMISSION_DENIED';
  }
  if (
    typeof data.photoDataUrl !== 'string' ||
    data.photoDataUrl.length > 450000 ||
    (data.photoDataUrl !== '' && !VALID_PHOTO_REGEX.test(data.photoDataUrl))
  ) {
    return 'PERMISSION_DENIED';
  }
  if (data.status !== '보관중') return 'PERMISSION_DENIED';
  if (data.createdAt !== serverTime || data.updatedAt !== serverTime) return 'PERMISSION_DENIED';

  return 'ALLOW';
}

export function simulateLostItemReturnUpdate(
  itemId: string,
  existing: LostItemPayload,
  incoming: Record<string, unknown>,
  serverTime: number
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!VALID_ID_REGEX.test(itemId)) return 'PERMISSION_DENIED';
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
