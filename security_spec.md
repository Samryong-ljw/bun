# Security Specification (Payload-First TDD)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid`) and use a valid ID matching `^[a-zA-Z0-9_\-]+$` with length `<= 128`.
2. New `/lostItems/{itemId}` documents MUST start with `status == '보관중'`, contain exact schema keys (`itemName`, `category`, `foundLocation`, `status`, `ownerId`, `createdAt`, `updatedAt`), and use server timestamps (`request.time`).
3. Updates to `/lostItems/{itemId}` MUST only be performed by the document owner (or verified admin), preserve `ownerId` and `createdAt`, update `updatedAt == request.time`, and only transition `status` from `'보관중'` to `'반환 완료'` (terminal state lock).
4. List and get queries on `/lostItems` MUST restrict reads to `resource.data.ownerId == request.auth.uid` (or verified admin).

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated create on `/lostItems/item1`
2. Unverified email create on `/lostItems/item1` (`email_verified: false`)
3. Identity spoofing on create (`ownerId: 'other-user-uid'` != `request.auth.uid`)
4. Initial status shortcutting on create (`status: '반환 완료'`)
5. Shadow field injection on create (`extraAdminFlag: true`)
6. Oversized string resource poisoning (`itemName` length > 100 or `foundLocation` length > 120)
7. Client-forged timestamp on create (`createdAt` != `request.time`)
8. Invalid path variable ID (`itemId` with spaces/special characters or > 128 chars)
9. Cross-user read/list scraping (`list` without owner filter or `get` of another user's document)
10. Cross-user update attempt (`update` on another user's item)
11. Terminal state bypass on update (`status: '반환 완료'` -> `'보관중'` by non-admin)
12. Shadow/immutable field mutation on update (`affectedKeys` includes `ownerId` or `itemName` by non-admin)
