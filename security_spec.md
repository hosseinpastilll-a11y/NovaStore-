# NovaStore Stage 2 Security Specification (Phase 0 TDD)

## 1. Core Data Invariants
1. **PII Isolation**: User email addresses and personal preferences live strictly in `/users/{userId}/private/info` and are readable/writable only by the verified owner or an administrator.
2. **Zero Self-Elevation**: Customers creating `/users/{userId}` MUST set `role == 'customer'` and can NEVER modify `role` or write to `/admins/{userId}`.
3. **Admin Trust Anchor**: Administrator status requires either a verified `super_admin` custom claim assigned by the Firebase Admin SDK OR an existing document in `/admins/{request.auth.uid}`. The server-only `SUPER_ADMIN_EMAILS` allowlist may authorize the initial bootstrap API request; it is not embedded in Firestore rules. Client-editable profile fields and email text never grant database administrator privileges.
4. **Catalog Protection**: Unauthenticated visitors and customers can only read `/products/{productId}` where `status == 'published'`. Only administrators can create, update, publish/unpublish, or delete products.
5. **Order Integrity**: Customers can create pending orders strictly for themselves (`customerId == request.auth.uid`, `paymentStatus == 'pending'`, `orderStatus == 'pending'`). Customers can NEVER set `paymentStatus: 'paid'`, change `totalAmount`, or read another customer's orders.
6. **Review Authenticity**: Creating a review requires a verified signed-in user, `authorId == request.auth.uid`, `verifiedPurchase == false` (client cannot spoof verified purchases), and an existing target product (`exists(/databases/.../products/{productId})`).
7. **Immutable Audit Trail**: `/adminLogs/{logId}` is append-only by administrators (`update` and `delete` denied for everyone) and unreadable by non-admins.
8. **Temporal Integrity**: `createdAt` on create and `updatedAt` on update must equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Role Self-Elevation on Signup**: Customer creates `/users/u1` with `{ uid: 'u1', displayName: 'Mallory', role: 'super_admin' }` -> DENIED.
2. **Shadow Field Injection on Profile**: Customer updates `/users/u1` with `{ displayName: 'Ok', isVerifiedAdmin: true }` -> DENIED.
3. **Fake Payment Confirmation**: Customer creates `/orders/o1` with `{ customerId: 'u1', paymentStatus: 'paid', orderStatus: 'completed' }` -> DENIED.
4. **Cross-User Order Read**: Customer `u2` calls `get /orders/o1` where `customerId == 'u1'` -> DENIED.
5. **Client-Supplied Admin Claim**: A client changes their profile email or submits `role: 'super_admin'` in ordinary app data, then writes `/products/p1` -> DENIED; only a Firebase Admin SDK-issued custom claim grants the bootstrap super-admin role.
6. **Customer Product Creation**: Customer `u1` creates `/products/p99` -> DENIED.
7. **PII Leak**: Customer `u2` calls `get /users/u1/private/info` -> DENIED.
8. **Orphan Review / Spoofed Verified Badge**: User creates `/reviews/r1` with `verifiedPurchase: true` or non-existent `productId` -> DENIED.
9. **ID Poisoning**: Creating `/products/` with a 500-char ID or invalid characters (`../evil`) -> DENIED.
10. **Audit Log Tampering**: Admin attempts `update` or `delete` on `/adminLogs/log1` -> DENIED.
11. **Unscoped List Scraping**: Customer calls `list /orders` without `where('customerId', '==', uid)` -> DENIED.
12. **Client Timestamp Forgery**: Creating `/supportTickets/t1` with a past client timestamp instead of `request.time` -> DENIED.
