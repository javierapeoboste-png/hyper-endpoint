# Chile Web Factory — Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **User PII Isolation**: `/users/{userId}` contains email and profile data; only the authenticated owner (`request.auth.uid == userId`) or a verified admin can read or mutate it. List queries on `/users` are restricted to admins only.
2. **Project Ownership & Master Gate**: Every project in `/projects/{projectId}` has an immutable `ownerId == request.auth.uid`. Every subcollection (`/pages/{pageId}`, `/versions/{versionId}`, `/htmlChunks/{chunkId}`) enforces the Master Gate by fetching the parent project via `get()` and verifying `ownerId == request.auth.uid`.
3. **Commercial Order Integrity (`/orders/{orderId}`)**: Only verified project owners can create an order referencing their own `projectId` (`get(/projects/projectId).ownerId == request.auth.uid`), starting strictly at `fulfillmentStep == 1` with empty `publishedUrl` and safe initial statuses (`not_required`, `requested`, or `dns_pending`). Clients cannot self-approve fulfillment steps, domain registration, hosting, or SSL activation—only verified admins can transition order fulfillment states.
4. **Support & Domain Advisory Requests (`/supportRequests/{requestId}`)**: Verified owners can create support requests starting with `status == 'open'` and `adminReply == ''`, and read their own requests; only verified admins can read all requests, reply, or update resolution statuses.
5. **Global Limits Config (`/platformConfig/global`)**: Contains zero PII; `get` on `global` is readable for enforcing platform AI quotas while writes/lists are strictly restricted to verified admins.
6. **Admin RBAC Enforcement**: Templates (`/templates/{templateId}`), global components (`/components/{componentId}`), fulfillment statuses, and platform limits can only be mutated by verified admins (`email_verified == true` and either bootstrapped runtime admin `javierapeoboste@gmail.com` or doc exists in `/admins/{uid}`).
7. **Strict Schema & Temporal Integrity**: All `create` and `update` operations validate keys (`hasAll` / `hasOnly` / `affectedKeys().hasOnly()`), string sizes, enum allowlists, array bounds, ID regex (`^[a-zA-Z0-9_-]+$`), and server timestamps (`request.time`).

## 2. The "Dirty Dozen" Payloads (Expected PERMISSION_DENIED)
1. Unauthenticated write to `/projects/proj_1` or `/orders/ord_1`
2. Authenticated user creating `/projects/proj_2` or `/orders/ord_2` with spoofed `ownerId` belonging to another user
3. Authenticated user adding an extra ghost field (`isAdmin: true`) on `/users/{uid}` update
4. Non-admin verified user attempting to create a template in `/templates/tpl_1` or mutate `/platformConfig/global`
5. Non-admin verified user attempting to update `/orders/ord_1` `fulfillmentStep: 4`, `domainStatus: 'active'`, or `publishedUrl`
6. Unverified email user (`email_verified: false`) attempting admin mutation or order creation
7. Non-owner attempting to read `/users/other_uid`, `/orders/other_ord`, or `/supportRequests/other_req`
8. Non-owner attempting to list all `/projects`, `/orders`, or `/supportRequests` without ownership match
9. Non-owner attempting to create an order referencing `/projects/other_proj`
10. Owner attempting to change immutable `ownerId`, `projectId`, `amountClp`, or `createdAt` on `/orders/ord_1` update
11. Attacker injecting oversized >128 char or invalid-char document ID (`/orders/../../evil`)
12. Attacker bypassing `request.time` by submitting backdated client `createdAt` or `updatedAt` timestamp
