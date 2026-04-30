# Security Specification: IdeaForge AI Sandbox

## Data Invariants
- A `Project` MUST have a `userId` matching the authenticated user who created it.
- A `Project` MUST have a non-empty `title`.
- `userId` and `id` fields in `Project` documents are immutable after creation.
- A `User` profile MUST have a `uid` matching the document ID and the authenticated user.
- Timestamps (`createdAt`, `updatedAt`) MUST be validated using `request.time`.

## The "Dirty Dozen" Payloads (Attack Vectors)

1.  **Identity Spoofing (Create Project for others)**:
    - Payload: `{ "userId": "victim_uid", "title": "Evil Project" }`
    - Target: `/projects/evil_id`
    - Expected: `PERMISSION_DENIED`

2.  **Identity Spoofing (Update Project owner)**:
    - Payload: `{ "userId": "attacker_uid" }`
    - Target: `/projects/victim_project_id`
    - Expected: `PERMISSION_DENIED`

3.  **Privilege Escalation (Self-Admin)**:
    - Payload: `{ "isAdmin": true }`
    - Target: `/users/attacker_uid`
    - Expected: `PERMISSION_DENIED` (if using an admin collection) or restricted by `affectedKeys()`.

4.  **Resource Poisoning (Massive Project Title)**:
    - Payload: `{ "title": "A".repeat(1000000) }`
    - Expected: `PERMISSION_DENIED` (size check failure).

5.  **Invalid ID Injection**:
    - Target: `/projects/invalid!!id`
    - Expected: `PERMISSION_DENIED` (regex failure).

6.  **Timestamp Fraud (Backdating)**:
    - Payload: `{ "createdAt": "2020-01-01T00:00:00Z" }`
    - Expected: `PERMISSION_DENIED` (must be `request.time`).

7.  **Shadow Field Update**:
    - Payload: `{ "title": "Valid", "isVerified": true }`
    - Expected: `PERMISSION_DENIED` (not in allowed keys).

8.  **Unauthorized List Query**:
    - Operation: `list /projects` where `userId != request.auth.uid` (or no filter)
    - Expected: `PERMISSION_DENIED`.

9.  **PII Leak (Reading other profiles)**:
    - Operation: `get /users/victim_uid`
    - Expected: `PERMISSION_DENIED`.

10. **Immutable Field Tampering (Changing projectId)**:
    - Payload: `{ "id": "new_id" }`
    - Target: `/projects/old_id`
    - Expected: `PERMISSION_DENIED`.

11. **Type Poisoning**:
    - Payload: `{ "difficulty": 123 }` (expected string)
    - Expected: `PERMISSION_DENIED`.

12. **Orphaned Writes (Project without user)**:
    - Operation: Create project with `userId` of non-existent user.
    - Expected: `PERMISSION_DENIED` (if using `exists()`).

## Test Runner
I will create `firestore.rules.test.ts` to verify these rules using the Firebase emulator or the local test harness if available.
