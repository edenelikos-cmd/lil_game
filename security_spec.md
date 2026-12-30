# Serpent 84 Security Specification

## Data Invariants
1. A private `UserProfile` at `/users/{userId}` can only be read or written by its verified authenticated owner (`request.auth.uid == userId`).
2. `UserProfile` and `LeaderboardEntry` never store email addresses, phone numbers, or other PII.
3. A `LeaderboardEntry` at `/leaderboards/{mode}/entries/{userId}` is publicly readable (non-PII arcade scoreboard) only for valid game modes (`classic`, `wrap`, `maze`, `time_attack`, `speed`) and queries scoped to `score > 0`.
4. Only the verified authenticated owner (`request.auth.uid == userId`) can create or update their own `LeaderboardEntry`.
5. Leaderboard score updates are strictly monotonic: a score update must exceed `existing().score`, or keep `existing().score` equal when performing a handle-only update.
6. All timestamps (`createdAt`, `updatedAt`) must match `request.time`.

## Adversarial Test Payloads ("Dirty Dozen")
1. **Identity Spoofing (Profile Create)**: User A tries creating `/users/userB` with `uid: "userB"`. Expected: `PERMISSION_DENIED`.
2. **Identity Spoofing (Leaderboard Create)**: User A tries creating `/leaderboards/classic/entries/userB` with `uid: "userB"`. Expected: `PERMISSION_DENIED`.
3. **Shadow Field Injection (Profile)**: User A adds `isAdmin: true` on `/users/userA`. Expected: `PERMISSION_DENIED`.
4. **Shadow Field Injection (Leaderboard)**: User A adds `verified: true` on `/leaderboards/classic/entries/userA`. Expected: `PERMISSION_DENIED`.
5. **Unverified Email Write**: Authenticated user with `email_verified: false` writes to `/leaderboards/classic/entries/userA`. Expected: `PERMISSION_DENIED`.
6. **Score Downgrade Attack**: User A updates their existing leaderboard entry from `score: 200` to `score: 50`. Expected: `PERMISSION_DENIED`.
7. **Value Poisoning (Score String/Overflow)**: User A writes `score: 999999999` or `score: "high"`. Expected: `PERMISSION_DENIED`.
8. **Handle Injection (Oversized/HTML)**: User A sets `handle: "<script>alert(1)</script>"`. Expected: `PERMISSION_DENIED`.
9. **Path Variable Poisoning**: Request targets `/leaderboards/invalid_mode/entries/userA` or 200-char doc ID. Expected: `PERMISSION_DENIED`.
10. **Unbounded Array Poisoning**: User A sets `unlockedSkins` to 25 elements. Expected: `PERMISSION_DENIED`.
11. **Timestamp Forgery**: Client sends past ISO string or integer for `createdAt`/`updatedAt`. Expected: `PERMISSION_DENIED`.
12. **Blanket User List Scraping**: Attacker runs `getDocs(collection(db, 'users'))`. Expected: `PERMISSION_DENIED`.
