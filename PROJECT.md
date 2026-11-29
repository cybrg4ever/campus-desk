# Designing and Testing a Secure Student Help-Desk Portal

## Problem and question

A ticket may contain information intended for one student and the support team. Once a user signs in, the application still needs to decide whether that person can read or update a particular ticket. The research question is whether server-side role and ownership checks consistently enforce the intended permissions across listing, reading, replying and closing.

## Scope and design

The prototype contains three screens: sign-in, ticket list with a creation form, and ticket detail with a conversation. SQLite stores users, sessions, tickets and replies. Each ticket records its owner. Each reply references a ticket and its author. The server derives identity and role from a stored session. Foreign keys connect the records. The support role can access the full queue in this design.

| Operation | Owner | Other student | Support |
|---|---|---|---|
| Create own ticket | Yes | Yes, as its own owner | No |
| View an existing ticket | Yes | No | Yes |
| Reply to an open ticket | Yes | No | Yes |
| Close an open ticket | No | No | Yes |
| Reply after closure | No | No | No |

## Controls and evidence

The list and detail routes restrict the records returned by the database. The reply and closure routes use the same ticket ownership lookup. Checking the requested operation on the server protects routes even when a user navigates directly to a saved ticket address.

Each password is salted and hashed using PBKDF2-HMAC-SHA256 with 600,000 iterations. The session identifier changes on sign-in. The database retains its SHA-256 digest and a one-hour expiry. Sign-out invalidates the session. Cookies use HttpOnly and SameSite=Strict. The local HTTP demo omits the Secure cookie flag. A per-session form token protects state-changing requests. The server checks the Origin header when present.

SQL parameters keep user input separate from query syntax. The page renderer escapes user-controlled text before displaying it. The evaluation checks that an apostrophe survives storage and that literal angle brackets are escaped for display. Those cases exercise specific behavior and provide limited evidence about those controls.

## Evaluation

Run evaluate.py to reproduce the cases in evaluation.txt. The suite starts the real application handler, makes HTTP requests as the fictional users, checks response status and visible content, and checks stored data where relevant. The other-student test covers a direct request to a known ticket and an attempted reply; it also checks that the rejected reply was never saved. The closure test checks both the staff transition and refusal of a later reply.

The eleven test methods cover the role matrix, private ticket access, lifecycle rules, output handling, input validation, session rotation, expiry, logout, and form verification. These are automated functional security checks on a local application. Deployment security, load testing and usability with real students require separate evaluation.

## Reference points

- OWASP, Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP, Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP, Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
