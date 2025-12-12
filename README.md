HXWeb backend (auth)

This is a minimal Express-based authentication API used by the static site.

Quick start

1. Install dependencies (Node.js 16+ recommended):

```bash
cd backend
npm install
```

2. Copy .env.example to .env and set a strong SECRET. Optionally set ADMIN_USER and ADMIN_PASS to create an initial admin account on startup.

3. Start the server:

```bash
npm start
```

The API will listen on port 3000 by default. Endpoints:

- POST /api/signup  { username, password }
- POST /api/login   { username, password } -> returns { token, user }
- GET  /api/me      (Authorization: Bearer <token>)
- GET  /api/users   (admin only)

Notes

- Passwords are hashed with bcrypt.
- Tokens are signed with the `SECRET` in .env.
- The database file is `backend/users.db` (SQLite). Back up this file to preserve user accounts.

Security

- For production, set a strong random `SECRET` and run behind HTTPS.
- Consider adding rate-limiting and stronger validation for usernames and passwords.
