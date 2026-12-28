# Fixing the OWASP Top 10 in real code

A small Flask + SQLite notes app (register, log in, add and view notes).
The first commit is a **deliberately vulnerable** version with five flaws.
Each later commit fixes exactly one flaw and adds a test that proves it.

| # | Flaw | OWASP 2021 category | Fix commit |
|---|------|---------------------|-----------|
| 1 | SQL injection in login | A03 Injection | `397c5e9` |
| 2 | Plain-text passwords | A02 Cryptographic Failures | `986575a` |
| 3 | Notes readable by any user (IDOR) | A01 Broken Access Control | `ca2ad13` |
| 4 | Stored XSS in note content | A03 Injection | `58a8858` |
| 5 | Hardcoded secret and debug mode on | A05 Security Misconfiguration | `bb8a0c4` |

See the before and after of any fix with `git show <commit>`.

## Run it

```bash
pip install -r requirements.txt
python app.py            # debug is off; use FLASK_DEBUG=1 for local development
python -m pytest tests/ -v
```

## The five fixes

### 1. SQL injection (A03)

**Before** — the query was built by string formatting, so `alice' --` closed the quote and commented out the password check:

```python
query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
user = db.execute(query).fetchone()
```

**After** — input is bound as a parameter and can never change the query's structure:

```python
user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
```

**Test** — `tests/test_1_sql_injection.py` logs in as `alice' --` with a wrong password and asserts login fails.

### 2. Plain-text passwords (A02)

**Before** — the password went into the database as typed:

```python
db.execute("INSERT INTO users (username, password) VALUES (?, ?)",
           (request.form["username"], request.form["password"]))
```

**After** — a salted hash is stored and checked:

```python
hashed = generate_password_hash(request.form["password"])
...
if user and check_password_hash(user["password"], password):
```

**Test** — `tests/test_2_password_hashing.py` reads the row straight from the database and asserts it is not the plain password and is a `pbkdf2:` / `scrypt:` hash.

### 3. Broken access control / IDOR (A01)

**Before** — any logged-in user could read any note by changing the id in the URL:

```python
note = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
```

**After** — the query also requires the note to belong to the logged-in user:

```python
note = db.execute("SELECT * FROM notes WHERE id = ? AND user_id = ?",
                  (note_id, user_id)).fetchone()
```

**Test** — `tests/test_3_idor.py` has one user create a note and a second user request it by id; the response must be 404 and must not contain the text.

### 4. Stored XSS (A03)

**Before** — `|safe` turned off Jinja2's escaping, so a note containing `<script>` ran in the browser:

```jinja
{{ note['content']|safe }}
```

**After** — Jinja2's default autoescaping turns `<script>` into `&lt;script&gt;`:

```jinja
{{ note['content'] }}
```

**Test** — `tests/test_4_xss.py` saves `<script>alert('xss')</script>` as a note and asserts the raw tag is absent and the escaped form is present, on both the list page and the detail page.

### 5. Security misconfiguration (A05)

**Before** — a secret committed in source (anyone could forge session cookies) and debug mode forced on (exposes the interactive debugger and stack traces):

```python
app.secret_key = "super-secret-key-123"
app.debug = True
```

**After** — the secret comes from the environment or is generated randomly, and debug is off unless explicitly enabled:

```python
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.debug = os.environ.get("FLASK_DEBUG") == "1"
```

**Test** — `tests/test_5_misconfiguration.py` asserts debug is off, the old key is gone, and the string no longer appears in the source.

## Proof that the tests catch the flaws

The tests were also run against the original vulnerable commit (`6b971f9`): the 8 security tests fail there and pass on the fixed code. The 3 "normal use still works" tests pass on both.

## Notes

- Sessions are signed Flask cookies. For production, also set `SESSION_COOKIE_SECURE` and serve over HTTPS.
- Out of scope for this exercise: CSRF protection and login rate limiting.
