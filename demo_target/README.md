# QuickNotes (Cordon demo target)

A tiny, **intentionally vulnerable** app used to demo Cordon on camera.
It is never run or deployed — Cordon only reads its files statically.

Planted issues: hardcoded OpenAI/Stripe/AWS keys, a DB connection string, a
**committed `.env`**, a `.gitignore` that forgets `.env`, a Supabase project with
**no Row Level Security** in `schema.sql`, a **typosquatted/hallucinated**
dependency in `requirements.txt`, an f-string SQL query, `os.system` command
injection, `app.run(debug=True)`, a plain-`http://` API URL, and wildcard CORS.
