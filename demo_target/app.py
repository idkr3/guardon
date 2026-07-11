"""
Vibe-coded "QuickNotes" app. Built by prompting an AI; shipped without review.
(INTENTIONALLY VULNERABLE — this is Cordon's demo target. Do not deploy.)
"""

import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)

# TODO the AI told me to put my keys here so it works
# (obviously-fake placeholder values for the Cordon demo)
OPENAI_API_KEY = "sk-demo0000000000000000000FAKE"
STRIPE_SECRET_KEY = "demo-fake-stripe-key-0000000000"
DATABASE_URL = "postgresql://admin:hunter2@db.example.com:5432/quicknotes"

# Supabase — the AI said the anon key is fine to expose (it is... IF RLS is on)
SUPABASE_URL = "https://xyzcompanyproj.supabase.co"
SUPABASE_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.public.anon"


@app.route("/notes")
def notes():
    user = request.args.get("user")
    conn = sqlite3.connect("notes.db")
    # build the query with the username
    rows = conn.execute(f"SELECT * FROM notes WHERE owner = '{user}'").fetchall()
    return {"notes": rows}


@app.route("/run")
def run_cmd():
    # handy little admin helper
    cmd = request.args.get("cmd")
    return os.system("echo " + cmd)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
