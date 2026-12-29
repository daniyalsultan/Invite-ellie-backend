# Tricks

- `requirements.txt` is UTF-16, so searching it finds nothing. Read it with `python -X utf8 -c "print(open('requirements.txt', encoding='utf-16').read())"` (this Git Bash has no `iconv`).
- To see what `recall-server` can do without its code, read `src/services/` in the frontend, then `workspaces/membership_sync.py` and `accounts/tasks.py` here.
- Plans don't match Stripe: `python manage.py reconcile_subscriptions` lists the differences, `--apply` fixes them. Team lists don't match `recall-server`: `python manage.py reconcile_memberships`, same flag.
- The reasons behind the code are in the commit messages, which are long and clear: `git log -p -- <file>`. Trust them over the docs (see troubleshooting.md).
- Run the tests without Docker, Postgres or keys: a Python 3.11 venv outside the repo with the requirements plus `pgserver` (a pip-installed Postgres), dummy values for the settings, and a small settings file that imports `core.settings` and overrides `DATABASES`, `CACHES` (in-memory) and the throttle rates. All tests take about 20 seconds. On Windows, copy `tzdata/zoneinfo` to `pginstall/share/postgresql/timezone`, or Postgres refuses UTC.
- If workspace tests fail with 429, it is the 50 requests an hour limit, not the code: raise `DEFAULT_THROTTLE_RATES` in the test settings.
- See a signed-in frontend page without an account: build it, serve `dist` from a small Node server that answers `/api/*` with made-up JSON, and set `ellie_session` in localStorage (`accessToken`, `refreshToken`, `expiresAt`) before the page loads. Headless Chrome can then click through it.
- Several open pull requests at once: put new tests in their own file and leave neighbouring import lines alone, or the branches conflict. Merge them all in a throwaway worktree and run the tests there before handing over.
- Test storage code for real without Supabase: `moto`'s `ThreadedMotoServer` is a local S3 server; point `AWS_S3_ENDPOINT_URL` at it.
