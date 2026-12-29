# Workflow

- This repo is public on GitHub. Business plans, customer details and open security problems stay out of it, and out of these notes.
- The product is three repos: this one (accounts), `Invite-ellie-frontend` (website and app) and `recall-server` (meetings). The code of `recall-server` is not on this machine, so what we know about meetings comes from the frontend and from the calls between the two servers.
- There is no `.env` on this machine yet, so the app has not been run here. The tests run without one (see tricks.md). Keys go in the gitignored `.env`, never in chat.
- Commit with a GitHub no-reply address, because the history is public.
- Changes go through pull requests since #1 (2026-12-29); before that, work went straight to `main`. Merging to `main` deploys on Railway; the `production` and `stage` branches are old. Afterwards check each service on its own (`gh api repos/<owner>/<repo>/commits/main/status`) and `/api/schema/`, which shows what is really live.
- The frontend goes live only with `railway up --ci`. Merging is not enough.
- Diagrams use simple words, one question per page, and the colours in CLAUDE.md. When a flow changes, change its page in the same commit.
