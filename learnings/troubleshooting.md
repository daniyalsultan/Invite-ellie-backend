# Troubleshooting

"Open" means found by reading the code on 2026-12-27: not tested, not fixed.

- **Someone paid but is still on Free, with 0 meetings.** The app only hears about payments made in its own checkout, which sends the profile id along. A payment link or an invoice sends none. Fix (PR #3): on the admin page choose the plan, set the status to `active` and set an end date. Nothing ends it on that date by itself: run `reconcile_subscriptions --apply`.
- **An invited teammate lands on the plan page, not in the workspace.** The frontend sends every first-time user without a paid plan to `/choose-plan` (`ProtectedRoute.tsx`). Open.
- **Storage numbers never change.** The 03:30 job read `workspaces_meeting` (`accounts/utils.py`), a table that was dropped in August 2026. It caught the error and only logged it, so no email went out. Fixed in PR #3.
- **The docs and the code disagree.** Trust the code. `DATA-RETENTION-AND-PURGE.md` says recordings are kept 30 days by default (now: forever, unless someone sets a limit), `SUPABASE.md` lists dropped tables, `DEPLOY.md` describes the old EC2 server, and `STRIPE LOCAL DEV.md` is empty.
- **Plan changes, cancellations or failed payments don't reach the app.** Two causes: the webhook code (fixed in PR #2), and the Stripe endpoint may not be subscribed to `customer.subscription.updated` (noted in `reconcile_subscriptions.py`, still to check in Stripe). Catch up with `python manage.py reconcile_subscriptions`.
- **Lists stopped at 10 items, whatever `page_size` asked for** (a meeting in the 11th workspace showed as "Unassigned"). `PAGE_SIZE_QUERY_PARAM` is not a Django REST Framework setting; it has to be `page_size_query_param` on a pagination class. Fixed in PR #7 with `core/pagination.py`.
- **The Celery service fails about 100 seconds after a deployment** with `VersionMismatch: Redis transport requires redis-py versions 6.1.0 or later`. Packages are not pinned exactly, so any rebuild can bring new ones: Kombu 5.7 does not work with `redis==5.*`. Fixed in PR #8. Compare package sets by date with `uv pip compile --exclude-newer <date>`.
