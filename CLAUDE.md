# Invite Ellie: accounts server

Invite Ellie joins meetings, writes down what matters and answers questions about it later. This repo is the accounts side: Django 5, Django REST Framework, Celery and Redis on Railway, with Supabase (database, sign-in, files) and Stripe (payments).

## Learnings

`learnings/` holds what past sessions learned: `workflow.md` (how we work), `tricks.md` (what worked), `troubleshooting.md` (problem, cause, fix), `features.md` (what shipped, newest first, with its PR). Read every file there before the first answer of a session, and add one short entry to the right file as you learn something (fix or delete a wrong entry rather than adding a second). Commit them with the change they came from. No secrets, keys or personal emails.

**This repo is public.** Business plans, customer details and open security problems stay out of it too.

## How it fits together

- **Website and app** (`Invite-ellie-frontend`): what people see, including the marketing page.
- **Accounts server** (this repo): people, workspaces, members, invites, plans, account deletion and the night jobs.
- **Meetings server** (`recall-server`): meetings, transcripts, summaries, calendars, Slack, Notion, HubSpot and Ask Ellie, in its own database. The two servers call each other with the `X-Internal-Api-Key` header.

## Must never break

- A new required column on `profiles` needs a default in the **database**, not only in Django. Supabase adds new people with a fixed list of columns, so without it every sign-up fails. `ProfileTriggerInsertTests` guards this.
- Membership lives here and is copied to the meetings server inside the same transaction. If the copy fails, the change is undone and the caller gets a 503.
- A workspace always keeps at least one owner.
- In a meeting, only video and audio expire, never under a legal hold. No limit set means keep forever. The data copies people download are deleted after 8 days.
- Every Railway service starts with `python run.py`, which picks web, worker or flower from `RAILWAY_SERVICE_NAME`. Never add one start command for all of them: that once turned the worker into a web server and stopped the night jobs for nine days.

## Diagrams

`docs/diagrams/invite-ellie.drawio` has nine pages: big picture, features, first day, meeting to memory, teams, plans, where data lives, deleting an account, night jobs. When a flow changes, change its page in the same commit. Simple words, one question per page, and one colour and icon per idea:

| Idea | Fill | Border | Icon (lucide) |
|---|---|---|---|
| People | `#222F61`, white text | `#222F61` | user |
| Website and app | `#D3E5F6` | `#327AAD` | monitor |
| Accounts server | `#CBEDE2` | `#43A18B` | server |
| Meetings server | `#E2D8F3` | `#7964A0` | server |
| Outside service | `#EEF1F5` | `#94A3B8` | cloud |
| Needs attention | `#FDE9B8` | `#D98A0B` | triangle-alert |
| Stop | `#FBD5D5` | `#D64545` | ban |
| Plain note | `#FFFFFF` | `#B8C2D1` | circle-check |

Amber and red are only for things someone has to act on. Text stays dark (`#1B2448`) on every fill except People.
