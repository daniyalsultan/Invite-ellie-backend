# accounts/tasks.py
from celery import shared_task
from django.contrib.auth import get_user_model
from accounts.tasks import calculate_user_storage
from accounts.utils import get_user_db_size_bytes
from accounts.models import ProfileStorage
from django.utils import timezone
from datetime import timedelta
import logging
from accounts.models import Profile
from supabase import create_client
from django.conf import settings

logger = logging.getLogger(__name__)

@shared_task
def nightly_storage_maintenance():
    """Main nightly job - recalc storage + optional auto-trim"""
    user_ids = list(Profile.objects.values_list('id', flat=True))

    # Run the per-user recalculation inline rather than dispatching a group and
    # blocking on it. Celery refuses `result.join()` inside a task ("Never call
    # result.get() within a task") because a worker waiting on its own queue can
    # deadlock, and that exception aborted this job every night — nothing was
    # recalculated and nothing was trimmed. Running the sub-tasks directly keeps
    # the ordering this job depends on: every user's storage must be up to date
    # before the over-quota query below reads it.
    for uid in user_ids:
        try:
            calculate_user_storage(uid)
        except Exception as exc:
            logger.warning(f"Storage recalculation failed for user {uid}: {exc}")

    # The 500 MiB auto-trim used to delete rows from workspaces.Meeting, a table
    # that never held anything: meeting media is hosted by Recall.ai and the
    # transcripts live in recall-server, so total_mb only ever reflected small
    # Postgres rows and the quota never fired. Reporting who is over it is still
    # useful; there is simply nothing here to trim.
    over_quota_users = ProfileStorage.objects.filter(total_mb__gt=500).values_list('user_id', flat=True)

    logger.info("=== NIGHTLY STORAGE MAINTENANCE COMPLETED ===")
    logger.info(f"Users total  : {len(user_ids)}")
    logger.info(f"Over 500 MiB : {len(over_quota_users)} users")
    logger.info("All done!")


@shared_task
def monthly_supabase_orphan_check():
    """Monthly: report profiles whose Supabase sign-in no longer exists.

    Report only. Deleted accounts are left out: their profile is kept on
    purpose after the sign-in is removed. A failure is raised, so the
    task-failure email fires.
    """
    supabase = create_client(settings.SUPABASE_URL, settings.SUPABASE_SERVICE_ROLE_KEY)

    # Supabase answers one page at a time, 50 people unless asked for more.
    per_page, page, auth_user_ids = 1000, 1, set()
    while True:
        users = supabase.auth.admin.list_users(page=page, per_page=per_page)
        auth_user_ids.update(str(user.id) for user in users)
        if len(users) < per_page:
            break
        page += 1

    profile_ids = {str(id) for id in Profile.objects.filter(is_active=True).values_list('id', flat=True)}
    orphaned = sorted(profile_ids - auth_user_ids)
    if orphaned:
        logger.warning(f"Found {len(orphaned)} orphaned profiles (no matching auth.users entry)")

    result = {
        "status": "success",
        "orphaned_profiles_found": len(orphaned),
        "orphaned_profile_ids_sample": orphaned[:50],
        "checked_at": timezone.now().isoformat(),
    }
    logger.info(f"Monthly orphan check complete: {result}")
    return result

@shared_task
def check_membership_mirror():
    """Daily: prove recall-server's membership mirror matches ours.

    Report only. Any discrepancy raises, so the task-failure email fires;
    repair with `manage.py reconcile_memberships --apply` after looking.
    """
    from workspaces.membership_sync import discrepancy_total, find_discrepancies

    found = find_discrepancies()
    total = discrepancy_total(found)
    if total:
        raise RuntimeError(
            f"Membership mirror has {total} discrepancies: {len(found['missing'])} missing, "
            f"{len(found['extra'])} extra (grant access), {len(found['role_mismatch'])} role mismatches, "
            f"{len(found['ownerless_workspaces'])} ownerless workspaces. Run reconcile_memberships."
        )
    logger.info(f"Membership mirror matches: {found['counts']}")
    return found['counts']
