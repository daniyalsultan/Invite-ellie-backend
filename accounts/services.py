from django.conf import settings
import jwt
import logging
import re
from datetime import timedelta
from accounts.models import Profile
from accounts.tasks import perform_deletion
from supabase import create_client, Client
import json
from django.utils import timezone
from django.core.mail import send_mail
from workspaces.models import Workspace
from decouple import config

logger = logging.getLogger(__name__)

import json
import boto3
import requests
from botocore.client import Config
from django.utils import timezone
from django.conf import settings
from workspaces.models import Workspace


class DataExportService:
    BUCKET = "exports"  # This bucket MUST exist
    KEY = re.compile(r'(?P<profile_id>[0-9a-f-]{36})/\d{8}_\d{6}\.json')
    # The emailed link works for 7 days; a day more covers a late download.
    KEEP_FOR = timedelta(days=8)

    @classmethod
    def _get_s3_client(cls):
        return boto3.client(
            's3',
            endpoint_url=settings.AWS_S3_ENDPOINT_URL,
            aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
            aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
            region_name=settings.AWS_S3_REGION_NAME,
            config=Config(signature_version='s3v4'),
        )

    @classmethod
    def generate_export(cls, profile):
        try:
            export_data = {
                'export_timestamp': timezone.now().isoformat(),
                'profile_id': str(profile.id),
                'email': profile.email or '',
                'first_name': profile.first_name or '',
                'last_name': profile.last_name or '',
                # Every workspace they belong to and their role in it. Only the
                # meetings they recorded are theirs to export: colleagues'
                # meetings in a shared workspace are not this person's data.
                'workspaces': cls._export_workspaces(profile),
                **cls._export_recall_data(profile),
            }

            json_content = json.dumps(export_data, indent=2, default=str)
            filename = f"{profile.id}/{timezone.now().strftime('%Y%m%d_%H%M%S')}.json"
            bucket = cls.BUCKET

            s3_client = cls._get_s3_client()
            s3_client.put_object(
                Bucket=bucket,
                Key=filename,
                Body=json_content.encode('utf-8'),
                ContentType='application/json',
            )

            signed_url = s3_client.generate_presigned_url(
                'get_object',
                Params={'Bucket': bucket, 'Key': filename},
                ExpiresIn=7 * 24 * 60 * 60  # 7 days
            )

            profile.data_exported = True
            profile.data_export_completed_at = timezone.now()
            profile.save()

            return True, signed_url, None

        except Exception as e:
            return False, None, str(e)

    @classmethod
    def delete_expired(cls):
        """Delete data copies whose link has stopped working. Returns how many.

        Only files named the way generate_export names them, and never those of
        someone on legal hold. One that cannot be deleted does not stop the
        others; it is reported at the end and tried again the next night.
        """
        s3_client = cls._get_s3_client()
        cutoff = timezone.now() - cls.KEEP_FOR
        on_hold = {str(id) for id in Profile.objects.filter(legal_hold=True).values_list('id', flat=True)}

        expired = []
        for page in s3_client.get_paginator('list_objects_v2').paginate(Bucket=cls.BUCKET):
            for item in page.get('Contents', []):
                key = cls.KEY.fullmatch(item['Key'])
                if key and item['LastModified'] < cutoff and key['profile_id'] not in on_hold:
                    expired.append(item['Key'])

        failed = []
        for key in expired:
            try:
                s3_client.delete_object(Bucket=cls.BUCKET, Key=key)
            except Exception:
                logger.exception(f'Could not delete expired data copy {key}')
                failed.append(key)
        if failed:
            raise RuntimeError(f'{len(failed)} of {len(expired)} expired data copies could not be deleted')
        return len(expired)

    @classmethod
    def _export_workspaces(cls, profile):
        from workspaces.models import WorkspaceMembership
        return [
            {
                'id': str(m.workspace_id),
                'name': m.workspace.name,
                'role': m.role,
                'joined_at': m.joined_at,
                'created_at': m.workspace.created_at,
            }
            for m in WorkspaceMembership.objects.filter(
                profile=profile, status=WorkspaceMembership.STATUS_ACTIVE,
            ).select_related('workspace').order_by('workspace__name')
        ]

    @classmethod
    def _export_recall_data(cls, profile):
        """The user's meetings, fetched from recall-server.

        This used to read `workspaces.Meeting`, a table with no rows in it —
        real meetings have always lived in recall-server. Every export produced
        before this therefore contained `meetings: []` while the transcripts and
        summaries, the only substantial personal data this product holds, were
        left out entirely. The export still succeeded and still returned a
        working download link, which is why it went unnoticed.

        Raises on failure. An export that silently omits someone's data is worse
        than one that visibly fails: deletion is gated on the export succeeding,
        so failing here stops an account being deleted before its data has
        actually been handed over.
        """
        base_url = (getattr(settings, 'RECALL_SERVER_URL', '') or '').rstrip('/')
        api_key = getattr(settings, 'INTERNAL_API_KEY', '')
        if not base_url or not api_key:
            raise RuntimeError(
                'Cannot export meetings: RECALL_SERVER_URL or INTERNAL_API_KEY is not configured.'
            )

        response = requests.get(
            f'{base_url}/api/internal/user-meetings/{profile.id}',
            headers={'X-Internal-Api-Key': api_key},
            timeout=60,
        )
        response.raise_for_status()
        payload = response.json()
        meetings = payload.get('meetings', [])
        # What they asked Ellie. Read defensively so an older recall-server
        # without the field still exports.
        questions = payload.get('assistant_questions', [])
        logger.info(f'Data export for {profile.id}: fetched {len(meetings)} meeting(s) from recall-server')
        return {'meetings': meetings, 'assistant_questions': questions}


class DeletionService:
    @classmethod
    def request_deletion(cls, profile, deletion_type, ip_address):
        if profile.legal_hold:
            return False, "Deletion blocked by legal hold: " + profile.legal_hold_reason_user_facing

        export_success, export_url, export_error = DataExportService.generate_export(profile)
        if not export_success:
            return False, "Data export failed: " + export_error

        profile.deletion_requested_at = timezone.now()
        profile.deletion_requested_by_ip = ip_address
        profile.deletion_type = deletion_type
        profile.save()

        # Send confirmation email
        cls._send_deletion_confirmation(profile, export_url)

        # Schedule actual deletion
        if deletion_type == 'IMMEDIATE':
            perform_deletion.delay(profile.id)
        else:
            perform_deletion.delay(profile.id, grace_period_days=7)

        return True, export_url

    @classmethod
    def _send_deletion_confirmation(cls, profile, export_url):
        # The deletion request DB state is already committed by the time this
        # runs — an email delivery failure here must not surface as a request
        # failure to the client, since the caller already returns export_url
        # directly in the API response regardless of email delivery.
        try:
            send_mail(
                'Deletion Request Confirmation',
                f'Your deletion request has been received. Download your data here: {export_url}',
                settings.DEFAULT_FROM_EMAIL,
                [profile.email],
            )
        except Exception as e:
            logger.exception(f"Failed to send deletion confirmation email to {profile.email}: {e}")
