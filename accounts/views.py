import jwt
import logging
import traceback
import os
import stripe
import uuid
from rest_framework.decorators import api_view
from rest_framework.views import APIView
from rest_framework.viewsets import ReadOnlyModelViewSet
from rest_framework.response import Response
from rest_framework.serializers import ValidationError
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.decorators import action
from rest_framework.parsers import MultiPartParser, FormParser
from drf_spectacular.utils import extend_schema, OpenApiResponse, OpenApiParameter

from django.http import JsonResponse
from django.conf import settings
from django.utils import timezone
from django.core.files.storage import default_storage
from django.db import transaction

from accounts.filters import ActivityLogFilter, NotificationFilter
from accounts.permissions import IsSupabaseAuthenticated
from accounts.services import DataExportService, DeletionService
from accounts.tasks import calculate_user_storage, check_deletion_grace_periods
from accounts.utils import StripeService, _pkce_pair, check_user_exists, email_exists_in_supabase, subscription_period_end
from core.supabase import supabase
from supabase_auth.errors import AuthApiError
from .models import ActivityLog, Notification, Profile, ProfileStorage
from workspaces.models import Workspace

from .serializers import (
    ActivityLogSerializer, EmailConfirmationSerializer, EmailSerializer, MarkSeenSerializer, NotificationSerializer, PasswordResetSerializer, ProfileStorageSerializer, RefreshTokenSerializer, RegisterSerializer, LoginSerializer, ProfileSerializer
)

logger = logging.getLogger(__name__)

class RegisterView(APIView):
    permission_classes = [AllowAny]
    serializer_class = RegisterSerializer

    @extend_schema(
        tags=['auth'],
        request=RegisterSerializer,
        description="Register a new user",
    )
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        if check_user_exists(serializer.validated_data['email']):
            logger.warning(f"Signup blocked: Email already exists: {serializer.validated_data['email']}")
            raise ValidationError({"email": "This email is already in use."})

        try:
            frontend_url = settings.FRONTEND_CONFIG.get('FRONTEND_URL', 'https://inviteellie.ai').rstrip('/')
            res = supabase.auth.sign_up({
                "email": serializer.validated_data['email'],
                "password": serializer.validated_data['password'],
                "options": {
                    "email_redirect_to": f"{frontend_url}/auth/confirm"
                }
            })
            return Response({
                "user_id": res.user.id,
                "message": "Check your email to confirm"
            }, status=status.HTTP_201_CREATED)
        except Exception as e:
            logger.critical(traceback.format_exc())
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)

class LoginView(APIView):
    permission_classes = [AllowAny]
    serializer_class = LoginSerializer

    @extend_schema(
        tags=['auth'],
        request=LoginSerializer,
        description="Login user",
    )
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        try:
            res = supabase.auth.sign_in_with_password({
                "email": serializer.validated_data['email'],
                "password": serializer.validated_data['password']
            })
            return Response({
                "access_token": res.session.access_token,
                "refresh_token": res.session.refresh_token,
                "user_id": res.user.id,
                "expires_in": res.session.expires_in
            })
        except AuthApiError as e:
            # A real rejection from Supabase's auth API — wrong password,
            # unconfirmed email, etc. Safe to report as "Invalid credentials".
            logger.info(f"Login rejected by Supabase auth: {e}")
            return Response({"error": "Invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)
        except Exception as e:
            # Anything else (network failure, dead DB, misconfigured
            # Supabase project, etc.) is an infra problem, not a wrong
            # password — reporting it as "Invalid credentials" is exactly
            # what let a ~7-month outage go undetected. Let it surface.
            logger.exception(f"Login failed due to an unexpected error: {e}")
            return Response(
                {"error": "Login is temporarily unavailable. Please try again shortly."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class ProfileView(APIView):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = ProfileSerializer

    @extend_schema(
        tags=['auth'],
        description="Get profile",
    )
    def get(self, request):
        profile = Profile.objects.get(id=request.profile.id)
        serializer = ProfileSerializer(profile)
        return Response(serializer.data)

    @extend_schema(
        tags=['auth'],
        request=ProfileSerializer,
        description="Update profile",
    )
    @action(
        detail=False, methods=["patch"], parser_classes=[MultiPartParser, FormParser]
    )
    # views.py
    def patch(self, request):
        profile = request.profile
        serializer = ProfileSerializer(profile, data=request.data, partial=True, context={'request': request})

        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        serializer.save()
        return Response(serializer.data)

class PasswordResetView(APIView):
    """Password Reset"""
    permission_classes = [AllowAny]
    serializer_class = EmailSerializer

    @extend_schema(
        tags=['auth'],
        request=EmailSerializer,
        description="Reset the password for the user",
    )
    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        try:
            supabase.auth.reset_password_for_email(serializer.validated_data['email'])
            return Response({"message": "Reset link sent"})
        except Exception as e:
            logger.critical(traceback.format_exc())
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)

class PasswordResetConfirmView(APIView):
    """ Confirm new password with token from email """
    permission_classes = [AllowAny]
    serializer_class = PasswordResetSerializer

    @extend_schema(
        tags=['auth'],
        request=PasswordResetSerializer,
        description="Reset the password against the token",
    )
    def post(self, request):
        serializer = PasswordResetSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        access_token = serializer.validated_data['access_token']
        refresh_token = serializer.validated_data['refresh_token']
        password = serializer.validated_data['password']

        try:
            supabase.auth.set_session(
                access_token=access_token,
                refresh_token=refresh_token
            )

            res = supabase.auth.update_user({"password": password})
            logger.info("Password reset successful", extra={'user_id': res.user.id})
            return Response({"message": "Password reset successful"})
        except Exception as e:
            logger.critical(traceback.format_exc())
            return Response({"error": "Invalid or expired token"}, status=400)

class ResendConfirmationView(APIView):
    """Resend email confirmation link (if user didn't receive it)"""
    permission_classes = [AllowAny]
    serializer_class = EmailSerializer

    @extend_schema(
        tags=['auth'],
        request=EmailSerializer,
        description="Resend account confirmation link",
    )
    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        try:
            # Supabase: Resend confirmation
            frontend_url = settings.FRONTEND_CONFIG.get('FRONTEND_URL', 'https://inviteellie.ai').rstrip('/')
            res = supabase.auth.resend({
                "type": "signup",
                "email": serializer.validated_data['email'],
                "options": {
                    "email_redirect_to": f"{frontend_url}/auth/confirm"
                }
            })
            return Response({"message": "Confirmation email sent"})
        except Exception as e:
            logger.critical(traceback.format_exc())
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)

class ConfirmEmailView(APIView):
    permission_classes = [AllowAny]
    serializer_class = EmailConfirmationSerializer

    @extend_schema(
        tags=['auth'],
        request=EmailConfirmationSerializer,
        description="Email confirmation + create domain-based workspace",
    )
    @transaction.atomic  # Everything or nothing
    def post(self, request):
        serializer = EmailConfirmationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        try:
            res = supabase.auth.verify_otp({
                "type": "email",
                "token": serializer.validated_data['token'],
                "email": serializer.validated_data['email']
            })

            profile = Profile.objects.select_for_update().get(id=res.user.id)

            # Only run once — prevent double workspace creation
            if profile.is_active:
                return Response({
                    "message": "Email already confirmed",
                    "access_token": res.session.access_token,
                    "refresh_token": res.session.refresh_token,
                    "user_id": res.user.id,
                    "expires_in": res.session.expires_in,
                    "perform_onboarding": False
                })

            # Activate profile
            profile.is_active = True
            profile.save()

            # === NEW: Create domain-based workspace ===
            email_domain = profile.email.split('@')[-1].lower()

            workspace_name = "Personal"

            personal_domains = settings.PERSONAL_EMAIL_DOMAINS

            if email_domain not in personal_domains:
                workspace_name = email_domain.split('.')[0].replace('-', ' ').title()

            # Create workspace (idempotent)
            workspace, created = Workspace.objects.get_or_create(
                owner=profile,
                name=workspace_name,
                defaults={'created_at': timezone.now(), 'updated_at': timezone.now()}
            )
            # The creator is its owner member. Confirming an email must not
            # fail because recall-server is briefly unreachable, so a failed
            # write-through here is emailed to admins (CRITICAL) and repaired
            # by reconcile_memberships rather than blocking the signup.
            from workspaces.models import WorkspaceMembership
            from workspaces.membership_sync import MembershipSyncError, push_workspace_members
            WorkspaceMembership.objects.get_or_create(
                workspace=workspace,
                profile=profile,
                status=WorkspaceMembership.STATUS_ACTIVE,
                defaults={'role': WorkspaceMembership.ROLE_OWNER, 'joined_at': timezone.now()},
            )
            try:
                push_workspace_members(workspace.id)
            except MembershipSyncError as sync_error:
                logger.critical(f'Membership mirror not updated for new workspace {workspace.id}: {sync_error}')

            return Response({
                "message": "Email confirmed and workspace created",
                "access_token": res.session.access_token,
                "refresh_token": res.session.refresh_token,
                "user_id": res.user.id,
                "expires_in": res.session.expires_in,
                "perform_onboarding": True,
                "workspace_name": workspace_name
            })

        except Exception as e:
            logger.critical(traceback.format_exc())
            return Response({"error": "Invalid or expired token"}, status=status.HTTP_400_BAD_REQUEST)

class RefreshTokenView(APIView):
    """
    Exchange a valid refresh token for a new access token + refresh token
    """
    permission_classes = [AllowAny]
    serializer_class = RefreshTokenSerializer

    @extend_schema(
        tags=['auth'],
        request=RefreshTokenSerializer,
    )
    def post(self, request):
        serializer = self.serializer_class(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)

        refresh_token = serializer.validated_data['refresh_token']

        try:
            # Exchange refresh token via Supabase
            res = supabase.auth.refresh_session(refresh_token)
            logger.info("Token refreshed", extra={'user_id': res.user.id})
            return Response({
                "access_token": res.session.access_token,
                "refresh_token": res.session.refresh_token,
                "expires_in": res.session.expires_in
            })
        except Exception as e:
            logger.warning("Invalid refresh token", exc_info=True)
            return Response({"error": "Invalid or expired refresh token"}, status=401)


class SSOInitiateView(APIView):
    permission_classes = [AllowAny]
    @extend_schema(
        tags=['auth'],
        parameters=[OpenApiParameter(name='provider', type=str, location=OpenApiParameter.PATH)],
        responses={200: {'type': 'object', 'properties': {'url': {'type': 'string'}}}}
    )
    def get(self, request, provider):
        if provider not in {'google', 'azure'}:
            return Response({'error': 'Invalid provider'}, status=400)

        verifier, challenge = _pkce_pair()

        # Also stash in the session as a fallback, but the frontend and backend
        # are on different domains, so this cookie is third-party from the
        # browser's perspective — Safari ITP and Chrome's third-party-cookie
        # rollout block it unpredictably, causing intermittent "PKCE verifier
        # missing" failures that only "fix themselves" on retry. Returning the
        # verifier directly to the client (standard PKCE — the verifier isn't
        # secret, it's just single-use) removes the cross-site cookie
        # dependency entirely.
        request.session['sso_pkce_verifier'] = verifier
        request.session.save()
        request.session.modified = True   # force write

        redirect_to = f"{settings.FRONTEND_CONFIG['FRONTEND_URL']}auth/callback"
        auth_url = (
            f"https://{settings.SUPABASE_PROJECT_REF}.supabase.co/auth/v1/authorize"
            f"?provider={provider}"
            f"&redirect_to={redirect_to}"
            f"&code_challenge={challenge}"
            f"&code_challenge_method=S256"
        )

        logger.info("SSO URL generated", extra={'provider': provider})
        logger.info("Session ID after save", extra={
            'sessionid': request.session.session_key,
            'verifier_set': 'sso_pkce_verifier' in request.session
        })
        return Response({'url': auth_url, 'code_verifier': verifier})


class SSOCallbackView(APIView):
    permission_classes = [AllowAny]
    @extend_schema(
        tags=['auth'],
        request={
            'application/json': {
                'type': 'object',
                'properties': {
                    'code': {
                        'type': 'string',
                        'description': 'Code for SSO'
                    }
                },
                'required': ['code']
            },
        },
        responses={200: {
            'type': 'object',
            'properties': {
                'access_token': {'type': 'string'},
                'refresh_token': {'type': 'string'},
                'expires_in': {'type': 'integer'},
                'user_id': {'type': 'string'}
            }
        }}
    )
    def post(self, request):
        code = request.data.get('code')
        logger.info("Session in callback", extra={
            'sessionid': request.session.session_key,
            'has_verifier': 'sso_pkce_verifier' in request.session
        })
        # Temporary diagnostic for the intermittent "PKCE verifier missing"
        # bug — remove once root-caused. Logs whether the client believed it
        # had a verifier and what else was in its sessionStorage at the
        # moment of the callback POST.
        # Payload goes in the message itself: the 'verbose' formatter used by
        # the console handler only renders %(message)s, so extra={...} fields
        # are silently dropped.
        client_debug = request.data.get('client_debug')
        if client_debug:
            logger.info(f"SSO callback client debug: {client_debug}")
        if not code:
            return Response({'error': 'code required'}, status=400)

        # Prefer the verifier sent by the client (see SSOInitiateView) since
        # the session cookie is unreliable cross-site; fall back to the
        # session for any in-flight flows that started before this change.
        request_verifier = request.data.get('code_verifier')
        session_verifier = request.session.pop('sso_pkce_verifier', None)
        logger.info(
            f"PKCE verifier sources: from_request={bool(request_verifier)} "
            f"from_session={bool(session_verifier)} "
            f"body_keys={sorted(request.data.keys())}"
        )
        verifier = request_verifier or session_verifier
        if not verifier:
            logger.warning("PKCE verifier missing in request and session")
            return Response({'error': 'PKCE verifier missing'}, status=400)

        try:
            session = supabase.auth.exchange_code_for_session({
                "auth_code":code,
                "code_verifier":verifier
            })

            logger.info(
                "SSO login successful",
                extra={'user_id': session.user.id}
            )
            Profile.objects.filter(id=session.user.id).update(is_active=True)
            return Response({
                'access_token': session.session.access_token,
                'refresh_token': session.session.refresh_token,
                'expires_in': session.session.expires_in,
                'user_id': str(session.user.id),
            })

        except Exception as e:
            logger.warning(
                "SSO callback failed",
                exc_info=True,
                extra={'code': code[:8]}
            )
            return Response({'error': 'Invalid or expired code'}, status=401)


@extend_schema(tags=['auth'])
class NotificationViewSet(ReadOnlyModelViewSet):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = NotificationSerializer
    queryset = Notification.objects.all()
    filterset_class = NotificationFilter
    search_fields = ['message', 'meta_data']
    ordering_fields = ['created_at']
    ordering = ['-created_at']

    def get_queryset(self):
        return self.queryset.filter(owner=self.request.profile)

    def get(self, request):
        notifications = request.user.profile.notifications.all()[:50]
        serializer = NotificationSerializer(notifications, many=True)
        return Response(serializer.data)

    @extend_schema(
        request=MarkSeenSerializer,
        description="Mark notifications as seen.",
        tags=['auth'],
    )
    @action(detail=False, methods=["post"])
    def mark_seen(self, request):
        """
        Mark multiple notifications as seen.
        """
        data = request.data

        try:
            Notification.objects.filter(
                id__in=data['ids'],
                user=request.user
            ).update(seen=True)
            return Response({
                'message': 'Notification(s) updated successfully'
            }, status=status.HTTP_200_OK)
        except Exception:
            return Response({
                'message': 'Unable to update the notification(s)'
            }, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(tags=['auth'])
class ActivityLogViewSet(ReadOnlyModelViewSet):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = ActivityLogSerializer
    queryset = ActivityLog.objects.all()
    filterset_class = ActivityLogFilter
    search_fields = ['description']
    ordering_fields = ['timestamp']
    ordering = ['-timestamp']

    def get_queryset(self):
        return self.queryset.filter(profile=self.request.profile)

    def get(self, request):
        logs = request.user.profile.activity_logs.all()[:100]
        serializer = ActivityLogSerializer(logs, many=True)
        return Response(serializer.data)


@extend_schema(tags=['auth'])
class ProfileStorageViewSet(ReadOnlyModelViewSet):
    permission_classes = [IsSupabaseAuthenticated]
    queryset = ProfileStorage.objects.all()
    serializer_class = ProfileStorageSerializer

    def get_queryset(self):
        return self.queryset.filter(user=self.request.profile)

    def get(self, request):
        task = calculate_user_storage.delay(request.user.id)
        return Response({"task_id": task.id, "status": "queued"})


class DeletionRequestView(APIView):
    permission_classes = [IsSupabaseAuthenticated]

    @extend_schema(
        tags=['deletion'],
        request={
            'application/json': {
                'type': 'object',
                'properties': {
                    'deletion_type': {
                        'type': 'string',
                        'description': 'IMMEDIATE or GRACE_PERIOD'
                    }
                },
                'required': ['deletion_type']
            },
        },
        description="Request account deletion (GDPR Article 17). Triggers data export and schedules deletion. IMMEDIATE or GRACE_PERIOD",
        responses={200: dict}
    )
    def post(self, request):
        deletion_type = request.data.get('deletion_type', 'GRACE_PERIOD')
        ip = request.META.get('REMOTE_ADDR')
        success, export_url = DeletionService.request_deletion(request.profile, deletion_type, ip)
        if success:
            return Response({"message": "Deletion requested. Download your data.", "export_url": export_url})
        return Response({"error": export_url}, status=400)


class DataExportView(APIView):
    permission_classes = [IsSupabaseAuthenticated]

    @extend_schema(
        tags=['deletion'],
        description="Export user data (GDPR Article 20). Returns URL to machine-readable JSON.",
        responses={200: dict}
    )
    def get(self, request):
        success, export_url, error = DataExportService.generate_export(request.profile)
        if success:
            return Response({"message": "Export generated", "export_url": export_url})
        return Response({"error": error}, status=400)


class CancelDeletionRequestView(APIView):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = None

    @extend_schema(
        tags=['deletion'],
        description="Cancel a pending deletion request if within 7-day grace period",
    )
    def post(self, request):
        profile = request.profile  # your custom request.profile

        # No deletion request active
        if not profile.deletion_requested_at:
            return Response(
                {"error": "No deletion request found"},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Already completed (past grace period or immediate)
        if profile.deletion_completed_at:
            return Response(
                {"error": "Deletion already completed — cannot cancel"},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Grace period expired?
        if profile.deletion_type == 'GRACE_PERIOD':
            days_elapsed = (timezone.now() - profile.deletion_requested_at).days
            if days_elapsed >= 7:
                return Response(
                    {"error": "Grace period expired — deletion will proceed soon"},
                    status=status.HTTP_400_BAD_REQUEST
                )

        # CANCEL IT
        profile.deletion_requested_at = None
        profile.deletion_requested_by_ip = None
        profile.deletion_type = ''
        profile.save()

        # Optional: log cancellation
        from .models import DeletionAuditLog
        DeletionAuditLog.objects.create(
            profile=profile,
            action="DELETION_CANCELLED",
            metadata={"cancelled_at": timezone.now().isoformat()}
        )

        return Response({
            "message": "Deletion request successfully cancelled",
            "grace_period_remaining_days": 7 - days_elapsed if profile.deletion_type == 'GRACE_PERIOD' else 0
        }, status=status.HTTP_200_OK)


class CreateCheckoutSessionView(APIView):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        stripe.api_key = settings.STRIPE_SECRET_KEY

    @extend_schema(
        tags=['stripe'],
        request={
            'application/json': {
                'type': 'object',
                'properties': {
                    'plan': {
                        'type': 'string',
                        'description': 'CLARITY or INSIGHT or ALIGNMENT'
                    }
                },
                'required': ['plan']
            },
        },
        description="Select subscription plan and create Stripe checkout session.",
        responses={200: dict},
    )
    def post(self, request):
        plan = request.data.get('plan')
        trial = request.data.get('trial', False)

        price_map = {
            'CLARITY': settings.STRIPE_PRICE_CLARITY,
            'INSIGHT': settings.STRIPE_PRICE_INSIGHT,
            'ALIGNMENT': settings.STRIPE_PRICE_ALIGNMENT,
        }

        price_id = price_map.get(plan)
        if not price_id:
            return Response({"error": "Invalid plan"}, status=400)

        # PREVENT DUPLICATE SUBSCRIPTION TO SAME PLAN
        if request.profile.stripe_subscription_id:
            try:
                current_sub = stripe.Subscription.retrieve(request.profile.stripe_subscription_id)
                if current_sub.status in ['active', 'trialing'] and current_sub['items']['data'][0]['price']['id'] == price_id:
                    return Response({
                        "error": "You are already subscribed to this plan",
                    }, status=400)
            except Exception:
                pass

        # Get or create customer
        if not request.profile.stripe_customer_id:
            customer = stripe.Customer.create(email=request.profile.email)
            request.profile.stripe_customer_id = customer.id
            request.profile.save()

        session_kwargs = dict(
            customer=request.profile.stripe_customer_id,
            mode='subscription',
            payment_method_types=['card'],
            line_items=[{'price': price_id, 'quantity': 1}],
            success_url=settings.STRIPE_SUCCESS_URL,
            cancel_url=settings.STRIPE_CANCEL_URL,
            metadata={'plan': plan, 'profile_id': str(request.profile.id)},
        )

        if trial:
            session_kwargs['subscription_data'] = {'trial_period_days': 14}

        session = stripe.checkout.Session.create(**session_kwargs)

        return Response({"url": session.url})


class StripeWebhookView(APIView):
    serializer_class = None
    permission_classes = [AllowAny]
    # Stripe fires ~10-12 events per checkout, all authenticated via signature
    # verification below rather than IP — the default anonymous rate limit
    # would throttle legitimate webhook traffic under any real signup volume.
    throttle_classes = []

    @extend_schema(
        tags=['stripe'],
        description="Stripe webhook endpoint.",
    )
    def post(self, request):
        payload = request.body
        sig_header = request.META.get('HTTP_STRIPE_SIGNATURE')
        event = None

        try:
            event = stripe.Webhook.construct_event(
                payload, sig_header, settings.STRIPE_WEBHOOK_SECRET
            )
        except ValueError as e:
            logger.exception(f"Stripe webhook ValueError: {e}")
            return Response(status=status.HTTP_400_BAD_REQUEST)
        except stripe.error.SignatureVerificationError as e:
            logger.exception(f"Stripe webhook SignatureVerificationError: {e}")
            return Response(status=status.HTTP_400_BAD_REQUEST)

        if event['type'] == 'checkout.session.completed':
            logger.info("Stripe event received: checkout.session.completed")
            session = event['data']['object']
            profile_id = session['metadata'].get('profile_id')
            plan = session['metadata'].get('plan', '').lower()
            profile = Profile.objects.filter(id=profile_id).first() if profile_id else None
            if not profile:
                logger.error(f"checkout.session.completed for unknown profile_id {profile_id!r}")
            else:
                profile.stripe_subscription_id = session['subscription']
                profile.subscription_status = 'active'
                if plan in ('clarity', 'insight', 'alignment'):
                    profile.subscription_plan = plan
                profile.save()

        elif event['type'] == 'customer.subscription.updated':
            logger.info("Stripe event received: customer.subscription.updated")
            subscription = event['data']['object']
            profile = Profile.objects.filter(stripe_subscription_id=subscription['id']).first()
            if profile:
                profile.subscription_status = subscription['status']
                price_id = subscription['items']['data'][0]['price']['id'] if subscription['items']['data'] else None
                if price_id:
                    price_to_plan = {
                        settings.STRIPE_PRICE_CLARITY: 'clarity',
                        settings.STRIPE_PRICE_INSIGHT: 'insight',
                        settings.STRIPE_PRICE_ALIGNMENT: 'alignment',
                    }
                    new_plan = price_to_plan.get(price_id)
                    if new_plan:
                        profile.subscription_plan = new_plan
                end_date = subscription_period_end(subscription)
                if end_date:
                    from datetime import datetime, timezone as dt_timezone
                    profile.subscription_end_date = datetime.fromtimestamp(end_date, tz=dt_timezone.utc)
                profile.subscription_auto_renew = not subscription.get('cancel_at_period_end', False)
                profile.save()

        elif event['type'] == 'customer.subscription.deleted':
            logger.info("Stripe event received: customer.subscription.deleted")
            subscription = event['data']['object']
            profile = Profile.objects.filter(stripe_subscription_id=subscription['id']).first()
            if profile:
                profile.subscription_status = 'canceled'
                profile.subscription_plan = 'free'
                profile.stripe_subscription_id = None
                profile.save()

        elif event['type'] == 'invoice.payment_failed':
            # Access is already revoked by customer.subscription.updated: Stripe
            # moves the subscription to past_due, and check_meeting_limit blocks
            # any status outside active/trialing/free. What was missing is anyone
            # *knowing* it happened, so this makes the failure loud.
            invoice = event['data']['object']
            subscription_id = invoice.get('subscription')
            profile = (
                Profile.objects.filter(stripe_subscription_id=subscription_id).first()
                if subscription_id else None
            )
            amount = (invoice.get('amount_due') or 0) / 100
            currency = (invoice.get('currency') or '').upper()
            attempts = invoice.get('attempt_count')
            next_attempt = invoice.get('next_payment_attempt')
            logger.error(
                f"Stripe payment failed: {amount:.2f} {currency} for "
                f"{profile.email if profile else 'unknown profile'} "
                f"(customer={invoice.get('customer')}, subscription={subscription_id}, "
                f"attempt={attempts}, next_attempt={next_attempt})"
            )

        else:
            # Anything subscribed but unhandled used to return 200 in silence,
            # which is how `customer.subscription.updated` went unnoticed as
            # handled-but-never-delivered. Name it in the log instead.
            logger.info(f"Stripe event received but not handled: {event['type']}")

        return Response(status=status.HTTP_200_OK)


class SubscriptionDetailView(APIView):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = None

    @extend_schema(
        tags=['stripe'],
        description="Get current subscription details from Stripe.",
        responses={200: dict},
    )
    def get(self, request):
        profile = request.profile

        stripe.api_key = settings.STRIPE_SECRET_KEY

        if not profile.stripe_subscription_id and profile.stripe_customer_id:
            try:
                subs = stripe.Subscription.list(
                    customer=profile.stripe_customer_id,
                    status='active',
                    limit=1,
                )
                if not subs.data:
                    subs = stripe.Subscription.list(
                        customer=profile.stripe_customer_id,
                        status='trialing',
                        limit=1,
                    )
                if subs.data:
                    sub = subs.data[0]
                    profile.stripe_subscription_id = sub.id
                    profile.subscription_status = sub.status
                    price_id = sub['items']['data'][0]['price']['id'] if sub['items']['data'] else None
                    price_to_plan = {
                        getattr(settings, 'STRIPE_PRICE_CLARITY', ''): 'clarity',
                        getattr(settings, 'STRIPE_PRICE_INSIGHT', ''): 'insight',
                        getattr(settings, 'STRIPE_PRICE_ALIGNMENT', ''): 'alignment',
                    }
                    plan = price_to_plan.get(price_id)
                    if plan:
                        profile.subscription_plan = plan
                    profile.save()
                    logger.info(f"Auto-synced subscription {sub.id} for profile {profile.id}")
            except Exception:
                logger.exception("Failed to auto-sync subscription from Stripe")

        if not profile.stripe_subscription_id:
            return Response({
                'has_subscription': False,
                'plan': profile.subscription_plan or 'free',
                'status': profile.subscription_status or 'none',
            })
        try:
            sub = stripe.Subscription.retrieve(profile.stripe_subscription_id)
        except Exception:
            return Response({
                'has_subscription': False,
                'plan': profile.subscription_plan or 'free',
                'status': profile.subscription_status or 'none',
            })

        price_id = sub['items']['data'][0]['price']['id'] if sub['items']['data'] else None
        price_to_plan = {
            getattr(settings, 'STRIPE_PRICE_CLARITY', ''): 'clarity',
            getattr(settings, 'STRIPE_PRICE_INSIGHT', ''): 'insight',
            getattr(settings, 'STRIPE_PRICE_ALIGNMENT', ''): 'alignment',
        }
        plan_name = price_to_plan.get(price_id, profile.subscription_plan or 'unknown')

        data = {
            'has_subscription': True,
            'plan': plan_name,
            'status': sub['status'],
            'cancel_at_period_end': sub.get('cancel_at_period_end', False),
            'current_period_end': subscription_period_end(sub),
            'current_period_start': sub.get('current_period_start'),
            'trial_end': sub.get('trial_end'),
            'trial_start': sub.get('trial_start'),
            'created': sub.get('created'),
        }
        return Response(data)


class CustomerPortalView(APIView):
    permission_classes = [IsSupabaseAuthenticated]
    serializer_class = None

    @extend_schema(
        tags=['stripe'],
        description="Create a Stripe Customer Portal session for managing billing.",
        responses={200: dict},
    )
    def post(self, request):
        profile = request.profile

        if not profile.stripe_customer_id:
            return Response(
                {"error": "No billing account found. Please subscribe to a plan first."},
                status=400,
            )

        stripe.api_key = settings.STRIPE_SECRET_KEY
        try:
            frontend_url = getattr(settings, 'FRONTEND_CONFIG', {}).get('FRONTEND_URL', 'https://inviteellie.ai')
            session = stripe.billing_portal.Session.create(
                customer=profile.stripe_customer_id,
                return_url=f"{frontend_url}/subscriptions",
            )
            return Response({"url": session.url})
        except Exception as e:
            logger.exception(f"Failed to create portal session: {e}")
            return Response(
                {"error": "Failed to open billing portal. Please try again."},
                status=500,
            )


class CheckDeletionPeriodsView(APIView):
    permission_classes = [IsSupabaseAuthenticated]

    @extend_schema(
        tags=['celery'],
        description="Run task.",
        responses={200: dict}
    )
    def get(self, request):
        check_deletion_grace_periods.delay()
        return Response({"message": "check_deletion_grace_periods run queued"})


PLAN_MEETING_LIMITS = {
    'free': 0,
    'clarity': 20,
    'insight': 60,
    'alignment': None,
}


class InternalSubscriptionInfoView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, user_id):
        api_key = request.headers.get('X-Internal-Api-Key', '')
        expected_key = getattr(settings, 'INTERNAL_API_KEY', '')
        if not expected_key or api_key != expected_key:
            return Response({"error": "Unauthorized"}, status=status.HTTP_403_FORBIDDEN)

        try:
            profile = Profile.objects.get(id=user_id)
        except Profile.DoesNotExist:
            return Response({"error": "User not found"}, status=status.HTTP_404_NOT_FOUND)

        plan = profile.subscription_plan or 'free'
        limit = PLAN_MEETING_LIMITS.get(plan, 0)

        return Response({
            "plan": plan,
            "subscription_status": profile.subscription_status,
            "meeting_limit": limit,
        })


class InternalDeletionAuditView(APIView):
    """Record a deletion carried out by the other service.

    `DATA-RETENTION-AND-PURGE.md` names `DeletionAuditLog` as the one place
    the audit trail lives, and meeting deletion runs in recall-server against
    a different database. Without this, purging a meeting left no trace
    anywhere -- the document promised an audit trail the code did not write.

    The row outlives what it describes: `profile` is SET_NULL, and the
    identifiers of the deleted meeting live in `metadata`, so the record of
    what was done survives the data it was done to.
    """

    permission_classes = [AllowAny]

    def post(self, request):
        api_key = request.headers.get('X-Internal-Api-Key', '')
        expected_key = getattr(settings, 'INTERNAL_API_KEY', '')
        if not expected_key or api_key != expected_key:
            return Response({"error": "Unauthorized"}, status=status.HTTP_403_FORBIDDEN)

        action = (request.data.get('action') or '').strip()
        if not action:
            return Response({"error": "action is required"}, status=status.HTTP_400_BAD_REQUEST)

        metadata = request.data.get('metadata') or {}
        if not isinstance(metadata, dict):
            return Response({"error": "metadata must be an object"},
                            status=status.HTTP_400_BAD_REQUEST)

        # A deletion whose owner we cannot resolve is still worth recording;
        # losing the audit row because the profile is gone is the opposite of
        # what this table is for.
        profile = None
        user_id = request.data.get('user_id')
        if user_id:
            profile = Profile.objects.filter(id=user_id).first()

        from .models import DeletionAuditLog

        entry = DeletionAuditLog.objects.create(
            profile=profile, action=action[:50], metadata=metadata)
        return Response({"ok": True, "id": entry.id,
                         "timestamp": entry.timestamp.isoformat()},
                        status=status.HTTP_201_CREATED)


class InternalUserInfoView(APIView):
    """Service-to-service lookup of a user's email/name and workspaces.

    Replaces recall-server's old approach of logging in with a stored user
    password: that returned the *service account's* profile and workspaces
    rather than the target user's, on top of keeping a real password in env.
    """

    permission_classes = [AllowAny]

    def get(self, request, user_id):
        api_key = request.headers.get('X-Internal-Api-Key', '')
        expected_key = getattr(settings, 'INTERNAL_API_KEY', '')
        if not expected_key or api_key != expected_key:
            return Response({"error": "Unauthorized"}, status=status.HTTP_403_FORBIDDEN)

        try:
            profile = Profile.objects.get(id=user_id)
        except Profile.DoesNotExist:
            return Response({"error": "User not found"}, status=status.HTTP_404_NOT_FOUND)

        # Whose retention period applies to a recording in this workspace.
        # Unset on the workspace (the default, and every workspace until
        # someone chooses otherwise) means the recorder's own profile decides,
        # which is how this behaved before workspaces could set a period.
        #
        # Null at both levels means no expiry: the recording is kept for the
        # life of the workspace, which is the scope of work's position and
        # the default again since 0020. Null is sent as null rather than
        # omitted, because recall-server treats a missing key as "the
        # backend could not tell me" and refuses to expire on it.
        retention_days = profile.recording_retention_days
        retention_source = 'profile'
        workspace_id = request.GET.get('workspace_id') or ''
        if workspace_id:
            from workspaces.models import Workspace
            workspace = Workspace.objects.filter(id=workspace_id).first()
            if workspace and workspace.recording_retention_days is not None:
                retention_days = workspace.recording_retention_days
                retention_source = 'workspace'

        # Every workspace the user is an active member of, with their role:
        # recall-server offers these when filing a meeting from an email.
        from workspaces.models import WorkspaceMembership
        memberships = (
            WorkspaceMembership.objects.filter(profile=profile, status=WorkspaceMembership.STATUS_ACTIVE)
            .select_related('workspace').order_by('workspace__name')
        )

        return Response({
            "email": profile.email,
            "first_name": profile.first_name,
            "last_name": profile.last_name,
            # recall-server reads this before scheduling a bot for a calendar
            # event, so the user's auto-join choice is respected at the point
            # the decision is actually made.
            "auto_join_meetings": profile.auto_join_meetings,
            # recall-server expires recordings, so it needs both the period
            # and whether a legal hold forbids expiring anything at all.
            #
            # When the caller names the workspace the recording belongs to and
            # that workspace sets its own period, the workspace wins. The
            # precedence is resolved here rather than in recall-server because
            # workspaces live in this database and only this side can see
            # them; recall-server holding half the rule would be a second
            # place for it to go wrong.
            "recording_retention_days": retention_days,
            # 'workspace', 'profile', or 'indefinite' when neither sets one.
            "retention_source": 'indefinite' if retention_days is None else retention_source,
            "legal_hold": profile.legal_hold,
            "workspaces": [
                {"id": str(m.workspace_id), "name": m.workspace.name, "role": m.role} for m in memberships
            ],
        })
