# accounts/serializers.py
from django.conf import settings
from rest_framework import serializers
from .models import Profile, Notification, ActivityLog, ProfileStorage
from django.core.validators import FileExtensionValidator
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import InMemoryUploadedFile
from django.contrib.auth.password_validation import validate_password
from PIL import Image
from io import BytesIO
from core.supabase import supabase
from accounts.choices import ActivityLogTypes
from accounts.utils import get_supabase_user_id, update_supabase_password
import sys
import logging
from drf_spectacular.utils import extend_schema_field

logger = logging.getLogger(__name__)

def _avatar_file_exists(name):
    """Whether an uploaded avatar is really in storage, remembered for a while.

    Every /api/accounts/me/ asks, and asking Supabase Storage each time put the
    app's first request at the mercy of storage latency. Each upload gets a new
    file name, so a cached answer can't hide a new avatar. A failed check
    counts as missing (fall back to the SSO picture) and is only remembered
    briefly, so storage recovering is picked up soon.
    """
    key = f'avatar_exists:{name}'
    known = cache.get(key)
    if known is not None:
        return known
    try:
        exists = default_storage.exists(name)
    except Exception:
        cache.set(key, False, 60)
        return False
    cache.set(key, exists, 3600 if exists else 300)
    return exists


class ProfileSerializer(serializers.ModelSerializer):
    current_password = serializers.CharField(write_only=True, required=False)
    new_password = serializers.CharField(write_only=True, required=False, validators=[validate_password])

    avatar = serializers.ImageField(
        required=False,
        allow_null=True,
        allow_empty_file=True,
        validators=[
            FileExtensionValidator(
                allowed_extensions=['jpg', 'jpeg', 'png', 'webp'],
                message="Only .jpg, .jpeg, .png, and .webp files are allowed."
            )
        ])
    avatar_url = serializers.SerializerMethodField()

    class Meta:
        model = Profile
        fields = ['id', 'email', 'first_name', 'last_name', 'avatar_url', 'created_at',
                  'current_password', 'new_password', 'company' , 'company_notes',
                  'position' , 'audience' , 'purpose', 'avatar', 'sso_provider',
                  'first_login', 'show_tour', 'auto_join_meetings', 'recording_retention_days',
                  'stripe_customer_id',
                  'stripe_subscription_id', 'subscription_status', 'subscription_plan', 'subscription_end_date',
                  'subscription_auto_renew', 'deletion_requested_at', 'deletion_requested_by_ip',
                  'deletion_type', 'data_exported', 'data_export_completed_at', 'deleted_at',
                  'deletion_completed_at', 'deletion_verified_at', 'legal_hold', 'legal_hold_reason',
                  'legal_hold_reason_user_facing', 'legal_hold_case_number', 'legal_hold_placed_at',
                  'legal_hold_placed_by', 'legal_hold_approved_by', 'retention_basis',
                  'legal_hold_review_date', 'deletion_verification_token',
                  'deletion_verification_sent_at', 'deletion_verification_confirmed_at',
                  'excluded_from_backups', 'backup_exclusion_verified_at', 'user_country',
                  'is_eu_resident', 'privacy_regulation',
                  ]
        read_only_fields = ['id', 'created_at', 'email', 'avatar_url',
                            'stripe_customer_id', 'stripe_subscription_id', 'subscription_status',
                            'subscription_plan', 'subscription_end_date', 'subscription_auto_renew',
                            'deletion_requested_at', 'deletion_requested_by_ip', 'deletion_type',
                            'data_exported', 'data_export_completed_at', 'deleted_at',
                            'deletion_completed_at', 'deletion_verified_at', 'legal_hold',
                            'legal_hold_reason', 'legal_hold_reason_user_facing', 'legal_hold_case_number',
                            'legal_hold_placed_at', 'legal_hold_placed_by', 'legal_hold_approved_by',
                            'retention_basis', 'legal_hold_review_date', 'deletion_verification_token',
                            'deletion_verification_sent_at', 'deletion_verification_confirmed_at',
                            'excluded_from_backups', 'backup_exclusion_verified_at', 'user_country',
                            'is_eu_resident', 'privacy_regulation'
                            ]

    def validate_recording_retention_days(self, value):
        """How long recordings are kept, in days.

        Bounded on both sides. Zero would mean deleting a recording the
        moment it arrives, which no customer wants and which would race the
        pipeline that still needs it. Two years is longer than any promise
        in the privacy policy, so beyond that the policy would be the thing
        that is wrong.
        """
        if value is None:
            return value
        if value < 1:
            raise serializers.ValidationError('Retention must be at least one day.')
        if value > 730:
            raise serializers.ValidationError('Retention cannot exceed 730 days.')
        return value

    def validate_avatar(self, value):
        """Validate image size as per the settings"""
        if value:
            max_size = settings.AVATAR_MAX_SIZE
            if value.size > max_size:
                raise serializers.ValidationError(
                    "Image size cannot exceed 5 MB."
                )
        return value

    @extend_schema_field(str)
    def get_avatar_url(self, obj):
        if obj.avatar and obj.avatar.name and _avatar_file_exists(obj.avatar.name):
            try:
                # Signing is computed locally; no network call.
                return default_storage.signed_url(obj.avatar.name, expire=3600)
            except Exception:
                pass
        if obj.avatar_url:
            return obj.avatar_url
        return None

    def validate(self, data):
        current = data.get('current_password')
        new = data.get('new_password')

        if new and not current:
            raise serializers.ValidationError({"current_password": "This field is required to change password."})
        if current and not new:
            raise serializers.ValidationError({"new_password": "This field is required to change password."})

        if current and new:
            if current == new:
                raise serializers.ValidationError({"new_password": "New password must be different."})

            try:
                supabase.auth.sign_in_with_password({
                    "email": self.instance.email,
                    "password": current
                })
            except:
                raise serializers.ValidationError({
                    "current_password": "Incorrect current password."
                })

        return data

    def update(self, instance, validated_data):
        avatar_sentinel = object()
        avatar_file = validated_data.pop('avatar', avatar_sentinel)

        if avatar_sentinel is not avatar_file:
            old_path = instance.avatar.name if instance.avatar else None
            if old_path and default_storage.exists(old_path):
                try:
                    default_storage.delete(old_path)
                    logger.info(f"Deleted old avatar: {old_path}")
                except Exception as e:
                    logger.warning(f"Failed to delete old avatar {old_path}: {e}")

            if avatar_file:
                processed_file = self._process_image(avatar_file, instance.id)
                validated_data['avatar'] = processed_file
            else:
                validated_data['avatar'] = None

        new_password = validated_data.pop('new_password', None)

        if new_password:
            try:
                request = self.context['request']
                supabase_user_id = get_supabase_user_id(request)
                if not supabase_user_id:
                    logger.error("Could not extract Supabase user ID from JWT")
                    raise serializers.ValidationError("Authentication error.")

                success = update_supabase_password(supabase_user_id, new_password)
                instance.log_activity(
                    activity_type=ActivityLogTypes.PASSWORD_CHANGED,
                    description="User changed password"
                )
            except Exception as e:
                # Log but don't fail
                logger.error(f"Supabase password sync failed: {e}")

        return super().update(instance, validated_data)

    def _process_image(self, uploaded_file, user_id):
        """Resize, convert to WebP, return InMemoryUploadedFile"""
        img = Image.open(uploaded_file)

        if img.mode in ("RGBA", "P"):
            img = img.convert("RGB")

        img.thumbnail((400, 400), Image.Resampling.LANCZOS)

        buffer = BytesIO()
        img.save(buffer, format='WEBP', quality=85, optimize=True)
        buffer.seek(0)

        filename = f"{user_id}.webp"  # e.g. 123.webp

        return InMemoryUploadedFile(
            file=buffer,
            field_name='avatar',
            name=filename,
            content_type='image/webp',
            size=buffer.getbuffer().nbytes,
            charset=None,
        )

class RegisterSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(min_length=6, write_only=True)

class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)

class EmailConfirmationSerializer(serializers.Serializer):
    email = serializers.EmailField()
    token = serializers.CharField(write_only=True)

class EmailSerializer(serializers.Serializer):
    email = serializers.EmailField()

class PasswordResetSerializer(serializers.Serializer):
    password = serializers.CharField(write_only=True)
    access_token = serializers.CharField(write_only=True)
    refresh_token = serializers.CharField(write_only=True)

class RefreshTokenSerializer(serializers.Serializer):
    refresh_token = serializers.CharField(required=True)

class NotificationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Notification
        fields = ['id', 'message', 'notify_type', 'created_at', 'seen', 'meta_data']
        read_only_fields = ['created_at']

class MarkSeenSerializer(serializers.Serializer):
    ids = serializers.ListField(
        child=serializers.IntegerField(required=True),
        allow_empty=False,
        min_length=1,
    )

class ActivityLogSerializer(serializers.ModelSerializer):
    activity_type_display = serializers.CharField(source='get_activity_type_display', read_only=True)

    class Meta:
        model = ActivityLog
        fields = ['id', 'activity_type', 'activity_type_display', 'timestamp', 'description', 'meta_data']
        read_only_fields = ['timestamp', 'activity_type_display']


class ProfileStorageSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProfileStorage
        fields = [ 'user', 'total_bytes', 'total_mb', 'breakdown', 'calculated_at', 'supabase_bytes']
        read_only_fields = ['user', 'total_bytes', 'total_mb', 'breakdown', 'calculated_at', 'supabase_bytes']
