from django.conf import settings
from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver


class UserProfile(models.Model):
    ROLE_ADMIN = 'admin'
    ROLE_TEAM_LEAD = 'team_lead'
    ROLE_DEVELOPER = 'developer'

    ROLE_CHOICES = [
        (ROLE_ADMIN, 'Admin'),
        (ROLE_TEAM_LEAD, 'Team Lead'),
        (ROLE_DEVELOPER, 'Developer'),
    ]

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='profile',
    )
    role = models.CharField(
        max_length=20,
        choices=ROLE_CHOICES,
        default=ROLE_DEVELOPER,
    )
    organization = models.CharField(max_length=120, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def create_or_update_user_profile(sender, instance, created, **kwargs):
    if created:
        default_role = (
            UserProfile.ROLE_ADMIN if instance.is_superuser else UserProfile.ROLE_DEVELOPER
        )
        UserProfile.objects.create(user=instance, role=default_role)
    elif hasattr(instance, 'profile'):
        instance.profile.save()