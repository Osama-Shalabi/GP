"""
management command: python manage.py setup_ueba
Seeds the database with initial data: superuser, analyst, MITRE techniques.
"""
from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model


class Command(BaseCommand):
    help = 'Initial UEBA system setup: creates default users and seeds MITRE data'

    def handle(self, *args, **options):
        User = get_user_model()

        # Create admin user
        if not User.objects.filter(username='admin').exists():
            User.objects.create_superuser(
                username='admin',
                email='admin@ueba.local',
                password='Admin@1234',
                role='admin',
                first_name='System',
                last_name='Administrator',
            )
            self.stdout.write(self.style.SUCCESS('Created admin user (admin / Admin@1234)'))

        # Create analyst user
        if not User.objects.filter(username='analyst').exists():
            analyst = User(
                username='analyst',
                email='analyst@ueba.local',
                role='analyst',
                first_name='Security',
                last_name='Analyst',
            )
            analyst.set_password('Analyst@1234')
            analyst.save()
            self.stdout.write(self.style.SUCCESS('Created analyst user (analyst / Analyst@1234)'))

        # Seed MITRE ATT&CK techniques
        from alerts.mitre_mapping import seed_mitre_techniques
        count = seed_mitre_techniques()
        self.stdout.write(self.style.SUCCESS(f'Seeded {count} MITRE ATT&CK techniques'))

        self.stdout.write(self.style.SUCCESS('\nUEBA system setup complete!'))
        self.stdout.write('Start server: python manage.py runserver')
        self.stdout.write('Admin panel:  http://localhost:8000/admin/')
        self.stdout.write('API base:     http://localhost:8000/api/')
