"""
alerts/mitre_mapping.py
MitreMappingService — maps behavioral features to MITRE ATT&CK techniques.
Implements SR-6.1, SR-6.2. Maps to MitreMappingService in server-side class diagram.

ATT&CK techniques referenced from MITRE ATT&CK v14 (2024).
Feature names align with the v2 model feature set (ml_features_v2.json).
"""
from .models import MitreTechnique, AlertMitreMap

# Feature → ATT&CK technique mapping rules
# Each rule: (feature_key, threshold, technique_id, note)
MAPPING_RULES = [
    # Credential access / Persistence
    ('after_hours_logons',       2,   'T1078', 'After-hours logons from valid accounts'),
    ('total_after_hours',        5,   'T1078', 'Sustained after-hours activity across multiple event types'),
    ('logon_hour_mean',          20,  'T1078', 'Unusual mean logon hour indicates off-schedule access'),
    ('logon_count',              20,  'T1078', 'Abnormally high logon frequency'),
    # Lateral Movement
    ('unique_pcs_used',          5,   'T1021', 'Lateral movement via remote services across multiple PCs'),
    ('crossmachine_AND_afterhours', 1, 'T1021', 'Cross-machine activity during after-hours window'),
    # Exfiltration — USB / Physical
    ('usb_connects',             1,   'T1052.001', 'USB device connection detected'),
    ('usb_after_hours',          1,   'T1052.001', 'USB connection during after-hours window'),
    ('file_sensitive_copies',    1,   'T1052',  'Sensitive files copied, potential exfiltration'),
    ('file_copies_total',        20,  'T1052',  'High volume of file copies via physical medium'),
    ('file_after_hours',         5,   'T1052',  'File activity during after-hours (physical medium)'),
    # Exfiltration — Web
    ('http_leak_site',           1,   'T1567', 'Web access to known data-leak or paste sites'),
    # Exfiltration — Email
    ('emails_external',          10,  'T1048', 'High volume of external emails (exfil over email)'),
    ('email_size_total',         10_000_000, 'T1048', 'Abnormally large total email size sent'),
    ('emails_with_attachment',   5,   'T1048', 'Multiple emails with attachments sent externally'),
    # Collection
    ('file_access_count',        50,  'T1005', 'Mass file access indicates collection from local system'),
    ('unique_files',             30,  'T1005', 'Access to large number of unique files'),
    # Initial Access / Recon
    ('http_hack',                1,   'T1190', 'Web access to hacking/exploit research sites'),
    # Pre-departure / Impact
    ('http_job_search',          3,   'T1531', 'Job-search activity — pre-departure indicator'),
    # Co-occurrence / composite exfil signals
    ('usb_AND_afterhours',       1,   'T1052.001', 'USB activity combined with after-hours presence'),
    ('usb_AND_sensitive_file',   1,   'T1052',  'USB activity combined with sensitive file access'),
    ('external_AND_attachment',  2,   'T1048',  'External email combined with attachment — exfil risk'),
    ('jobsearch_AND_filecopy',   1,   'T1531',  'Job-search combined with file copy — resignation exfil'),
    ('triple_exfil_signal',      1,   'T1030',  'Triple exfil signal: USB + sensitive file + external email'),
    ('exfil_risk_score',         0.3, 'T1030',  'Composite exfil pressure score exceeds threshold'),
    # Legacy compat (old feature names still accepted)
    ('failed_logon_count',       3,   'T1078', 'Multiple failed logons suggest credential abuse'),
    ('removable_media_activity', 1,   'T1052', 'Removable media usage detected'),
    ('large_file_transfers',     1,   'T1048', 'Exfiltration over alternative protocol (large file)'),
    ('suspicious_domain_visits', 1,   'T1071', 'Web access to suspicious domains'),
    ('weekend_logons',           1,   'T1078', 'Weekend logons evading normal monitoring windows'),
    ('device_attach_count',      2,   'T1200', 'Multiple hardware device attachments'),
]


def map_features_to_mitre(features: dict) -> list:
    """
    Returns list of (technique_id, note) pairs triggered by the feature vector.
    """
    triggered = []
    for feat_key, threshold, tech_id, note in MAPPING_RULES:
        val = features.get(feat_key, 0)
        try:
            if float(val) >= threshold:
                triggered.append((tech_id, note))
        except (TypeError, ValueError):
            pass
    # Deduplicate by technique_id (keep first note)
    seen = {}
    for tech_id, note in triggered:
        if tech_id not in seen:
            seen[tech_id] = note
    return list(seen.items())


def attach_mitre_to_alert(alert, features: dict):
    """
    Looks up MitreTechnique objects and creates AlertMitreMap entries.
    Creates technique records if they don't exist (seed from MITRE_SEED below).
    """
    triggered = map_features_to_mitre(features)
    for tech_id, note in triggered:
        technique = MitreTechnique.objects.filter(technique_id=tech_id).first()
        if technique:
            AlertMitreMap.objects.get_or_create(
                alert=alert,
                technique=technique,
                defaults={'note': note}
            )


def seed_mitre_techniques():
    """
    Seeds the database with core MITRE ATT&CK techniques relevant to insider threats.
    Implements SR-6.3 (maintain current ATT&CK knowledge base).
    """
    techniques = [
        ('T1078',    'Persistence / Initial Access', 'T1078',    'Valid Accounts',
         'Adversaries may obtain and abuse credentials of existing accounts.',
         'https://attack.mitre.org/techniques/T1078/'),
        ('T1021',    'Lateral Movement',              'T1021',    'Remote Services',
         'Adversaries may use valid accounts to log into a service.',
         'https://attack.mitre.org/techniques/T1021/'),
        ('T1052',    'Exfiltration',                  'T1052',    'Exfiltration Over Physical Medium',
         'Adversaries may attempt to exfiltrate data via a physical medium.',
         'https://attack.mitre.org/techniques/T1052/'),
        ('T1052.001','Exfiltration',                  'T1052.001','Exfiltration Over USB',
         'Adversaries may exfiltrate data over a USB connected physical device.',
         'https://attack.mitre.org/techniques/T1052/001/'),
        ('T1048',    'Exfiltration',                  'T1048',    'Exfiltration Over Alternative Protocol',
         'Adversaries may steal data by exfiltrating it over a different protocol.',
         'https://attack.mitre.org/techniques/T1048/'),
        ('T1567',    'Exfiltration',                  'T1567',    'Exfiltration Over Web Service',
         'Adversaries may use an existing, legitimate external Web service to exfiltrate data.',
         'https://attack.mitre.org/techniques/T1567/'),
        ('T1005',    'Collection',                    'T1005',    'Data from Local System',
         'Adversaries may search local system sources for files of interest.',
         'https://attack.mitre.org/techniques/T1005/'),
        ('T1030',    'Exfiltration',                  'T1030',    'Data Transfer Size Limits',
         'Adversaries may exfiltrate data in fixed size chunks or in a fixed number of packets.',
         'https://attack.mitre.org/techniques/T1030/'),
        ('T1071',    'Command and Control',           'T1071',    'Application Layer Protocol',
         'Adversaries may communicate using application layer protocols.',
         'https://attack.mitre.org/techniques/T1071/'),
        ('T1190',    'Initial Access',                'T1190',    'Exploit Public-Facing Application',
         'Adversaries may attempt to take advantage of a weakness in an Internet-facing computer.',
         'https://attack.mitre.org/techniques/T1190/'),
        ('T1531',    'Impact',                        'T1531',    'Account Access Removal',
         'Adversaries may interrupt availability of system and network resources.',
         'https://attack.mitre.org/techniques/T1531/'),
        ('T1200',    'Initial Access',                'T1200',    'Hardware Additions',
         'Adversaries may introduce hardware to introduce malicious functionality.',
         'https://attack.mitre.org/techniques/T1200/'),
        ('T1114',    'Collection',                    'T1114',    'Email Collection',
         'Adversaries may target user email to collect sensitive information.',
         'https://attack.mitre.org/techniques/T1114/'),
    ]

    created = 0
    for mitre_id, tactic, tech_id, name, desc, url in techniques:
        _, was_created = MitreTechnique.objects.get_or_create(
            mitre_id=mitre_id,
            defaults={
                'tactic': tactic,
                'technique_id': tech_id,
                'technique_name': name,
                'description': desc,
                'url': url,
            }
        )
        if was_created:
            created += 1
    return created
