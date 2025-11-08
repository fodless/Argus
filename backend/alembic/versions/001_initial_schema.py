"""Initial database schema

Revision ID: 001
Revises:
Create Date: 2025-11-06

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

# revision identifiers, used by Alembic.
revision = '001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Create scans table
    op.create_table(
        'scans',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('target_url', sa.String(2048), nullable=False),
        sa.Column('scan_type', sa.Enum('quick', 'full', 'custom', name='scantype'), nullable=False),
        sa.Column('user_id', sa.String(255), nullable=True),
        sa.Column('status', sa.Enum('queued', 'running', 'completed', 'failed', name='scanstatus'), nullable=False),
        sa.Column('total_checks', sa.Integer(), default=0),
        sa.Column('completed_checks', sa.Integer(), default=0),
        sa.Column('critical_count', sa.Integer(), default=0),
        sa.Column('high_count', sa.Integer(), default=0),
        sa.Column('medium_count', sa.Integer(), default=0),
        sa.Column('low_count', sa.Integer(), default=0),
        sa.Column('info_count', sa.Integer(), default=0),
        sa.Column('risk_score', sa.Integer(), default=0),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
    )

    # Create indexes on scans table
    op.create_index('ix_scans_target_url', 'scans', ['target_url'])
    op.create_index('ix_scans_user_id', 'scans', ['user_id'])
    op.create_index('ix_scans_status', 'scans', ['status'])
    op.create_index('ix_scans_created_at', 'scans', ['created_at'])

    # Create vulnerabilities table
    op.create_table(
        'vulnerabilities',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('scan_id', UUID(as_uuid=True), sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('vuln_type', sa.Enum(
            'sql_injection', 'xss', 'missing_header', 'ssl_tls_issue',
            'weak_authentication', 'information_disclosure', 'broken_access_control',
            'security_misconfiguration', 'cors_misconfiguration', 'open_port', 'subdomain_found',
            name='vulnerabilitytype'
        ), nullable=False),
        sa.Column('severity', sa.Enum('critical', 'high', 'medium', 'low', 'info', name='severity'), nullable=False),
        sa.Column('title', sa.String(512), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('affected_url', sa.Text(), nullable=False),
        sa.Column('evidence', sa.Text(), nullable=True),
        sa.Column('remediation', sa.Text(), nullable=False),
        sa.Column('cwe_id', sa.String(20), nullable=True),
        sa.Column('cvss_score', sa.Numeric(3, 1), nullable=True),
        sa.Column('discovered_at', sa.DateTime(), nullable=False),
    )

    # Create indexes on vulnerabilities table
    op.create_index('ix_vulnerabilities_scan_id', 'vulnerabilities', ['scan_id'])
    op.create_index('ix_vulnerabilities_vuln_type', 'vulnerabilities', ['vuln_type'])
    op.create_index('ix_vulnerabilities_severity', 'vulnerabilities', ['severity'])
    op.create_index('ix_vulnerabilities_discovered_at', 'vulnerabilities', ['discovered_at'])


def downgrade() -> None:
    # Drop vulnerabilities table
    op.drop_index('ix_vulnerabilities_discovered_at', 'vulnerabilities')
    op.drop_index('ix_vulnerabilities_severity', 'vulnerabilities')
    op.drop_index('ix_vulnerabilities_vuln_type', 'vulnerabilities')
    op.drop_index('ix_vulnerabilities_scan_id', 'vulnerabilities')
    op.drop_table('vulnerabilities')

    # Drop scans table
    op.drop_index('ix_scans_created_at', 'scans')
    op.drop_index('ix_scans_status', 'scans')
    op.drop_index('ix_scans_user_id', 'scans')
    op.drop_index('ix_scans_target_url', 'scans')
    op.drop_table('scans')

    # Drop enums
    op.execute('DROP TYPE IF EXISTS vulnerabilitytype')
    op.execute('DROP TYPE IF EXISTS severity')
    op.execute('DROP TYPE IF EXISTS scanstatus')
    op.execute('DROP TYPE IF EXISTS scantype')
