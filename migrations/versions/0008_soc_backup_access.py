"""Keep SOC data in owner-only maintenance backups and restore the correct ownership.

Revision ID: 0008_soc_backup_access
Revises: 0007_soc_incidents
"""
from alembic import op

revision = "0008_soc_backup_access"
down_revision = "0007_soc_incidents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Restore upgrades may be executed by an operator distinct from the schema
    # owner. Align all SOC objects with the original analysis owner, not the
    # potentially superuser migration connection.
    op.execute("""
    DO $owner$
    DECLARE owner_role text := (SELECT pg_get_userbyid(relowner) FROM pg_class
                                 WHERE oid = 'public.analyses'::regclass);
    BEGIN
      EXECUTE format('ALTER TABLE public.soc_incidents OWNER TO %I', owner_role);
      EXECUTE format('ALTER TABLE public.soc_incident_events OWNER TO %I', owner_role);
      EXECUTE format('ALTER FUNCTION phishguard_rls.soc_incident_guard() OWNER TO %I', owner_role);
      EXECUTE format('ALTER FUNCTION phishguard_rls.soc_incident_append_event() OWNER TO %I', owner_role);
      EXECUTE format('CREATE POLICY soc_owner_backup_read ON public.soc_incidents FOR SELECT TO %I
                      USING (phishguard_rls.context_access() = ''maintenance'')', owner_role);
      EXECUTE format('CREATE POLICY soc_events_owner_backup_read ON public.soc_incident_events FOR SELECT TO %I
                      USING (phishguard_rls.context_access() = ''maintenance'')', owner_role);
    END $owner$;
    """)


def downgrade() -> None:
    op.execute("DROP POLICY soc_events_owner_backup_read ON public.soc_incident_events")
    op.execute("DROP POLICY soc_owner_backup_read ON public.soc_incidents")
    # Retain safe ownership: never hand the security-definer trigger to the
    # role that happens to perform the downgrade.
