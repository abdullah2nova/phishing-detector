"""Opt-in SOC incident metadata, signed-context RLS and atomic event history.

Revision ID: 0007_soc_incidents
Revises: 0006_rate_limit_window_race
"""
from __future__ import annotations

import os
import re

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0007_soc_incidents"
down_revision = "0006_rate_limit_window_race"
branch_labels = None
depends_on = None

STANDARD = "(phishguard_rls.context_access() = 'standard' AND phishguard_rls.verified_user() IS NOT NULL)"
ACTOR = "phishguard_rls.verified_user()"
ROLE = "phishguard_rls.verified_role()"
TRIAGE = f"({ROLE} IN ('analyst', 'admin'))"
VISIBLE = f"({STANDARD} AND (owner_id = {ACTOR} OR ({TRIAGE} AND (status = 'open' OR assignee_id = {ACTOR} OR {ROLE} = 'admin'))))"


def upgrade() -> None:
    op.create_table(
        "soc_incidents",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("owner_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("analysis_id", UUID(as_uuid=True), sa.ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False),
        sa.Column("analysis_type", sa.String(16), nullable=False),
        sa.Column("risk_level", sa.String(16), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="open"),
        sa.Column("assignee_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="RESTRICT")),
        sa.Column("resolution", sa.String(16)),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("analysis_id"),
        sa.CheckConstraint("analysis_type IN ('message', 'url')", name="analysis_type_valid"),
        sa.CheckConstraint("risk_level IN ('LOW', 'MEDIUM', 'HIGH')", name="risk_level_valid"),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
        sa.CheckConstraint("version >= 1", name="version_valid"),
        sa.CheckConstraint(
            "(status = 'open' AND assignee_id IS NULL AND resolution IS NULL) OR "
            "(status = 'in_review' AND assignee_id IS NOT NULL AND resolution IS NULL) OR "
            "(status = 'closed' AND assignee_id IS NOT NULL AND resolution IS NOT NULL "
            "AND resolution IN ('phishing', 'benign', 'inconclusive'))", name="state_valid"),
    )
    for index, column in (("owner", "owner_id"), ("status", "status"), ("assignee", "assignee_id")):
        op.create_index(f"ix_soc_incidents_{index}_updated", "soc_incidents", [column, "updated_at", "id"])
    op.create_table(
        "soc_incident_events",
        sa.Column("incident_id", UUID(as_uuid=True), sa.ForeignKey("soc_incidents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("version", sa.Integer(), primary_key=True),
        sa.Column("actor_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("resolution", sa.String(16)),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("version >= 1", name="version_valid"),
        sa.CheckConstraint(
            "(action IN ('created', 'claimed', 'released') AND resolution IS NULL) OR "
            "(action = 'closed' AND resolution IS NOT NULL AND resolution IN ('phishing', 'benign', 'inconclusive'))",
            name="action_valid"),
    )
    for table in ("soc_incidents", "soc_incident_events"):
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON public.{table} FROM PUBLIC")
    op.execute(f"CREATE POLICY soc_read ON public.soc_incidents FOR SELECT USING ({VISIBLE})")
    op.execute(f"""CREATE POLICY soc_create ON public.soc_incidents FOR INSERT WITH CHECK (
        {STANDARD} AND owner_id = {ACTOR} AND status = 'open' AND version = 1
        AND EXISTS (SELECT 1 FROM public.analyses a WHERE a.id = soc_incidents.analysis_id
                    AND a.user_id = soc_incidents.owner_id AND a.analysis_type = soc_incidents.analysis_type
                    AND a.risk_level = soc_incidents.risk_level AND a.score = soc_incidents.score))""")
    op.execute(f"""CREATE POLICY soc_update ON public.soc_incidents FOR UPDATE
        USING ({STANDARD} AND {TRIAGE} AND (status = 'open' OR assignee_id = {ACTOR} OR {ROLE} = 'admin'))
        WITH CHECK ({STANDARD} AND {TRIAGE}
                    AND (assignee_id IS NULL OR assignee_id = {ACTOR} OR {ROLE} = 'admin'))""")
    op.execute("""CREATE POLICY soc_events_read ON public.soc_incident_events FOR SELECT
        USING (EXISTS (SELECT 1 FROM public.soc_incidents i WHERE i.id = incident_id))""")
    # Only the trigger owner has INSERT privilege. The signed actor still needs to match.
    op.execute(f"""CREATE POLICY soc_events_append ON public.soc_incident_events FOR INSERT
        WITH CHECK ({STANDARD} AND actor_id = {ACTOR})""")
    op.execute(f"""
        CREATE FUNCTION phishguard_rls.soc_incident_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
        BEGIN
          IF NOT coalesce({STANDARD}, false) THEN
            RAISE EXCEPTION 'invalid incident identity' USING ERRCODE = 'check_violation';
          END IF;
          IF TG_OP = 'INSERT' THEN
            NEW.created_at := clock_timestamp();
            NEW.updated_at := NEW.created_at;
            RETURN NEW;
          END IF;
          IF NOT coalesce({TRIAGE}, false) OR
             ROW(NEW.id, NEW.owner_id, NEW.analysis_id, NEW.analysis_type, NEW.risk_level, NEW.score, NEW.created_at)
             IS DISTINCT FROM ROW(OLD.id, OLD.owner_id, OLD.analysis_id, OLD.analysis_type, OLD.risk_level, OLD.score, OLD.created_at)
             OR NEW.version IS DISTINCT FROM OLD.version + 1 OR NOT coalesce((
               (OLD.status = 'open' AND NEW.status = 'in_review' AND NEW.assignee_id = {ACTOR}) OR
               (OLD.status = 'in_review' AND NEW.status = 'open' AND
                 (OLD.assignee_id = {ACTOR} OR {ROLE} = 'admin')) OR
               (OLD.status = 'in_review' AND NEW.status = 'closed' AND
                 OLD.assignee_id = {ACTOR} AND NEW.assignee_id = OLD.assignee_id)
             ), false) THEN
            RAISE EXCEPTION 'invalid incident transition' USING ERRCODE = 'check_violation';
          END IF;
          NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at);
          RETURN NEW;
        END $body$;
    """)
    op.execute(f"""
        CREATE FUNCTION phishguard_rls.soc_incident_append_event() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
        BEGIN
          INSERT INTO public.soc_incident_events (incident_id, version, actor_id, action, resolution, occurred_at)
          VALUES (NEW.id, NEW.version, {ACTOR},
            CASE WHEN TG_OP = 'INSERT' THEN 'created'
                 WHEN NEW.status = 'in_review' THEN 'claimed'
                 WHEN NEW.status = 'open' THEN 'released' ELSE 'closed' END,
            NEW.resolution, NEW.updated_at);
          RETURN NEW;
        END $body$;
    """)
    for function in ("soc_incident_guard", "soc_incident_append_event"):
        op.execute(f"REVOKE ALL ON FUNCTION phishguard_rls.{function}() FROM PUBLIC")
    op.execute("""CREATE TRIGGER soc_guard BEFORE INSERT OR UPDATE ON public.soc_incidents
        FOR EACH ROW EXECUTE FUNCTION phishguard_rls.soc_incident_guard()""")
    op.execute("""CREATE TRIGGER soc_append_event AFTER INSERT OR UPDATE ON public.soc_incidents
        FOR EACH ROW EXECUTE FUNCTION phishguard_rls.soc_incident_append_event()""")
    role = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise RuntimeError("Invalid DB_RUNTIME_ROLE.")
    op.execute(f"""DO $grants$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
          GRANT SELECT, INSERT ON public.soc_incidents TO "{role}";
          GRANT UPDATE (status, assignee_id, resolution, version) ON public.soc_incidents TO "{role}";
          GRANT SELECT ON public.soc_incident_events TO "{role}";
        END IF;
      END $grants$;""")


def downgrade() -> None:
    # A downgrade destroys cases and their timeline; never do it silently.
    op.execute("ALTER TABLE public.soc_incidents NO FORCE ROW LEVEL SECURITY")
    if os.environ.get("ALLOW_DESTRUCTIVE_DOWNGRADE") != "1":
        op.execute("""DO $guard$ BEGIN
          IF EXISTS (SELECT 1 FROM public.soc_incidents) THEN
            RAISE EXCEPTION 'Refusing to drop SOC incidents; export or explicitly authorize destructive downgrade.';
          END IF;
        END $guard$;""")
    op.drop_table("soc_incident_events")
    op.drop_table("soc_incidents")
    op.execute("DROP FUNCTION phishguard_rls.soc_incident_append_event()")
    op.execute("DROP FUNCTION phishguard_rls.soc_incident_guard()")
