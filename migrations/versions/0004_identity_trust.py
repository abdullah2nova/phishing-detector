"""Identity trust: signed database identities and a narrow account interface.

Revision ID: 0004_identity_trust
Revises: 0003_row_level_security
Create Date: 2026-12-11

What this migration does to existing data: nothing. No row is inserted,
updated or deleted. Accounts, sessions, one-time tokens, analyses and audit
events are untouched. Existing sign-in sessions stay valid: their cookies are
checked exactly as before. What changes is *who may change them*.

The weakness it closes
----------------------
Under 0003 the runtime role could, with plain SQL: insert an administrator
account or a session for any user (and then use the web application as that
person), rewrite roles, statuses and password hashes, plant password-reset
tokens, read every password hash, and set the row-level security settings to
any live session it could read. A stolen DATABASE_URL or an injected
statement was therefore enough to become anyone.

What changes
------------
* ``phishguard_keys`` (schema owner only; the runtime role cannot even see it)
  holds the HMAC pads of the identity key(s) and the helpers that use them.
  Nothing returns key material. Install a key with
  ``flask db identity-key install`` (docs/IDENTITY_TRUST.md).
* ``phishguard_rls.verified_user()``, ``verified_role()`` and
  ``context_access()`` additionally require ``phishguard.assertion`` to be a
  valid HMAC over the context *and this transaction* (backend PID and
  transaction start). The 0003 policies therefore need no change, and a
  hand-set context grants nothing. The schema owner's ``maintenance`` and
  ``aggregate`` modes stay unsigned: their policies name the owner role.
* ``phishguard_auth`` holds the only way the runtime role can change accounts,
  sessions, one-time tokens and settings: narrow SECURITY DEFINER functions.
  Each demands a capability -- an HMAC over its own name, every argument and
  this transaction -- and re-checks what the database can check itself
  (account status, live sessions, the caller's current role, single-use
  tokens, the last-administrator rule). Connections whose login role is a
  member of the schema owner (operator tools) need no capability.
* Runtime role: SELECT only on users (every column except ``password_hash``),
  user_sessions, account_tokens and system_settings; no INSERT, UPDATE or
  DELETE on any of them. audit_events stays SELECT + INSERT (append-only).
  EXECUTE on the public ``phishguard_auth`` functions and on two read-only
  diagnostics. Functions created later no longer default to EXECUTE for
  PUBLIC.

Downgrade restores the 0003 functions and the 0002 grants. It refuses while
identity keys are installed (re-run with ALLOW_DESTRUCTIVE_DOWNGRADE=1 after
deciding to give the runtime role its write access back), and DROP SCHEMA ...
RESTRICT stops it if someone added objects of their own to the new schemas.
"""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from alembic.context import is_offline_mode as context_is_offline

revision: str = "0004_identity_trust"
down_revision: Union[str, Sequence[str], None] = "0003_row_level_security"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLE_NAME_PATTERN = re.compile(r"[a-z_][a-z0-9_]{0,62}")
KEYS = "phishguard_keys"
AUTH = "phishguard_auth"
RLS = "phishguard_rls"

# Mirrors of app/db/account_models.py and app/db/assertions.py.
TOKEN_PURPOSES = ("password_reset", "email_verification")
ROLES = ("user", "analyst", "admin")
KEY_ID_REGEX = "^[a-z0-9][a-z0-9_-]{0,31}$"
SIGNATURE_REGEX = "^[a-z0-9][a-z0-9_-]{0,31}:[0-9a-f]{64}$"
TOKEN_REGEX = "^[A-Za-z0-9_-]{32,128}$"
USER_COLUMNS_READABLE = (
    "id", "email", "display_name", "role", "status", "email_verified_at", "failed_login_count",
    "locked_until", "password_changed_at", "created_at", "updated_at", "last_login_at",
)

_SAFE = "SET search_path = pg_catalog, pg_temp"


def _q(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


# -- phishguard_keys: key store and HMAC (owner only) ---------------------------------------

KEY_OBJECTS = (
    f"""
CREATE TABLE {KEYS}.identity_keys (
  key_id text PRIMARY KEY CHECK (key_id ~ '{KEY_ID_REGEX}'),
  inner_pad bytea NOT NULL CHECK (octet_length(inner_pad) = 64),
  outer_pad bytea NOT NULL CHECK (octet_length(outer_pad) = 64),
  created_at timestamptz NOT NULL DEFAULT now(),
  retired_at timestamptz
)""",
    f"COMMENT ON TABLE {KEYS}.identity_keys IS "
    "'HMAC pads of the identity keys (as sensitive as the keys). Never grant this to anyone.'",
    # Length-prefixed, '|'-joined; NULL is '~'. Same as app/db/assertions.canonical().
    f"""
CREATE FUNCTION {KEYS}.canonical(parts text[]) RETURNS text
LANGUAGE sql IMMUTABLE {_SAFE}
AS $fn$
  SELECT coalesce(string_agg(CASE WHEN p IS NULL THEN '~' ELSE length(p)::text || ':' || p END, '|' ORDER BY i), '')
  FROM unnest(parts) WITH ORDINALITY AS t(p, i)
$fn$""",
    f"""
CREATE FUNCTION {KEYS}.micros(ts timestamptz) RETURNS bigint
LANGUAGE sql IMMUTABLE {_SAFE}
AS $fn$ SELECT (extract(epoch FROM ts) * 1000000)::bigint $fn$""",
    # HMAC-SHA256 with the stored pads (RFC 2104). NULL for an unknown or retired key.
    f"""
CREATE FUNCTION {KEYS}.mac(p_key_id text, p_message text) RETURNS text
LANGUAGE sql STABLE {_SAFE}
AS $fn$
  SELECT encode(sha256(k.outer_pad || sha256(k.inner_pad || convert_to(p_message, 'UTF8'))), 'hex')
  FROM {KEYS}.identity_keys AS k
  WHERE k.key_id = p_key_id AND k.retired_at IS NULL
$fn$""",
    # True when ``p_signature`` signs ``parts`` (after the domain, key ID and
    # this transaction's binding) with an active key.
    f"""
CREATE FUNCTION {KEYS}.signature_valid(p_domain text, p_parts text[], p_signature text) RETURNS boolean
LANGUAGE plpgsql STABLE {_SAFE}
AS $fn$
DECLARE
  v_key_id text;
  v_expected text;
BEGIN
  IF p_signature IS NULL OR p_signature !~ '{SIGNATURE_REGEX}' THEN
    RETURN false;
  END IF;
  v_key_id := split_part(p_signature, ':', 1);
  v_expected := {KEYS}.mac(v_key_id, {KEYS}.canonical(
    ARRAY[p_domain, v_key_id, pg_backend_pid()::text, {KEYS}.micros(now())::text] || p_parts));
  -- PostgreSQL has no constant-time comparison. Comparing digests means the
  -- time taken reveals nothing about how much of a guessed signature was right.
  RETURN v_expected IS NOT NULL
    AND sha256(convert_to(v_expected, 'UTF8'))
      = sha256(convert_to(split_part(p_signature, ':', 2), 'UTF8'));
END
$fn$""",
    # Operator tools connect as (a member of) the schema owner. session_user is
    # the login role; SET ROLE cannot change it.
    f"""
CREATE FUNCTION {KEYS}.is_operator() RETURNS boolean
LANGUAGE sql STABLE {_SAFE}
AS $fn$
  SELECT pg_has_role(session_user, c.relowner, 'MEMBER')
  FROM pg_class AS c WHERE c.oid = 'public.users'::regclass
$fn$""",
    f"""
CREATE FUNCTION {KEYS}.require_capability(p_purpose text, p_args text[], p_capability text, p_allow_operator boolean)
RETURNS void
LANGUAGE plpgsql STABLE {_SAFE}
AS $fn$
BEGIN
  IF p_allow_operator AND {KEYS}.is_operator() THEN
    RETURN;
  END IF;
  IF NOT {KEYS}.signature_valid('phishguard-capability-v1', ARRAY[p_purpose] || p_args, p_capability) THEN
    RAISE EXCEPTION 'identity operation % refused: no valid capability for this transaction', p_purpose
      USING ERRCODE = 'insufficient_privilege';
  END IF;
END
$fn$""",
)

KEY_FUNCTIONS = (
    "canonical(text[])", "micros(timestamptz)", "mac(text, text)",
    "signature_valid(text, text[], text)", "is_operator()", "require_capability(text, text[], text, boolean)",
)

# -- phishguard_rls: assertion check, and the 0003 functions made to demand it ---------------

_ASSERTION_PARTS = (
    "ARRAY[coalesce(current_setting('phishguard.user_id', true), ''), "
    "coalesce(current_setting('phishguard.session_id', true), ''), "
    "coalesce(current_setting('phishguard.access', true), '')]"
)

RLS_FUNCTIONS = (
    # The one place the policies learn whether the context was signed for this
    # transaction. Returns a boolean only; it exposes nothing about the key.
    f"""
CREATE FUNCTION {RLS}.assertion_valid() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER {_SAFE}
AS $fn$
  SELECT {KEYS}.signature_valid('phishguard-identity-v1', {_ASSERTION_PARTS},
                                current_setting('phishguard.assertion', true))
$fn$""",
    # For diagnostics (flask db status, readiness): why a context is not trusted.
    f"""
CREATE FUNCTION {RLS}.assertion_state() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER {_SAFE}
AS $fn$
DECLARE
  v_raw text := current_setting('phishguard.assertion', true);
BEGIN
  IF coalesce(v_raw, '') = '' THEN RETURN 'missing'; END IF;
  IF v_raw !~ '{SIGNATURE_REGEX}' THEN RETURN 'malformed'; END IF;
  IF NOT EXISTS (SELECT 1 FROM {KEYS}.identity_keys AS k
                 WHERE k.key_id = split_part(v_raw, ':', 1) AND k.retired_at IS NULL) THEN
    RETURN 'unknown_key';
  END IF;
  IF {RLS}.assertion_valid() THEN RETURN 'valid'; END IF;
  RETURN 'invalid';
END
$fn$""",
)

_VERIFIED_SESSION = f"""
  FROM public.user_sessions AS s
  JOIN public.users AS u ON u.id = s.user_id
  WHERE s.id = {RLS}.context_session()
    AND s.user_id = {RLS}.context_user()
    AND s.revoked_at IS NULL
    AND s.expires_at > now()
    AND u.status = 'active'
    AND {RLS}.assertion_valid()"""

# Replace the 0003 definitions (same signatures, so the policies keep working).
REPLACED_FUNCTIONS = (
    f"""
CREATE OR REPLACE FUNCTION {RLS}.context_access() RETURNS text
LANGUAGE sql STABLE
{_SAFE}
AS $fn$
  SELECT CASE
    WHEN value IN ('maintenance', 'aggregate') THEN value
    WHEN value IN ('standard', 'workspace', 'history_all', 'history_legacy') AND {RLS}.assertion_valid() THEN value
  END
  FROM (SELECT current_setting('phishguard.access', true) AS value) AS setting
$fn$""",
    f"""
CREATE OR REPLACE FUNCTION {RLS}.verified_user() RETURNS uuid
LANGUAGE sql STABLE
{_SAFE}
AS $fn$
  SELECT s.user_id{_VERIFIED_SESSION}
$fn$""",
    f"""
CREATE OR REPLACE FUNCTION {RLS}.verified_role() RETURNS text
LANGUAGE sql STABLE
{_SAFE}
AS $fn$
  SELECT u.role{_VERIFIED_SESSION}
$fn$""",
)

# -- phishguard_auth: the narrow account interface --------------------------------------------


def _auth_function(name: str, params: str, returns: str, args: str, body: str, *,
                   allow_operator: bool = False, capability: bool = True, declare: str = "") -> str:
    """A SECURITY DEFINER function whose first act is checking its capability."""
    signature_param = ("p_capability text" if not params else ", p_capability text") if capability else ""
    check = (
        f"  PERFORM {KEYS}.require_capability('{name}', ARRAY[{args}]::text[], p_capability, "
        f"{'true' if allow_operator else 'false'});\n"
        if capability else ""
    )
    return f"""
CREATE FUNCTION {AUTH}.{name}({params}{signature_param}) RETURNS {returns}
LANGUAGE plpgsql VOLATILE SECURITY DEFINER {_SAFE}
AS $fn$
DECLARE
{declare}BEGIN
{check}{body}
END
$fn$"""


def _ts(name: str) -> str:
    return f"{KEYS}.micros({name})::text"


def _hex(name: str) -> str:
    return f"encode({name}, 'hex')"


_REQUIRE_ACTIVE = """  IF NOT EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = {user} AND u.status = 'active') THEN
    RAISE EXCEPTION 'account is not active' USING ERRCODE = 'IA005';
  END IF;"""

_REQUIRE_VERIFIED_USER = f"""  v_user := {RLS}.verified_user();
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'no verified identity in this transaction' USING ERRCODE = 'insufficient_privilege';
  END IF;"""

# A signed-in caller acts as itself and must be a verified, *currently*
# active administrator -- even on an operator's connection. Only a context
# with no verified identity on an operator connection (the CLI) acts as nobody.
_REQUIRE_ADMIN = f"""  v_actor := {RLS}.verified_user();
  IF v_actor IS NOT NULL THEN
    IF {RLS}.verified_role() IS DISTINCT FROM 'admin' THEN
      RAISE EXCEPTION 'administrator required' USING ERRCODE = 'IA007';
    END IF;
  ELSIF NOT {KEYS}.is_operator() THEN
    RAISE EXCEPTION 'administrator required' USING ERRCODE = 'IA007';
  END IF;"""

_NOT_SELF = """  IF v_actor IS NOT NULL AND v_actor = p_target THEN
    RAISE EXCEPTION 'administrators cannot do this to their own account' USING ERRCODE = 'IA002';
  END IF;"""

_LOCK_TARGET = """  SELECT u.role, u.status, u.locked_until INTO v_role, v_status, v_locked
    FROM public.users AS u WHERE u.id = p_target FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'no such account' USING ERRCODE = 'IA001';
  END IF;"""

AUTH_FUNCTIONS = (
    # Guard rail shared by demotion and suspension (not executable by the runtime role).
    f"""
CREATE FUNCTION {AUTH}.keep_one_admin(p_target uuid) RETURNS void
LANGUAGE plpgsql VOLATILE {_SAFE}
AS $fn$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = p_target AND u.role = 'admin' AND u.status = 'active') THEN
    RETURN;
  END IF;
  -- Lock every active administrator, in a fixed order, before deciding.
  PERFORM 1 FROM public.users AS u WHERE u.role = 'admin' AND u.status = 'active' ORDER BY u.id FOR UPDATE;
  IF NOT EXISTS (SELECT 1 FROM public.users AS u
                 WHERE u.role = 'admin' AND u.status = 'active' AND u.id <> p_target) THEN
    RAISE EXCEPTION 'at least one active administrator must remain' USING ERRCODE = 'IA003';
  END IF;
END
$fn$""",
    # -- before sign-in -----------------------------------------------------------------
    _auth_function(
        "register_user",
        "p_user_id uuid, p_email text, p_display_name text, p_password_hash text, p_now timestamptz",
        "void",
        f"p_user_id::text, p_email, p_display_name, p_password_hash, {_ts('p_now')}",
        """  IF p_user_id IS NULL OR p_email IS NULL OR p_now IS NULL OR p_password_hash IS NULL
     OR p_password_hash NOT LIKE '$argon2id$%' THEN
    RAISE EXCEPTION 'invalid registration' USING ERRCODE = 'IA006';
  END IF;
  -- The role is never an argument: every new account starts as 'user'.
  INSERT INTO public.users (id, email, display_name, password_hash, role, status, failed_login_count,
                            password_changed_at, created_at, updated_at)
  VALUES (p_user_id, p_email, p_display_name, p_password_hash, 'user', 'active', 0, p_now, p_now, p_now);""",
    ),
    _auth_function(
        "login_credentials",
        "p_email text",
        "TABLE(user_id uuid, password_hash text, status text, locked_until timestamptz, email_verified_at timestamptz)",
        "p_email",
        """  RETURN QUERY
    SELECT u.id, u.password_hash, u.status::text, u.locked_until, u.email_verified_at
    FROM public.users AS u WHERE u.email = p_email;""",
    ),
    _auth_function(
        "complete_sign_in",
        "p_user_id uuid, p_new_password_hash text, p_now timestamptz",
        "void",
        f"p_user_id::text, p_new_password_hash, {_ts('p_now')}",
        _REQUIRE_ACTIVE.format(user="p_user_id") + """
  IF p_new_password_hash IS NOT NULL AND p_new_password_hash NOT LIKE '$argon2id$%' THEN
    RAISE EXCEPTION 'invalid password hash' USING ERRCODE = 'IA006';
  END IF;
  UPDATE public.users
     SET failed_login_count = 0, locked_until = NULL, last_login_at = p_now,
         password_hash = coalesce(p_new_password_hash, password_hash)
   WHERE id = p_user_id;""",
    ),
    _auth_function(
        "record_failed_sign_in",
        "p_user_id uuid, p_threshold integer, p_lock_until timestamptz",
        "boolean",
        f"p_user_id::text, p_threshold::text, {_ts('p_lock_until')}",
        """  IF p_threshold IS NULL OR p_threshold < 1 OR p_threshold > 1000 OR p_lock_until IS NULL THEN
    RAISE EXCEPTION 'invalid lockout policy' USING ERRCODE = 'IA006';
  END IF;
  UPDATE public.users
     SET failed_login_count = CASE WHEN failed_login_count + 1 >= p_threshold THEN 0 ELSE failed_login_count + 1 END,
         locked_until = CASE WHEN failed_login_count + 1 >= p_threshold THEN p_lock_until ELSE locked_until END
   WHERE id = p_user_id
  RETURNING failed_login_count INTO v_remaining;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'no such account' USING ERRCODE = 'IA001';
  END IF;
  RETURN v_remaining = 0;""",
        declare="  v_remaining integer;\n",
    ),
    _auth_function(
        "start_session",
        "p_session_id uuid, p_user_id uuid, p_token_hash bytea, p_created_at timestamptz, "
        "p_expires_at timestamptz, p_ip text, p_user_agent text",
        "void",
        f"p_session_id::text, p_user_id::text, {_hex('p_token_hash')}, {_ts('p_created_at')}, "
        f"{_ts('p_expires_at')}, p_ip, p_user_agent",
        _REQUIRE_ACTIVE.format(user="p_user_id") + """
  IF p_session_id IS NULL OR octet_length(p_token_hash) IS DISTINCT FROM 32
     OR p_expires_at IS NULL OR p_created_at IS NULL OR p_expires_at <= p_created_at THEN
    RAISE EXCEPTION 'invalid session' USING ERRCODE = 'IA006';
  END IF;
  INSERT INTO public.user_sessions (id, user_id, token_hash, created_at, last_seen_at, expires_at, ip_address, user_agent)
  VALUES (p_session_id, p_user_id, p_token_hash, p_created_at, p_created_at, p_expires_at, p_ip::inet, p_user_agent);""",
    ),
    _auth_function(
        "touch_session",
        "p_session_id uuid, p_seen_at timestamptz",
        "void",
        f"p_session_id::text, {_ts('p_seen_at')}",
        """  UPDATE public.user_sessions SET last_seen_at = p_seen_at
   WHERE id = p_session_id AND revoked_at IS NULL AND p_seen_at IS NOT NULL;""",
    ),
    # Self-authenticating: only the holder of the cookie knows the raw token
    # (the database stores its SHA-256 digest). No capability needed.
    _auth_function(
        "end_session",
        "p_token text, p_reason text, p_now timestamptz",
        "boolean",
        "",
        """  IF p_token IS NULL OR p_token !~ '""" + TOKEN_REGEX + """' OR p_reason NOT IN ('logout', 'rotated')
     OR p_now IS NULL THEN
    RAISE EXCEPTION 'invalid sign-out' USING ERRCODE = 'IA006';
  END IF;
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = p_reason
   WHERE token_hash = sha256(convert_to(p_token, 'UTF8')) AND revoked_at IS NULL;
  RETURN FOUND;""",
        capability=False,
    ),
    _auth_function(
        "issue_account_token",
        "p_user_id uuid, p_purpose text, p_token_id uuid, p_token_hash bytea, "
        "p_created_at timestamptz, p_expires_at timestamptz",
        "void",
        f"p_user_id::text, p_purpose, p_token_id::text, {_hex('p_token_hash')}, {_ts('p_created_at')}, "
        f"{_ts('p_expires_at')}",
        f"""  IF p_purpose NOT IN ({_q(TOKEN_PURPOSES)}) OR octet_length(p_token_hash) IS DISTINCT FROM 32
     OR p_token_id IS NULL OR p_created_at IS NULL OR p_expires_at IS NULL
     OR p_expires_at <= p_created_at OR p_expires_at - p_created_at > interval '7 days' THEN
    RAISE EXCEPTION 'invalid account token' USING ERRCODE = 'IA006';
  END IF;
  IF NOT {KEYS}.is_operator() THEN
""" + _REQUIRE_ACTIVE.format(user="p_user_id").replace("\n", "\n  ") + """
  END IF;
  -- One live link per purpose: a new one retires the previous one.
  UPDATE public.account_tokens SET consumed_at = p_created_at
   WHERE user_id = p_user_id AND purpose = p_purpose AND consumed_at IS NULL;
  INSERT INTO public.account_tokens (id, user_id, purpose, token_hash, created_at, expires_at)
  VALUES (p_token_id, p_user_id, p_purpose, p_token_hash, p_created_at, p_expires_at);""",
        allow_operator=True,
    ),
    # Takes the raw token, never its digest: the digests are readable, the raw
    # tokens exist only in the emailed or printed link.
    _auth_function(
        "consume_password_reset",
        "p_token text, p_new_password_hash text, p_now timestamptz",
        "TABLE(user_id uuid, token_id uuid, sessions_revoked integer)",
        f"p_token, p_new_password_hash, {_ts('p_now')}",
        """  IF p_token IS NULL OR p_token !~ '""" + TOKEN_REGEX + """' OR p_now IS NULL
     OR p_new_password_hash IS NULL OR p_new_password_hash NOT LIKE '$argon2id$%' THEN
    RAISE EXCEPTION 'invalid reset' USING ERRCODE = 'IA006';
  END IF;
  SELECT t.id, t.user_id INTO v_token, v_user
    FROM public.account_tokens AS t
   WHERE t.token_hash = sha256(convert_to(p_token, 'UTF8')) AND t.purpose = 'password_reset'
     AND t.consumed_at IS NULL AND t.expires_at > p_now AND t.expires_at > now()
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'invalid or used reset link' USING ERRCODE = 'IA004';
  END IF;
  UPDATE public.account_tokens SET consumed_at = p_now
   WHERE account_tokens.user_id = v_user AND purpose = 'password_reset' AND consumed_at IS NULL;
  UPDATE public.users
     SET password_hash = p_new_password_hash, password_changed_at = p_now, updated_at = p_now,
         failed_login_count = 0, locked_until = NULL,
         email_verified_at = coalesce(email_verified_at, p_now)  -- the link proved inbox ownership
   WHERE id = v_user;
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'password_reset'
   WHERE user_sessions.user_id = v_user AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  RETURN QUERY SELECT v_user, v_token, v_revoked;""",
        declare="  v_token uuid;\n  v_user uuid;\n  v_revoked integer;\n",
    ),
    _auth_function(
        "verify_email",
        "p_token text, p_now timestamptz",
        "uuid",
        f"p_token, {_ts('p_now')}",
        """  IF p_token IS NULL OR p_token !~ '""" + TOKEN_REGEX + """' OR p_now IS NULL THEN
    RAISE EXCEPTION 'invalid verification' USING ERRCODE = 'IA006';
  END IF;
  UPDATE public.account_tokens SET consumed_at = p_now
   WHERE token_hash = sha256(convert_to(p_token, 'UTF8')) AND purpose = 'email_verification'
     AND consumed_at IS NULL AND expires_at > p_now AND expires_at > now()
  RETURNING account_tokens.user_id INTO v_user;
  IF v_user IS NULL THEN
    RAISE EXCEPTION 'invalid or used verification link' USING ERRCODE = 'IA004';
  END IF;
  UPDATE public.users SET email_verified_at = p_now, updated_at = p_now
   WHERE id = v_user AND email_verified_at IS NULL;
  RETURN v_user;""",
        declare="  v_user uuid;\n",
    ),
    # -- the signed-in user's own account (verified identity of this transaction) ----------
    _auth_function(
        "current_password_hash",
        "",
        "text",
        "",
        _REQUIRE_VERIFIED_USER + """
  RETURN (SELECT u.password_hash FROM public.users AS u WHERE u.id = v_user);""",
        declare="  v_user uuid;\n",
    ),
    _auth_function(
        "change_password",
        "p_new_password_hash text, p_now timestamptz",
        "integer",
        f"p_new_password_hash, {_ts('p_now')}",
        _REQUIRE_VERIFIED_USER + f"""
  IF p_new_password_hash IS NULL OR p_new_password_hash NOT LIKE '$argon2id$%' OR p_now IS NULL THEN
    RAISE EXCEPTION 'invalid password hash' USING ERRCODE = 'IA006';
  END IF;
  v_session := {RLS}.context_session();
  UPDATE public.users
     SET password_hash = p_new_password_hash, password_changed_at = p_now, updated_at = p_now,
         failed_login_count = 0, locked_until = NULL
   WHERE id = v_user;
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'password_changed'
   WHERE user_id = v_user AND revoked_at IS NULL AND id <> v_session;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  -- This browser continues on a fresh session (start_session), never the old token.
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'rotated'
   WHERE id = v_session AND revoked_at IS NULL;
  RETURN v_revoked;""",
        declare="  v_user uuid;\n  v_session uuid;\n  v_revoked integer;\n",
    ),
    _auth_function(
        "update_display_name",
        "p_display_name text, p_now timestamptz",
        "boolean",
        f"p_display_name, {_ts('p_now')}",
        _REQUIRE_VERIFIED_USER + """
  UPDATE public.users SET display_name = p_display_name, updated_at = p_now
   WHERE id = v_user AND display_name IS DISTINCT FROM p_display_name;
  RETURN FOUND;""",
        declare="  v_user uuid;\n",
    ),
    _auth_function(
        "revoke_own_session",
        "p_session_id uuid, p_now timestamptz",
        "boolean",
        f"p_session_id::text, {_ts('p_now')}",
        _REQUIRE_VERIFIED_USER + """
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'user_revoked'
   WHERE id = p_session_id AND user_id = v_user AND revoked_at IS NULL;
  RETURN FOUND;""",
        declare="  v_user uuid;\n",
    ),
    _auth_function(
        "revoke_other_sessions",
        "p_now timestamptz",
        "integer",
        _ts("p_now"),
        _REQUIRE_VERIFIED_USER + f"""
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'user_revoked'
   WHERE user_id = v_user AND revoked_at IS NULL AND id <> {RLS}.context_session();
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  RETURN v_revoked;""",
        declare="  v_user uuid;\n  v_revoked integer;\n",
    ),
    # -- administrators (or operators) -----------------------------------------------------
    _auth_function(
        "admin_set_role",
        "p_target uuid, p_role text, p_now timestamptz",
        "text",
        f"p_target::text, p_role, {_ts('p_now')}",
        _REQUIRE_ADMIN + "\n" + _NOT_SELF + f"""
  IF p_role IS NULL OR p_role NOT IN ({_q(ROLES)}) THEN
    RAISE EXCEPTION 'invalid role' USING ERRCODE = 'IA006';
  END IF;
""" + _LOCK_TARGET + f"""
  IF v_role <> p_role THEN
    IF v_role = 'admin' THEN
      PERFORM {AUTH}.keep_one_admin(p_target);
    END IF;
    UPDATE public.users SET role = p_role, updated_at = p_now WHERE id = p_target;
  END IF;
  RETURN v_role;""",
        allow_operator=True,
        declare="  v_actor uuid;\n  v_role text;\n  v_status text;\n  v_locked timestamptz;\n",
    ),
    _auth_function(
        "admin_suspend",
        "p_target uuid, p_now timestamptz",
        "integer",
        f"p_target::text, {_ts('p_now')}",
        _REQUIRE_ADMIN + "\n" + _NOT_SELF + "\n" + _LOCK_TARGET + f"""
  IF v_status = 'suspended' THEN
    RETURN NULL;  -- nothing changed
  END IF;
  PERFORM {AUTH}.keep_one_admin(p_target);
  UPDATE public.users SET status = 'suspended', updated_at = p_now WHERE id = p_target;
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'suspended'
   WHERE user_id = p_target AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  RETURN v_revoked;""",
        allow_operator=True,
        declare="  v_actor uuid;\n  v_role text;\n  v_status text;\n  v_locked timestamptz;\n  v_revoked integer;\n",
    ),
    _auth_function(
        "admin_reactivate",
        "p_target uuid, p_now timestamptz",
        "TABLE(suspension_lifted boolean, lockout_lifted boolean)",
        f"p_target::text, {_ts('p_now')}",
        _REQUIRE_ADMIN + "\n" + _LOCK_TARGET + """
  IF v_status <> 'active' OR (v_locked IS NOT NULL AND v_locked > p_now) THEN
    UPDATE public.users SET status = 'active', failed_login_count = 0, locked_until = NULL, updated_at = p_now
     WHERE id = p_target;
  END IF;
  RETURN QUERY SELECT v_status <> 'active', coalesce(v_locked > p_now, false);""",
        allow_operator=True,
        declare="  v_actor uuid;\n  v_role text;\n  v_status text;\n  v_locked timestamptz;\n",
    ),
    _auth_function(
        "admin_revoke_sessions",
        "p_target uuid, p_now timestamptz",
        "integer",
        f"p_target::text, {_ts('p_now')}",
        _REQUIRE_ADMIN + "\n" + _NOT_SELF + "\n" + _LOCK_TARGET + """
  UPDATE public.user_sessions SET revoked_at = p_now, revoked_reason = 'admin_revoked'
   WHERE user_id = p_target AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  RETURN v_revoked;""",
        allow_operator=True,
        declare="  v_actor uuid;\n  v_role text;\n  v_status text;\n  v_locked timestamptz;\n  v_revoked integer;\n",
    ),
    _auth_function(
        "set_registration_open",
        "p_open boolean, p_now timestamptz",
        "void",
        f"p_open::text, {_ts('p_now')}",
        _REQUIRE_ADMIN + """
  IF p_open IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'invalid setting' USING ERRCODE = 'IA006';
  END IF;
  INSERT INTO public.system_settings (key, value, updated_at, updated_by)
  VALUES ('registration_open', to_jsonb(p_open), p_now, v_actor)
  ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,
                                  updated_by = excluded.updated_by;""",
        allow_operator=True,
        declare="  v_actor uuid;\n",
    ),
)

# What the runtime role may execute in phishguard_auth (keep_one_admin is internal).
AUTH_API = (
    "register_user(uuid, text, text, text, timestamptz, text)",
    "login_credentials(text, text)",
    "complete_sign_in(uuid, text, timestamptz, text)",
    "record_failed_sign_in(uuid, integer, timestamptz, text)",
    "start_session(uuid, uuid, bytea, timestamptz, timestamptz, text, text, text)",
    "touch_session(uuid, timestamptz, text)",
    "end_session(text, text, timestamptz)",
    "issue_account_token(uuid, text, uuid, bytea, timestamptz, timestamptz, text)",
    "consume_password_reset(text, text, timestamptz, text)",
    "verify_email(text, timestamptz, text)",
    "current_password_hash(text)",
    "change_password(text, timestamptz, text)",
    "update_display_name(text, timestamptz, text)",
    "revoke_own_session(uuid, timestamptz, text)",
    "revoke_other_sessions(timestamptz, text)",
    "admin_set_role(uuid, text, timestamptz, text)",
    "admin_suspend(uuid, timestamptz, text)",
    "admin_reactivate(uuid, timestamptz, text)",
    "admin_revoke_sessions(uuid, timestamptz, text)",
    "set_registration_open(boolean, timestamptz, text)",
)
AUTH_INTERNAL = ("keep_one_admin(uuid)",)
RLS_NEW = ("assertion_valid()", "assertion_state()")

IDENTITY_TABLES = ("users", "user_sessions", "account_tokens", "system_settings")

RUNTIME_GRANTS = (
    # Read-only identity data; password hashes only through login_credentials().
    "REVOKE ALL ON " + ", ".join(IDENTITY_TABLES) + " FROM {role}",
    "GRANT SELECT (" + ", ".join(USER_COLUMNS_READABLE) + ") ON users TO {role}",
    "GRANT SELECT ON user_sessions, account_tokens, system_settings TO {role}",
    f"GRANT USAGE ON SCHEMA {AUTH} TO {{role}}",
    "GRANT EXECUTE ON FUNCTION " + ", ".join(f"{AUTH}.{signature}" for signature in AUTH_API) + " TO {role}",
    "GRANT EXECUTE ON FUNCTION " + ", ".join(f"{RLS}.{signature}" for signature in RLS_NEW) + " TO {role}",
)

# 0002's identity-table grants, restored by the downgrade.
RUNTIME_GRANTS_0003 = (
    "REVOKE ALL ON users FROM {role}",
    "GRANT SELECT, INSERT ON users TO {role}",
    "GRANT UPDATE (display_name, password_hash, role, status, email_verified_at, failed_login_count, "
    "locked_until, password_changed_at, updated_at, last_login_at) ON users TO {role}",
    "GRANT SELECT, INSERT, DELETE ON user_sessions TO {role}",
    "GRANT UPDATE (last_seen_at, revoked_at, revoked_reason) ON user_sessions TO {role}",
    "GRANT SELECT, INSERT, DELETE ON account_tokens TO {role}",
    "GRANT UPDATE (consumed_at) ON account_tokens TO {role}",
    "GRANT SELECT, INSERT ON system_settings TO {role}",
    "GRANT UPDATE (value, updated_at, updated_by) ON system_settings TO {role}",
)


def runtime_role() -> str:
    """The role to grant to. An empty DB_RUNTIME_ROLE (as copied from .env.example) means unset."""
    role = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
    if not ROLE_NAME_PATTERN.fullmatch(role):
        raise RuntimeError("DB_RUNTIME_ROLE must be a plain lower-case PostgreSQL role name.")
    return role


def _for_runtime_role(statements: Sequence[str]) -> None:
    role = runtime_role()
    body = "\n".join(f"    {sql.format(role=role)};" for sql in statements)
    op.execute(
        "DO $grants$\nBEGIN\n"
        f"  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"{body}\n"
        "  END IF;\nEND\n$grants$;"
    )


def _owned_by_table_owner() -> str:
    """Every new object belongs to whoever owns ``users`` -- never to a superuser running the migration."""
    functions = (
        [f"{KEYS}.{signature}" for signature in KEY_FUNCTIONS]
        + [f"{RLS}.{signature}" for signature in RLS_NEW]
        + [f"{AUTH}.{signature}" for signature in AUTH_API + AUTH_INTERNAL]
    )
    statements = [
        f"  EXECUTE format('ALTER SCHEMA {KEYS} OWNER TO %I', owner_role);",
        f"  EXECUTE format('ALTER SCHEMA {AUTH} OWNER TO %I', owner_role);",
        f"  EXECUTE format('ALTER TABLE {KEYS}.identity_keys OWNER TO %I', owner_role);",
    ] + [f"  EXECUTE format('ALTER FUNCTION {name} OWNER TO %I', owner_role);" for name in functions]
    return (
        "DO $owner$\nDECLARE\n"
        "  owner_role text := (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.users'::regclass);\n"
        "BEGIN\n" + "\n".join(statements) + "\nEND\n$owner$;"
    )


def _load_0003():
    path = Path(__file__).with_name("0003_row_level_security.py")
    spec = importlib.util.spec_from_file_location("phishguard_migration_0003", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def upgrade() -> None:
    for schema in (KEYS, AUTH):
        op.execute(f"CREATE SCHEMA {schema}")
        op.execute(f"REVOKE ALL ON SCHEMA {schema} FROM PUBLIC")
    op.execute(f"COMMENT ON SCHEMA {KEYS} IS 'PhishGuard identity keys (migration 0004). Schema owner only.'")
    op.execute(f"COMMENT ON SCHEMA {AUTH} IS 'PhishGuard account functions (migration 0004).'")
    # Deny by default: functions this role creates from now on are not executable by PUBLIC.
    op.execute("ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC")

    for statement in KEY_OBJECTS + RLS_FUNCTIONS + AUTH_FUNCTIONS:
        op.execute(statement)
    op.execute(f"REVOKE ALL ON TABLE {KEYS}.identity_keys FROM PUBLIC")
    for name in [f"{KEYS}.{s}" for s in KEY_FUNCTIONS] + [f"{RLS}.{s}" for s in RLS_NEW] + \
            [f"{AUTH}.{s}" for s in AUTH_API + AUTH_INTERNAL]:
        op.execute(f"REVOKE ALL ON FUNCTION {name} FROM PUBLIC")
    for statement in REPLACED_FUNCTIONS:
        op.execute(statement)
    op.execute(_owned_by_table_owner())

    _for_runtime_role(RUNTIME_GRANTS)


def downgrade() -> None:
    if not context_is_offline():
        installed = op.get_bind().execute(sa.text(f"SELECT count(*) FROM {KEYS}.identity_keys")).scalar()
        if installed and os.environ.get("ALLOW_DESTRUCTIVE_DOWNGRADE") != "1":
            raise RuntimeError(
                f"Refusing to downgrade: {installed} identity key(s) are installed. The downgrade gives the "
                "runtime role direct write access to accounts and sessions again and deletes the stored key "
                "pads. Set ALLOW_DESTRUCTIVE_DOWNGRADE=1 to proceed deliberately."
            )

    # Put the 0003 definitions back first, so nothing refers to the objects dropped below.
    for statement in _load_0003().FUNCTIONS:
        if any(f"CREATE FUNCTION {RLS}.{name}()" in statement
               for name in ("context_access", "verified_user", "verified_role")):
            op.execute(statement.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))

    for signature in AUTH_API + AUTH_INTERNAL:
        op.execute(f"DROP FUNCTION {AUTH}.{signature}")
    for signature in RLS_NEW:
        op.execute(f"DROP FUNCTION {RLS}.{signature}")
    for signature in reversed(KEY_FUNCTIONS):
        op.execute(f"DROP FUNCTION {KEYS}.{signature}")
    op.execute(f"DROP TABLE {KEYS}.identity_keys")
    # RESTRICT: anything someone else put in these schemas stops the downgrade instead of vanishing.
    op.execute(f"DROP SCHEMA {AUTH} RESTRICT")
    op.execute(f"DROP SCHEMA {KEYS} RESTRICT")
    op.execute("ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC")

    _for_runtime_role(RUNTIME_GRANTS_0003)
