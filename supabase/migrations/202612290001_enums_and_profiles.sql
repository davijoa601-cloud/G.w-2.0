-- Stage 3 / Migration 0001: Enums, profiles, role-specific tables, private contacts, and integrity triggers.
-- Scope note: Reviews (avaliações), XP, chat, and notifications are intentionally deferred to Stages 8 and 9.
-- Do not execute against production without a backup/snapshot.

BEGIN;

-- ---------------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'account_type' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.account_type AS ENUM ('freelancer', 'company');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'work_mode' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.work_mode AS ENUM ('remote', 'hybrid', 'onsite');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'mission_status' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.mission_status AS ENUM ('draft', 'open', 'in_progress', 'completed', 'cancelled');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'application_status' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.application_status AS ENUM ('pending', 'withdrawn', 'accepted', 'rejected');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'contract_status' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.contract_status AS ENUM (
      'active',
      'delivered',
      'revision_requested',
      'completed',
      'disputed',
      'cancelled'
    );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'contract_event_type' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.contract_event_type AS ENUM (
      'created',
      'delivered',
      'revision_requested',
      'company_confirmed',
      'freelancer_confirmed',
      'disputed',
      'dispute_resolved',
      'cancelled'
    );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'document_visibility' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.document_visibility AS ENUM ('company_only', 'contracted_only');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'contract_actor_role' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.contract_actor_role AS ENUM ('freelancer', 'company', 'admin');
  END IF;
END $$;

-- ---------------------------------------------------------------------------
-- Shared trigger helpers
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.set_updated_at() FROM PUBLIC, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Tables: profiles, freelancer_profiles, company_profiles, user_contacts
-- ---------------------------------------------------------------------------
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  account_type public.account_type NOT NULL,
  display_name text NOT NULL CHECK (char_length(trim(display_name)) BETWEEN 2 AND 120),
  avatar_path text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.freelancer_profiles (
  profile_id uuid PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
  headline text CHECK (headline IS NULL OR char_length(headline) <= 160),
  bio text CHECK (bio IS NULL OR char_length(bio) <= 2000),
  skills text[] NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(skills) <= 30),
  portfolio_url text CHECK (portfolio_url IS NULL OR portfolio_url ~* '^https?://'),
  city text CHECK (city IS NULL OR char_length(city) <= 100),
  state text CHECK (state IS NULL OR char_length(state) <= 50),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.company_profiles (
  profile_id uuid PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
  trade_name text NOT NULL CHECK (char_length(trim(trade_name)) BETWEEN 2 AND 120),
  sector text CHECK (sector IS NULL OR char_length(sector) <= 100),
  description text CHECK (description IS NULL OR char_length(description) <= 2000),
  website_url text CHECK (website_url IS NULL OR website_url ~* '^https?://'),
  city text CHECK (city IS NULL OR char_length(city) <= 100),
  state text CHECK (state IS NULL OR char_length(state) <= 50),
  verified boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Strictly private table: never exposed to anon or other users.
CREATE TABLE public.user_contacts (
  profile_id uuid PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
  contact_email text CHECK (contact_email IS NULL OR char_length(contact_email) <= 254),
  contact_phone text CHECK (contact_phone IS NULL OR char_length(contact_phone) <= 40),
  legal_name text CHECK (legal_name IS NULL OR char_length(legal_name) <= 200),
  exact_address text CHECK (exact_address IS NULL OR char_length(exact_address) <= 400),
  tax_id text CHECK (tax_id IS NULL OR char_length(tax_id) <= 40),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Integrity triggers (immutability + role matching + protected columns)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.guard_profile_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id THEN
      RAISE EXCEPTION 'profile_id_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.account_type IS DISTINCT FROM OLD.account_type THEN
      RAISE EXCEPTION 'account_type_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.display_name := trim(NEW.display_name);
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_profile_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_freelancer_profile_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_type public.account_type;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.profile_id IS DISTINCT FROM OLD.profile_id THEN
      RAISE EXCEPTION 'profile_id_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' AND auth.uid() IS NOT NULL AND NEW.profile_id IS DISTINCT FROM auth.uid() THEN
    RAISE EXCEPTION 'forbidden_profile_owner' USING ERRCODE = '42501';
  END IF;

  SELECT p.account_type INTO v_type
  FROM public.profiles p
  WHERE p.id = NEW.profile_id;

  IF v_type IS DISTINCT FROM 'freelancer'::public.account_type THEN
    RAISE EXCEPTION 'account_type_mismatch_expected_freelancer' USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_freelancer_profile_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_company_profile_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_type public.account_type;
  v_allow_verify boolean := coalesce(current_setting('app.allow_admin_verify', true), '') = '1'
    OR coalesce(auth.role(), '') = 'service_role';
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF auth.uid() IS NOT NULL AND NEW.profile_id IS DISTINCT FROM auth.uid() THEN
      RAISE EXCEPTION 'forbidden_profile_owner' USING ERRCODE = '42501';
    END IF;
    IF NEW.verified IS TRUE AND NOT v_allow_verify THEN
      RAISE EXCEPTION 'verified_flag_protected' USING ERRCODE = '42501';
    END IF;
    NEW.verified := CASE WHEN v_allow_verify THEN NEW.verified ELSE false END;
  ELSE
    IF NEW.profile_id IS DISTINCT FROM OLD.profile_id THEN
      RAISE EXCEPTION 'profile_id_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.verified IS DISTINCT FROM OLD.verified AND NOT v_allow_verify THEN
      RAISE EXCEPTION 'verified_flag_protected' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT p.account_type INTO v_type
  FROM public.profiles p
  WHERE p.id = NEW.profile_id;

  IF v_type IS DISTINCT FROM 'company'::public.account_type THEN
    RAISE EXCEPTION 'account_type_mismatch_expected_company' USING ERRCODE = '42501';
  END IF;

  NEW.trade_name := trim(NEW.trade_name);
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_company_profile_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_user_contacts_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' AND auth.uid() IS NOT NULL AND NEW.profile_id IS DISTINCT FROM auth.uid() THEN
    RAISE EXCEPTION 'forbidden_contact_owner' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NEW.profile_id IS DISTINCT FROM OLD.profile_id THEN
      RAISE EXCEPTION 'profile_id_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_user_contacts_write() FROM PUBLIC, anon, authenticated;

CREATE TRIGGER trg_profiles_guard
  BEFORE INSERT OR UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.guard_profile_write();

CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_freelancer_profiles_guard
  BEFORE INSERT OR UPDATE ON public.freelancer_profiles
  FOR EACH ROW EXECUTE FUNCTION public.guard_freelancer_profile_write();

CREATE TRIGGER trg_freelancer_profiles_updated_at
  BEFORE UPDATE ON public.freelancer_profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_company_profiles_guard
  BEFORE INSERT OR UPDATE ON public.company_profiles
  FOR EACH ROW EXECUTE FUNCTION public.guard_company_profile_write();

CREATE TRIGGER trg_company_profiles_updated_at
  BEFORE UPDATE ON public.company_profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_user_contacts_guard
  BEFORE INSERT OR UPDATE ON public.user_contacts
  FOR EACH ROW EXECUTE FUNCTION public.guard_user_contacts_write();

CREATE TRIGGER trg_user_contacts_updated_at
  BEFORE UPDATE ON public.user_contacts
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ---------------------------------------------------------------------------
-- Auth signup trigger: strictly allows only 'freelancer' or 'company'
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_raw_role text;
  v_role public.account_type;
  v_display_name text;
  v_trade_name text;
BEGIN
  v_raw_role := lower(trim(coalesce(NEW.raw_user_meta_data ->> 'account_type', '')));
  IF v_raw_role NOT IN ('freelancer', 'company') THEN
    RAISE EXCEPTION 'invalid_account_type' USING ERRCODE = '22023';
  END IF;

  v_role := v_raw_role::public.account_type;
  v_display_name := coalesce(
    NULLIF(trim(NEW.raw_user_meta_data ->> 'display_name'), ''),
    NULLIF(trim(NEW.raw_user_meta_data ->> 'full_name'), ''),
    NULLIF(split_part(coalesce(NEW.email, ''), '@', 1), ''),
    'Usuario'
  );
  v_display_name := left(v_display_name, 120);

  INSERT INTO public.profiles (id, account_type, display_name)
  VALUES (NEW.id, v_role, v_display_name);

  IF v_role = 'freelancer'::public.account_type THEN
    INSERT INTO public.freelancer_profiles (profile_id)
    VALUES (NEW.id);
  ELSE
    v_trade_name := coalesce(
      NULLIF(trim(NEW.raw_user_meta_data ->> 'trade_name'), ''),
      v_display_name
    );
    INSERT INTO public.company_profiles (profile_id, trade_name, verified)
    VALUES (NEW.id, left(v_trade_name, 120), false);
  END IF;

  INSERT INTO public.user_contacts (profile_id, contact_email)
  VALUES (NEW.id, NEW.email);

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

COMMIT;
