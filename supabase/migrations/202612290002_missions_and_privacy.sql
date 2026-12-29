-- Stage 3 / Migration 0002: Missions, private mission details, mission documents, public view, and indexes.
-- Note: No real payments are stored; budget fields are strictly informational.
-- Scope note: Reviews (avaliações), XP, chat, and notifications are deferred to Stages 8 and 9.

BEGIN;

CREATE TABLE public.missions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id uuid NOT NULL REFERENCES public.company_profiles(profile_id) ON DELETE RESTRICT,
  title text NOT NULL CHECK (char_length(trim(title)) BETWEEN 4 AND 160),
  description text NOT NULL CHECK (char_length(trim(description)) BETWEEN 10 AND 5000),
  category text NOT NULL CHECK (char_length(trim(category)) BETWEEN 2 AND 80),
  required_skills text[] NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(required_skills) <= 30),
  work_mode public.work_mode NOT NULL DEFAULT 'remote',
  city text CHECK (city IS NULL OR char_length(city) <= 100),
  state text CHECK (state IS NULL OR char_length(state) <= 50),
  neighborhood text CHECK (neighborhood IS NULL OR char_length(neighborhood) <= 100),
  budget_cents integer CHECK (budget_cents IS NULL OR budget_cents >= 0),
  currency text NOT NULL DEFAULT 'BRL' CHECK (currency ~ '^[A-Z]{3}$'),
  total_slots integer NOT NULL CHECK (total_slots >= 1 AND total_slots <= 100),
  filled_slots integer NOT NULL DEFAULT 0 CHECK (filled_slots >= 0 AND filled_slots <= total_slots),
  deadline_at timestamptz,
  status public.mission_status NOT NULL DEFAULT 'draft',
  published_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (id, company_id)
);

-- Strictly private 1:1 details (never visible to anon or non-contracted freelancers).
CREATE TABLE public.mission_private_details (
  mission_id uuid PRIMARY KEY REFERENCES public.missions(id) ON DELETE CASCADE,
  exact_address text CHECK (exact_address IS NULL OR char_length(exact_address) <= 400),
  contact_name text CHECK (contact_name IS NULL OR char_length(contact_name) <= 120),
  contact_email text CHECK (contact_email IS NULL OR char_length(contact_email) <= 254),
  contact_phone text CHECK (contact_phone IS NULL OR char_length(contact_phone) <= 40),
  access_notes text CHECK (access_notes IS NULL OR char_length(access_notes) <= 2000),
  internal_briefing text CHECK (internal_briefing IS NULL OR char_length(internal_briefing) <= 5000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.mission_documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  mission_id uuid NOT NULL REFERENCES public.missions(id) ON DELETE CASCADE,
  uploaded_by uuid NOT NULL REFERENCES public.company_profiles(profile_id) ON DELETE RESTRICT,
  storage_path text NOT NULL UNIQUE CHECK (char_length(trim(storage_path)) BETWEEN 5 AND 500),
  file_name text NOT NULL CHECK (char_length(trim(file_name)) BETWEEN 1 AND 255),
  mime_type text NOT NULL CHECK (char_length(trim(mime_type)) BETWEEN 3 AND 127),
  size_bytes bigint NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 15728640),
  visibility public.document_visibility NOT NULL DEFAULT 'contracted_only',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Guards on protected columns (INSERT and UPDATE)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.guard_mission_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_allow_rpc boolean := coalesce(current_setting('app.allow_mission_rpc', true), '') = '1';
  v_role public.account_type;
  v_has_hired boolean := false;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF auth.uid() IS NOT NULL THEN
      SELECT p.account_type INTO v_role
      FROM public.profiles p
      WHERE p.id = auth.uid();

      IF v_role IS DISTINCT FROM 'company'::public.account_type THEN
        RAISE EXCEPTION 'only_company_can_create_mission' USING ERRCODE = '42501';
      END IF;

      IF NEW.company_id IS DISTINCT FROM auth.uid() THEN
        RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
      END IF;
    END IF;

    IF NOT v_allow_rpc THEN
      IF NEW.status IS DISTINCT FROM 'draft'::public.mission_status THEN
        RAISE EXCEPTION 'mission_must_start_as_draft' USING ERRCODE = '42501';
      END IF;
      IF NEW.filled_slots IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'filled_slots_protected' USING ERRCODE = '42501';
      END IF;
      IF NEW.published_at IS NOT NULL OR NEW.completed_at IS NOT NULL THEN
        RAISE EXCEPTION 'mission_timestamps_protected' USING ERRCODE = '42501';
      END IF;
    END IF;

    NEW.title := trim(NEW.title);
    NEW.description := trim(NEW.description);
    NEW.category := trim(NEW.category);
    RETURN NEW;
  END IF;

  -- UPDATE guards
  IF NEW.id IS DISTINCT FROM OLD.id THEN
    RAISE EXCEPTION 'mission_id_immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.company_id IS DISTINCT FROM OLD.company_id THEN
    RAISE EXCEPTION 'company_id_immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
  END IF;

  NEW.title := trim(NEW.title);
  NEW.description := trim(NEW.description);
  NEW.category := trim(NEW.category);

  IF NOT v_allow_rpc THEN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
      RAISE EXCEPTION 'mission_status_protected_use_rpc' USING ERRCODE = '42501';
    END IF;
    IF NEW.filled_slots IS DISTINCT FROM OLD.filled_slots THEN
      RAISE EXCEPTION 'filled_slots_protected_use_rpc' USING ERRCODE = '42501';
    END IF;
    IF NEW.published_at IS DISTINCT FROM OLD.published_at THEN
      RAISE EXCEPTION 'published_at_protected' USING ERRCODE = '42501';
    END IF;
    IF NEW.completed_at IS DISTINCT FROM OLD.completed_at THEN
      RAISE EXCEPTION 'completed_at_protected' USING ERRCODE = '42501';
    END IF;
    IF OLD.status IN ('completed'::public.mission_status, 'cancelled'::public.mission_status) THEN
      RAISE EXCEPTION 'closed_mission_cannot_be_edited' USING ERRCODE = '22023';
    END IF;
    IF NEW.total_slots IS DISTINCT FROM OLD.total_slots
       AND OLD.status IS DISTINCT FROM 'draft'::public.mission_status THEN
      RAISE EXCEPTION 'total_slots_only_editable_in_draft' USING ERRCODE = '22023';
    END IF;
    IF NEW.total_slots < OLD.filled_slots THEN
      RAISE EXCEPTION 'total_slots_below_filled_slots' USING ERRCODE = '22023';
    END IF;

    IF OLD.filled_slots > 0 THEN
      v_has_hired := true;
    ELSIF to_regclass('public.mission_contracts') IS NOT NULL THEN
      EXECUTE 'SELECT EXISTS (SELECT 1 FROM public.mission_contracts WHERE mission_id = $1)'
        INTO v_has_hired
        USING OLD.id;
    END IF;

    IF v_has_hired AND (
      NEW.title IS DISTINCT FROM OLD.title
      OR NEW.description IS DISTINCT FROM OLD.description
      OR NEW.budget_cents IS DISTINCT FROM OLD.budget_cents
      OR NEW.currency IS DISTINCT FROM OLD.currency
      OR NEW.city IS DISTINCT FROM OLD.city
      OR NEW.state IS DISTINCT FROM OLD.state
      OR NEW.neighborhood IS DISTINCT FROM OLD.neighborhood
      OR NEW.work_mode IS DISTINCT FROM OLD.work_mode
      OR NEW.deadline_at IS DISTINCT FROM OLD.deadline_at
    ) THEN
      RAISE EXCEPTION 'mission_terms_locked_after_first_hire' USING ERRCODE = '22023';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_mission_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_mission_private_details_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.mission_id IS DISTINCT FROM OLD.mission_id THEN
      RAISE EXCEPTION 'mission_id_immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'created_at_immutable' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_mission_private_details_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_mission_documents_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_owner uuid;
BEGIN
  SELECT m.company_id INTO v_owner
  FROM public.missions m
  WHERE m.id = NEW.mission_id;

  IF v_owner IS NULL THEN
    RAISE EXCEPTION 'mission_not_found' USING ERRCODE = '23503';
  END IF;

  IF NEW.uploaded_by IS DISTINCT FROM v_owner THEN
    RAISE EXCEPTION 'forbidden_document_uploader' USING ERRCODE = '42501';
  END IF;

  IF auth.uid() IS NOT NULL AND auth.uid() IS DISTINCT FROM v_owner THEN
    RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.mission_id IS DISTINCT FROM OLD.mission_id
       OR NEW.uploaded_by IS DISTINCT FROM OLD.uploaded_by
       OR NEW.storage_path IS DISTINCT FROM OLD.storage_path
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'document_identity_immutable' USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_mission_documents_write() FROM PUBLIC, anon, authenticated;

CREATE TRIGGER trg_missions_guard
  BEFORE INSERT OR UPDATE ON public.missions
  FOR EACH ROW EXECUTE FUNCTION public.guard_mission_write();

CREATE TRIGGER trg_missions_updated_at
  BEFORE UPDATE ON public.missions
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_mission_private_details_guard
  BEFORE INSERT OR UPDATE ON public.mission_private_details
  FOR EACH ROW EXECUTE FUNCTION public.guard_mission_private_details_write();

CREATE TRIGGER trg_mission_private_details_updated_at
  BEFORE UPDATE ON public.mission_private_details
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_mission_documents_guard
  BEFORE INSERT OR UPDATE ON public.mission_documents
  FOR EACH ROW EXECUTE FUNCTION public.guard_mission_documents_write();

-- ---------------------------------------------------------------------------
-- Public-safe view for anonymous and authenticated browsing of open missions.
-- Exposes NO contacts, NO documents, and NO exact address.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW public.public_open_missions
WITH (security_invoker = true) AS
SELECT
  m.id,
  m.company_id,
  cp.trade_name AS company_trade_name,
  cp.sector AS company_sector,
  cp.verified AS company_verified,
  m.title,
  m.description,
  m.category,
  m.required_skills,
  m.work_mode,
  m.city,
  m.state,
  m.neighborhood,
  m.budget_cents,
  m.currency,
  m.total_slots,
  m.filled_slots,
  (m.total_slots - m.filled_slots) AS available_slots,
  m.deadline_at,
  m.published_at
FROM public.missions m
JOIN public.company_profiles cp ON cp.profile_id = m.company_id
WHERE m.status = 'open'::public.mission_status
  AND (m.deadline_at IS NULL OR m.deadline_at > now());

-- ---------------------------------------------------------------------------
-- Indexes
-- ---------------------------------------------------------------------------
CREATE INDEX idx_missions_open_published
  ON public.missions (status, published_at DESC);

CREATE INDEX idx_missions_company_status
  ON public.missions (company_id, status);

CREATE INDEX idx_mission_documents_mission_visibility
  ON public.mission_documents (mission_id, visibility);

COMMIT;
