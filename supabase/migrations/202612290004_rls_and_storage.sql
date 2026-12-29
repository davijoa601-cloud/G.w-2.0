-- Stage 3 / Migration 0004: Row Level Security, column-level GRANTs, and DB-validated Storage buckets/policies.
-- Note: Reviews (avaliações), XP, chat, and notifications are deferred to Stages 8 and 9.

BEGIN;

-- ---------------------------------------------------------------------------
-- Helper predicates for RLS (SECURITY DEFINER to avoid policy recursion)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.try_cast_uuid(p_text text)
RETURNS uuid
LANGUAGE plpgsql
IMMUTABLE
SET search_path = public, pg_temp
AS $$
BEGIN
  IF p_text IS NULL OR p_text !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN NULL;
  END IF;
  RETURN p_text::uuid;
END;
$$;

REVOKE ALL ON FUNCTION public.try_cast_uuid(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.try_cast_uuid(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.company_can_view_freelancer_profile(p_freelancer_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
BEGIN
  IF v_uid IS NULL OR p_freelancer_id IS NULL THEN
    RETURN false;
  END IF;

  SELECT p.account_type INTO v_role
  FROM public.profiles p
  WHERE p.id = v_uid;

  IF v_role IS DISTINCT FROM 'company'::public.account_type THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.mission_applications ma
    JOIN public.missions m ON m.id = ma.mission_id
    WHERE m.company_id = v_uid
      AND ma.freelancer_id = p_freelancer_id
  )
  OR EXISTS (
    SELECT 1
    FROM public.mission_contracts mc
    WHERE mc.company_id = v_uid
      AND mc.freelancer_id = p_freelancer_id
  );
END;
$$;

REVOKE ALL ON FUNCTION public.company_can_view_freelancer_profile(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.company_can_view_freelancer_profile(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.freelancer_has_active_contract(p_mission_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL OR p_mission_id IS NULL THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.mission_contracts mc
    WHERE mc.mission_id = p_mission_id
      AND mc.freelancer_id = v_uid
      AND mc.status <> 'cancelled'::public.contract_status
  );
END;
$$;

REVOKE ALL ON FUNCTION public.freelancer_has_active_contract(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.freelancer_has_active_contract(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.is_mission_owner(p_mission_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL OR p_mission_id IS NULL THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.missions m
    WHERE m.id = p_mission_id
      AND m.company_id = v_uid
  );
END;
$$;

REVOKE ALL ON FUNCTION public.is_mission_owner(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_mission_owner(uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- Storage DB-backed ownership helpers (validates DB rows, not just path text)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.can_manage_mission_doc_object(p_object_name text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
  v_parts text[];
  v_path_company uuid;
  v_path_mission uuid;
BEGIN
  IF v_uid IS NULL OR p_object_name IS NULL THEN
    RETURN false;
  END IF;

  SELECT p.account_type INTO v_role FROM public.profiles p WHERE p.id = v_uid;
  IF v_role IS DISTINCT FROM 'company'::public.account_type THEN
    RETURN false;
  END IF;

  v_parts := storage.foldername(p_object_name);
  IF coalesce(array_length(v_parts, 1), 0) < 2 THEN
    RETURN false;
  END IF;

  v_path_company := public.try_cast_uuid(v_parts[1]);
  v_path_mission := public.try_cast_uuid(v_parts[2]);

  IF v_path_company IS NULL OR v_path_mission IS NULL OR v_path_company IS DISTINCT FROM v_uid THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.missions m
    WHERE m.id = v_path_mission
      AND m.company_id = v_uid
  );
END;
$$;

REVOKE ALL ON FUNCTION public.can_manage_mission_doc_object(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.can_manage_mission_doc_object(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.can_read_mission_doc_object(p_object_name text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_parts text[];
  v_path_company uuid;
  v_path_mission uuid;
BEGIN
  IF v_uid IS NULL OR p_object_name IS NULL THEN
    RETURN false;
  END IF;

  v_parts := storage.foldername(p_object_name);
  IF coalesce(array_length(v_parts, 1), 0) < 2 THEN
    RETURN false;
  END IF;

  v_path_company := public.try_cast_uuid(v_parts[1]);
  v_path_mission := public.try_cast_uuid(v_parts[2]);

  IF v_path_company IS NULL OR v_path_mission IS NULL THEN
    RETURN false;
  END IF;

  -- Owning company may read any document in its mission.
  IF v_path_company = v_uid AND EXISTS (
    SELECT 1 FROM public.missions m
    WHERE m.id = v_path_mission AND m.company_id = v_uid
  ) THEN
    RETURN true;
  END IF;

  -- Contracted freelancer may read ONLY documents explicitly marked 'contracted_only'.
  RETURN EXISTS (
    SELECT 1
    FROM public.mission_contracts mc
    JOIN public.mission_documents md ON md.mission_id = mc.mission_id
    WHERE mc.mission_id = v_path_mission
      AND mc.company_id = v_path_company
      AND mc.freelancer_id = v_uid
      AND mc.status <> 'cancelled'::public.contract_status
      AND md.storage_path = p_object_name
      AND md.visibility = 'contracted_only'::public.document_visibility
  );
END;
$$;

REVOKE ALL ON FUNCTION public.can_read_mission_doc_object(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.can_read_mission_doc_object(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.can_upload_deliverable_object(p_object_name text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
  v_parts text[];
  v_path_mission uuid;
  v_path_contract uuid;
  v_path_freelancer uuid;
BEGIN
  IF v_uid IS NULL OR p_object_name IS NULL THEN
    RETURN false;
  END IF;

  SELECT p.account_type INTO v_role FROM public.profiles p WHERE p.id = v_uid;
  IF v_role IS DISTINCT FROM 'freelancer'::public.account_type THEN
    RETURN false;
  END IF;

  v_parts := storage.foldername(p_object_name);
  IF coalesce(array_length(v_parts, 1), 0) < 3 THEN
    RETURN false;
  END IF;

  v_path_mission := public.try_cast_uuid(v_parts[1]);
  v_path_contract := public.try_cast_uuid(v_parts[2]);
  v_path_freelancer := public.try_cast_uuid(v_parts[3]);

  IF v_path_mission IS NULL OR v_path_contract IS NULL OR v_path_freelancer IS NULL
     OR v_path_freelancer IS DISTINCT FROM v_uid THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.mission_contracts mc
    WHERE mc.id = v_path_contract
      AND mc.mission_id = v_path_mission
      AND mc.freelancer_id = v_uid
      AND mc.status IN ('active'::public.contract_status, 'revision_requested'::public.contract_status)
  );
END;
$$;

REVOKE ALL ON FUNCTION public.can_upload_deliverable_object(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.can_upload_deliverable_object(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.can_read_deliverable_object(p_object_name text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_parts text[];
  v_path_mission uuid;
  v_path_contract uuid;
  v_path_freelancer uuid;
BEGIN
  IF v_uid IS NULL OR p_object_name IS NULL THEN
    RETURN false;
  END IF;

  v_parts := storage.foldername(p_object_name);
  IF coalesce(array_length(v_parts, 1), 0) < 3 THEN
    RETURN false;
  END IF;

  v_path_mission := public.try_cast_uuid(v_parts[1]);
  v_path_contract := public.try_cast_uuid(v_parts[2]);
  v_path_freelancer := public.try_cast_uuid(v_parts[3]);

  IF v_path_mission IS NULL OR v_path_contract IS NULL OR v_path_freelancer IS NULL THEN
    RETURN false;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM public.mission_contracts mc
    WHERE mc.id = v_path_contract
      AND mc.mission_id = v_path_mission
      AND mc.freelancer_id = v_path_freelancer
      AND (mc.freelancer_id = v_uid OR mc.company_id = v_uid)
  );
END;
$$;

REVOKE ALL ON FUNCTION public.can_read_deliverable_object(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.can_read_deliverable_object(text) TO authenticated;

-- ---------------------------------------------------------------------------
-- Enable RLS on all public tables
-- ---------------------------------------------------------------------------
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.freelancer_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.missions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_private_details ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_deliverables ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.contract_events ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- Reset default privileges and apply strict column-level GRANTs
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
  public.profiles,
  public.freelancer_profiles,
  public.company_profiles,
  public.user_contacts,
  public.missions,
  public.mission_private_details,
  public.mission_documents,
  public.mission_applications,
  public.mission_contracts,
  public.mission_deliverables,
  public.contract_events
FROM PUBLIC, anon, authenticated;

-- profiles (no direct INSERT/DELETE; account_type and id are non-updatable)
GRANT SELECT (id, account_type, display_name, avatar_path, created_at, updated_at)
  ON public.profiles TO authenticated;
GRANT UPDATE (display_name, avatar_path)
  ON public.profiles TO authenticated;

-- freelancer_profiles
GRANT SELECT (profile_id, headline, bio, skills, portfolio_url, city, state, created_at, updated_at)
  ON public.freelancer_profiles TO authenticated;
GRANT INSERT (profile_id, headline, bio, skills, portfolio_url, city, state)
  ON public.freelancer_profiles TO authenticated;
GRANT UPDATE (headline, bio, skills, portfolio_url, city, state)
  ON public.freelancer_profiles TO authenticated;

-- company_profiles (anon only reads public columns for open missions; verified cannot be written by clients)
GRANT SELECT (profile_id, trade_name, sector, description, website_url, city, state, verified)
  ON public.company_profiles TO anon;
GRANT SELECT (profile_id, trade_name, sector, description, website_url, city, state, verified, created_at, updated_at)
  ON public.company_profiles TO authenticated;
GRANT INSERT (profile_id, trade_name, sector, description, website_url, city, state)
  ON public.company_profiles TO authenticated;
GRANT UPDATE (trade_name, sector, description, website_url, city, state)
  ON public.company_profiles TO authenticated;

-- user_contacts (strictly authenticated owner only)
GRANT SELECT (profile_id, contact_email, contact_phone, legal_name, exact_address, tax_id, created_at, updated_at)
  ON public.user_contacts TO authenticated;
GRANT INSERT (profile_id, contact_email, contact_phone, legal_name, exact_address, tax_id)
  ON public.user_contacts TO authenticated;
GRANT UPDATE (contact_email, contact_phone, legal_name, exact_address, tax_id)
  ON public.user_contacts TO authenticated;

-- missions (status, filled_slots, published_at, completed_at, company_id excluded from INSERT/UPDATE grants)
GRANT SELECT (
  id, company_id, title, description, category, required_skills, work_mode,
  city, state, neighborhood, budget_cents, currency, total_slots, filled_slots,
  deadline_at, status, published_at
) ON public.missions TO anon;

GRANT SELECT (
  id, company_id, title, description, category, required_skills, work_mode,
  city, state, neighborhood, budget_cents, currency, total_slots, filled_slots,
  deadline_at, status, published_at, completed_at, created_at, updated_at
) ON public.missions TO authenticated;

GRANT INSERT (
  company_id, title, description, category, required_skills, work_mode,
  city, state, neighborhood, budget_cents, currency, total_slots, deadline_at
) ON public.missions TO authenticated;

GRANT UPDATE (
  title, description, category, required_skills, work_mode,
  city, state, neighborhood, budget_cents, currency, total_slots, deadline_at
) ON public.missions TO authenticated;

GRANT DELETE ON public.missions TO authenticated;

-- public view
REVOKE ALL ON public.public_open_missions FROM PUBLIC;
GRANT SELECT ON public.public_open_missions TO anon, authenticated;

-- mission_private_details (never exposed to anon)
GRANT SELECT (mission_id, exact_address, contact_name, contact_email, contact_phone, access_notes, internal_briefing, created_at, updated_at)
  ON public.mission_private_details TO authenticated;
GRANT INSERT (mission_id, exact_address, contact_name, contact_email, contact_phone, access_notes, internal_briefing)
  ON public.mission_private_details TO authenticated;
GRANT UPDATE (exact_address, contact_name, contact_email, contact_phone, access_notes, internal_briefing)
  ON public.mission_private_details TO authenticated;
GRANT DELETE ON public.mission_private_details TO authenticated;

-- mission_documents (never exposed to anon)
GRANT SELECT (id, mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, visibility, created_at)
  ON public.mission_documents TO authenticated;
GRANT INSERT (mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, visibility)
  ON public.mission_documents TO authenticated;
GRANT UPDATE (visibility)
  ON public.mission_documents TO authenticated;
GRANT DELETE ON public.mission_documents TO authenticated;

-- mission_applications (status excluded from INSERT; company accept/reject only via RPC)
GRANT SELECT (id, mission_id, freelancer_id, cover_letter, status, created_at, updated_at)
  ON public.mission_applications TO authenticated;
GRANT INSERT (mission_id, freelancer_id, cover_letter)
  ON public.mission_applications TO authenticated;
GRANT UPDATE (cover_letter, status)
  ON public.mission_applications TO authenticated;

-- mission_contracts (read-only for participants; mutations ONLY via RPC)
GRANT SELECT ON public.mission_contracts TO authenticated;

-- mission_deliverables (append by contracted freelancer while active/revision_requested)
GRANT SELECT (id, contract_id, mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, note, created_at)
  ON public.mission_deliverables TO authenticated;
GRANT INSERT (contract_id, mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, note)
  ON public.mission_deliverables TO authenticated;

-- contract_events (strictly read-only append trail for participants; written ONLY via RPC)
GRANT SELECT ON public.contract_events TO authenticated;

-- ---------------------------------------------------------------------------
-- RLS Policies
-- ---------------------------------------------------------------------------

-- profiles: owner reads/updates own; company reads name & avatar of applicants/contracted freelancers
CREATE POLICY profiles_select_self_or_company_candidate
  ON public.profiles FOR SELECT
  TO authenticated
  USING (
    id = (select auth.uid())
    OR public.company_can_view_freelancer_profile(id)
  );

CREATE POLICY profiles_update_self
  ON public.profiles FOR UPDATE
  TO authenticated
  USING (id = (select auth.uid()))
  WITH CHECK (id = (select auth.uid()));

-- freelancer_profiles
CREATE POLICY freelancer_profiles_select_self_or_company
  ON public.freelancer_profiles FOR SELECT
  TO authenticated
  USING (
    profile_id = (select auth.uid())
    OR public.company_can_view_freelancer_profile(profile_id)
  );

CREATE POLICY freelancer_profiles_insert_self
  ON public.freelancer_profiles FOR INSERT
  TO authenticated
  WITH CHECK (profile_id = (select auth.uid()));

CREATE POLICY freelancer_profiles_update_self
  ON public.freelancer_profiles FOR UPDATE
  TO authenticated
  USING (profile_id = (select auth.uid()))
  WITH CHECK (profile_id = (select auth.uid()));

-- company_profiles
CREATE POLICY company_profiles_select_anon_open_mission
  ON public.company_profiles FOR SELECT
  TO anon
  USING (
    EXISTS (
      SELECT 1 FROM public.missions m
      WHERE m.company_id = company_profiles.profile_id
        AND m.status = 'open'::public.mission_status
        AND (m.deadline_at IS NULL OR m.deadline_at > now())
    )
  );

CREATE POLICY company_profiles_select_authenticated
  ON public.company_profiles FOR SELECT
  TO authenticated
  USING (
    profile_id = (select auth.uid())
    OR EXISTS (
      SELECT 1 FROM public.missions m
      WHERE m.company_id = company_profiles.profile_id
        AND m.status = 'open'::public.mission_status
        AND (m.deadline_at IS NULL OR m.deadline_at > now())
    )
    OR EXISTS (
      SELECT 1 FROM public.mission_applications ma
      JOIN public.missions m ON m.id = ma.mission_id
      WHERE m.company_id = company_profiles.profile_id
        AND ma.freelancer_id = (select auth.uid())
    )
    OR EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.company_id = company_profiles.profile_id
        AND mc.freelancer_id = (select auth.uid())
    )
  );

CREATE POLICY company_profiles_insert_self
  ON public.company_profiles FOR INSERT
  TO authenticated
  WITH CHECK (profile_id = (select auth.uid()));

CREATE POLICY company_profiles_update_self
  ON public.company_profiles FOR UPDATE
  TO authenticated
  USING (profile_id = (select auth.uid()))
  WITH CHECK (profile_id = (select auth.uid()));

-- user_contacts (strictly self)
CREATE POLICY user_contacts_select_self
  ON public.user_contacts FOR SELECT
  TO authenticated
  USING (profile_id = (select auth.uid()));

CREATE POLICY user_contacts_insert_self
  ON public.user_contacts FOR INSERT
  TO authenticated
  WITH CHECK (profile_id = (select auth.uid()));

CREATE POLICY user_contacts_update_self
  ON public.user_contacts FOR UPDATE
  TO authenticated
  USING (profile_id = (select auth.uid()))
  WITH CHECK (profile_id = (select auth.uid()));

-- missions
CREATE POLICY missions_select_anon_open
  ON public.missions FOR SELECT
  TO anon
  USING (
    status = 'open'::public.mission_status
    AND (deadline_at IS NULL OR deadline_at > now())
  );

CREATE POLICY missions_select_authenticated
  ON public.missions FOR SELECT
  TO authenticated
  USING (
    (status = 'open'::public.mission_status AND (deadline_at IS NULL OR deadline_at > now()))
    OR company_id = (select auth.uid())
    OR EXISTS (
      SELECT 1 FROM public.mission_applications ma
      WHERE ma.mission_id = missions.id
        AND ma.freelancer_id = (select auth.uid())
    )
    OR EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.mission_id = missions.id
        AND mc.freelancer_id = (select auth.uid())
    )
  );

CREATE POLICY missions_insert_company
  ON public.missions FOR INSERT
  TO authenticated
  WITH CHECK (company_id = (select auth.uid()));

CREATE POLICY missions_update_company
  ON public.missions FOR UPDATE
  TO authenticated
  USING (company_id = (select auth.uid()))
  WITH CHECK (company_id = (select auth.uid()));

CREATE POLICY missions_delete_company_draft_only
  ON public.missions FOR DELETE
  TO authenticated
  USING (
    company_id = (select auth.uid())
    AND status = 'draft'::public.mission_status
    AND NOT EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.mission_id = missions.id
    )
  );

-- mission_private_details
CREATE POLICY mission_private_select_owner_or_contracted
  ON public.mission_private_details FOR SELECT
  TO authenticated
  USING (
    public.is_mission_owner(mission_id)
    OR public.freelancer_has_active_contract(mission_id)
  );

CREATE POLICY mission_private_insert_owner
  ON public.mission_private_details FOR INSERT
  TO authenticated
  WITH CHECK (public.is_mission_owner(mission_id));

CREATE POLICY mission_private_update_owner
  ON public.mission_private_details FOR UPDATE
  TO authenticated
  USING (public.is_mission_owner(mission_id))
  WITH CHECK (public.is_mission_owner(mission_id));

CREATE POLICY mission_private_delete_owner
  ON public.mission_private_details FOR DELETE
  TO authenticated
  USING (public.is_mission_owner(mission_id));

-- mission_documents
CREATE POLICY mission_docs_select_owner_or_contracted
  ON public.mission_documents FOR SELECT
  TO authenticated
  USING (
    public.is_mission_owner(mission_id)
    OR (
      visibility = 'contracted_only'::public.document_visibility
      AND public.freelancer_has_active_contract(mission_id)
    )
  );

CREATE POLICY mission_docs_insert_owner
  ON public.mission_documents FOR INSERT
  TO authenticated
  WITH CHECK (
    uploaded_by = (select auth.uid())
    AND public.is_mission_owner(mission_id)
  );

CREATE POLICY mission_docs_update_owner
  ON public.mission_documents FOR UPDATE
  TO authenticated
  USING (public.is_mission_owner(mission_id))
  WITH CHECK (public.is_mission_owner(mission_id));

CREATE POLICY mission_docs_delete_owner
  ON public.mission_documents FOR DELETE
  TO authenticated
  USING (public.is_mission_owner(mission_id));

-- mission_applications
CREATE POLICY applications_select_participant
  ON public.mission_applications FOR SELECT
  TO authenticated
  USING (
    freelancer_id = (select auth.uid())
    OR public.is_mission_owner(mission_id)
  );

CREATE POLICY applications_insert_freelancer
  ON public.mission_applications FOR INSERT
  TO authenticated
  WITH CHECK (freelancer_id = (select auth.uid()));

CREATE POLICY applications_update_freelancer_withdraw
  ON public.mission_applications FOR UPDATE
  TO authenticated
  USING (
    freelancer_id = (select auth.uid())
    AND status = 'pending'::public.application_status
  )
  WITH CHECK (
    freelancer_id = (select auth.uid())
    AND status IN ('pending'::public.application_status, 'withdrawn'::public.application_status)
  );

-- mission_contracts (SELECT only; all writes happen via RPCs)
CREATE POLICY contracts_select_participant
  ON public.mission_contracts FOR SELECT
  TO authenticated
  USING (
    freelancer_id = (select auth.uid())
    OR company_id = (select auth.uid())
  );

-- mission_deliverables
CREATE POLICY deliverables_select_participant
  ON public.mission_deliverables FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.id = mission_deliverables.contract_id
        AND (mc.freelancer_id = (select auth.uid()) OR mc.company_id = (select auth.uid()))
    )
  );

CREATE POLICY deliverables_insert_freelancer
  ON public.mission_deliverables FOR INSERT
  TO authenticated
  WITH CHECK (
    uploaded_by = (select auth.uid())
    AND EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.id = mission_deliverables.contract_id
        AND mc.mission_id = mission_deliverables.mission_id
        AND mc.freelancer_id = (select auth.uid())
        AND mc.status IN ('active'::public.contract_status, 'revision_requested'::public.contract_status)
    )
  );

-- contract_events (SELECT only; all writes happen via RPCs)
CREATE POLICY contract_events_select_participant
  ON public.contract_events FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.mission_contracts mc
      WHERE mc.id = contract_events.contract_id
        AND (mc.freelancer_id = (select auth.uid()) OR mc.company_id = (select auth.uid()))
    )
  );

-- ---------------------------------------------------------------------------
-- Storage Buckets and DB-validated RLS policies on storage.objects
-- ---------------------------------------------------------------------------
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES
  (
    'avatars',
    'avatars',
    true,
    2097152,
    ARRAY['image/jpeg', 'image/png', 'image/webp']
  ),
  (
    'mission-documents',
    'mission-documents',
    false,
    15728640,
    ARRAY[
      'application/pdf',
      'image/jpeg',
      'image/png',
      'text/plain',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'application/zip'
    ]
  ),
  (
    'contract-deliverables',
    'contract-deliverables',
    false,
    26214400,
    ARRAY[
      'application/pdf',
      'image/jpeg',
      'image/png',
      'image/webp',
      'text/plain',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'application/zip'
    ]
  )
ON CONFLICT (id) DO NOTHING;

-- avatars
CREATE POLICY avatars_insert_own
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'avatars'
    AND public.try_cast_uuid((storage.foldername(name))[1]) = (select auth.uid())
    AND EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = (select auth.uid()))
  );

CREATE POLICY avatars_update_own
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'avatars'
    AND public.try_cast_uuid((storage.foldername(name))[1]) = (select auth.uid())
  )
  WITH CHECK (
    bucket_id = 'avatars'
    AND public.try_cast_uuid((storage.foldername(name))[1]) = (select auth.uid())
  );

CREATE POLICY avatars_delete_own
  ON storage.objects FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'avatars'
    AND public.try_cast_uuid((storage.foldername(name))[1]) = (select auth.uid())
  );

-- mission-documents (DB-verified mission ownership & contract visibility)
CREATE POLICY mission_docs_storage_select
  ON storage.objects FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'mission-documents'
    AND public.can_read_mission_doc_object(name)
  );

CREATE POLICY mission_docs_storage_insert
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'mission-documents'
    AND public.can_manage_mission_doc_object(name)
  );

CREATE POLICY mission_docs_storage_update
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'mission-documents'
    AND public.can_manage_mission_doc_object(name)
  )
  WITH CHECK (
    bucket_id = 'mission-documents'
    AND public.can_manage_mission_doc_object(name)
  );

CREATE POLICY mission_docs_storage_delete
  ON storage.objects FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'mission-documents'
    AND public.can_manage_mission_doc_object(name)
  );

-- contract-deliverables (DB-verified contract participation & status)
CREATE POLICY deliverables_storage_select
  ON storage.objects FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'contract-deliverables'
    AND public.can_read_deliverable_object(name)
  );

CREATE POLICY deliverables_storage_insert
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'contract-deliverables'
    AND public.can_upload_deliverable_object(name)
  );

COMMIT;
