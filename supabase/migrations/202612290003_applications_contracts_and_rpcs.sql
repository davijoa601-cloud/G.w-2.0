-- Stage 3 / Migration 0003: Applications, contracts, deliverables, audit events, and atomic SECURITY DEFINER RPCs.
-- Every SECURITY DEFINER RPC explicitly validates auth.uid(), account role, ownership, and allowed status transitions.
-- EXECUTE is revoked from PUBLIC and anon on every function; resolve_contract_dispute is restricted to service_role only.
-- Scope note: Reviews (avaliações), XP, chat, and notifications are deferred to Stages 8 and 9.

BEGIN;

CREATE TABLE public.mission_applications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  mission_id uuid NOT NULL REFERENCES public.missions(id) ON DELETE CASCADE,
  freelancer_id uuid NOT NULL REFERENCES public.freelancer_profiles(profile_id) ON DELETE RESTRICT,
  cover_letter text CHECK (cover_letter IS NULL OR char_length(cover_letter) <= 2000),
  status public.application_status NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (mission_id, freelancer_id)
);

CREATE TABLE public.mission_contracts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  mission_id uuid NOT NULL,
  company_id uuid NOT NULL,
  application_id uuid NOT NULL UNIQUE REFERENCES public.mission_applications(id) ON DELETE RESTRICT,
  freelancer_id uuid NOT NULL REFERENCES public.freelancer_profiles(profile_id) ON DELETE RESTRICT,
  status public.contract_status NOT NULL DEFAULT 'active',
  started_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  freelancer_confirmed_at timestamptz,
  company_confirmed_at timestamptz,
  completed_at timestamptz,
  completion_note text CHECK (completion_note IS NULL OR char_length(completion_note) <= 2000),
  revision_reason text CHECK (revision_reason IS NULL OR char_length(revision_reason) <= 2000),
  disputed_at timestamptz,
  dispute_opened_by uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  dispute_reason text CHECK (dispute_reason IS NULL OR char_length(dispute_reason) <= 2000),
  admin_resolved_at timestamptz,
  admin_resolution text CHECK (
    admin_resolution IS NULL OR admin_resolution IN ('confirm_completed', 'return_to_revision', 'cancel_and_release_slot')
  ),
  admin_resolution_note text CHECK (admin_resolution_note IS NULL OR char_length(admin_resolution_note) <= 2000),
  cancelled_at timestamptz,
  cancelled_by uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  cancellation_reason text CHECK (cancellation_reason IS NULL OR char_length(cancellation_reason) <= 1000),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (mission_id, company_id) REFERENCES public.missions(id, company_id) ON DELETE RESTRICT,
  -- Strictly one contract per freelancer per mission.
  UNIQUE (mission_id, freelancer_id)
);

CREATE TABLE public.mission_deliverables (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  contract_id uuid NOT NULL REFERENCES public.mission_contracts(id) ON DELETE CASCADE,
  mission_id uuid NOT NULL REFERENCES public.missions(id) ON DELETE CASCADE,
  uploaded_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE RESTRICT,
  storage_path text NOT NULL UNIQUE CHECK (char_length(trim(storage_path)) BETWEEN 5 AND 500),
  file_name text NOT NULL CHECK (char_length(trim(file_name)) BETWEEN 1 AND 255),
  mime_type text NOT NULL CHECK (char_length(trim(mime_type)) BETWEEN 3 AND 127),
  size_bytes bigint NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 26214400),
  note text CHECK (note IS NULL OR char_length(note) <= 1000),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Immutable append-only audit trail. Written strictly by SECURITY DEFINER RPCs.
CREATE TABLE public.contract_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  contract_id uuid NOT NULL REFERENCES public.mission_contracts(id) ON DELETE CASCADE,
  actor_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  actor_role public.contract_actor_role NOT NULL,
  event_type public.contract_event_type NOT NULL,
  note text CHECK (note IS NULL OR char_length(note) <= 2000),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Indexes
CREATE INDEX idx_applications_mission_status
  ON public.mission_applications (mission_id, status);

CREATE INDEX idx_applications_freelancer
  ON public.mission_applications (freelancer_id);

CREATE INDEX idx_contracts_mission_status
  ON public.mission_contracts (mission_id, status);

CREATE INDEX idx_contracts_freelancer_status
  ON public.mission_contracts (freelancer_id, status);

CREATE INDEX idx_deliverables_contract
  ON public.mission_deliverables (contract_id);

CREATE INDEX idx_contract_events_contract_created
  ON public.contract_events (contract_id, created_at ASC);

-- ---------------------------------------------------------------------------
-- Guards on applications and deliverables
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.guard_application_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_allow_rpc boolean := coalesce(current_setting('app.allow_contract_rpc', true), '') = '1';
  v_role public.account_type;
  v_mission_status public.mission_status;
  v_mission_deadline timestamptz;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF auth.uid() IS NOT NULL THEN
      SELECT p.account_type INTO v_role FROM public.profiles p WHERE p.id = auth.uid();
      IF v_role IS DISTINCT FROM 'freelancer'::public.account_type THEN
        RAISE EXCEPTION 'only_freelancer_can_apply' USING ERRCODE = '42501';
      END IF;
      IF NEW.freelancer_id IS DISTINCT FROM auth.uid() THEN
        RAISE EXCEPTION 'forbidden_applicant_owner' USING ERRCODE = '42501';
      END IF;
    END IF;

    IF NEW.status IS DISTINCT FROM 'pending'::public.application_status THEN
      RAISE EXCEPTION 'application_must_start_pending' USING ERRCODE = '42501';
    END IF;

    SELECT m.status, m.deadline_at INTO v_mission_status, v_mission_deadline
    FROM public.missions m
    WHERE m.id = NEW.mission_id;

    IF v_mission_status IS DISTINCT FROM 'open'::public.mission_status THEN
      RAISE EXCEPTION 'mission_not_open_for_applications' USING ERRCODE = '22023';
    END IF;

    IF v_mission_deadline IS NOT NULL AND v_mission_deadline <= now() THEN
      RAISE EXCEPTION 'mission_deadline_expired' USING ERRCODE = '22023';
    END IF;

    RETURN NEW;
  END IF;

  -- UPDATE guards
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.mission_id IS DISTINCT FROM OLD.mission_id
     OR NEW.freelancer_id IS DISTINCT FROM OLD.freelancer_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'application_identity_immutable' USING ERRCODE = '42501';
  END IF;

  IF NOT v_allow_rpc THEN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
      IF auth.uid() IS DISTINCT FROM OLD.freelancer_id THEN
        RAISE EXCEPTION 'application_status_protected_use_rpc' USING ERRCODE = '42501';
      END IF;
      IF NOT (OLD.status = 'pending'::public.application_status AND NEW.status = 'withdrawn'::public.application_status) THEN
        RAISE EXCEPTION 'invalid_application_status_transition' USING ERRCODE = '22023';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_application_write() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.guard_deliverable_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_contract public.mission_contracts%ROWTYPE;
BEGIN
  SELECT * INTO v_contract
  FROM public.mission_contracts c
  WHERE c.id = NEW.contract_id;

  IF v_contract.id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = '23503';
  END IF;

  IF NEW.mission_id IS DISTINCT FROM v_contract.mission_id THEN
    RAISE EXCEPTION 'deliverable_mission_mismatch' USING ERRCODE = '22023';
  END IF;

  IF auth.uid() IS NOT NULL THEN
    IF auth.uid() IS DISTINCT FROM v_contract.freelancer_id
       OR NEW.uploaded_by IS DISTINCT FROM auth.uid() THEN
      RAISE EXCEPTION 'forbidden_deliverable_uploader' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF v_contract.status NOT IN ('active'::public.contract_status, 'revision_requested'::public.contract_status) THEN
    RAISE EXCEPTION 'contract_not_accepting_deliverables' USING ERRCODE = '22023';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_deliverable_write() FROM PUBLIC, anon, authenticated;

CREATE TRIGGER trg_applications_guard
  BEFORE INSERT OR UPDATE ON public.mission_applications
  FOR EACH ROW EXECUTE FUNCTION public.guard_application_write();

CREATE TRIGGER trg_applications_updated_at
  BEFORE UPDATE ON public.mission_applications
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_contracts_updated_at
  BEFORE UPDATE ON public.mission_contracts
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TRIGGER trg_deliverables_guard
  BEFORE INSERT ON public.mission_deliverables
  FOR EACH ROW EXECUTE FUNCTION public.guard_deliverable_write();

-- ---------------------------------------------------------------------------
-- Helper for internal checks inside SECURITY DEFINER RPCs
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public._require_account_type(p_expected public.account_type)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'authentication_required' USING ERRCODE = '42501';
  END IF;

  SELECT p.account_type INTO v_role
  FROM public.profiles p
  WHERE p.id = v_uid;

  IF v_role IS DISTINCT FROM p_expected THEN
    RAISE EXCEPTION 'forbidden_account_type' USING ERRCODE = '42501';
  END IF;

  RETURN v_uid;
END;
$$;

REVOKE ALL ON FUNCTION public._require_account_type(public.account_type) FROM PUBLIC, anon, authenticated;

-- ---------------------------------------------------------------------------
-- RPC: publish_mission (company transitions draft -> open)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.publish_mission(p_mission_id uuid)
RETURNS public.missions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission public.missions%ROWTYPE;
BEGIN
  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = p_mission_id
  FOR UPDATE;

  IF v_mission.id IS NULL THEN
    RAISE EXCEPTION 'mission_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_mission.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
  END IF;
  IF v_mission.status IS DISTINCT FROM 'draft'::public.mission_status THEN
    RAISE EXCEPTION 'only_draft_mission_can_be_published' USING ERRCODE = '22023';
  END IF;
  IF v_mission.deadline_at IS NOT NULL AND v_mission.deadline_at <= now() THEN
    RAISE EXCEPTION 'deadline_must_be_in_future' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('app.allow_mission_rpc', '1', true);

  UPDATE public.missions
  SET status = 'open'::public.mission_status,
      published_at = now()
  WHERE id = p_mission_id
  RETURNING * INTO v_mission;

  PERFORM set_config('app.allow_mission_rpc', '0', true);

  RETURN v_mission;
END;
$$;

REVOKE ALL ON FUNCTION public.publish_mission(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.publish_mission(uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: close_mission (company closes open/in_progress mission with no pending contracts)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.close_mission(p_mission_id uuid)
RETURNS public.missions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission public.missions%ROWTYPE;
  v_open_contracts integer;
  v_completed_contracts integer;
BEGIN
  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = p_mission_id
  FOR UPDATE;

  IF v_mission.id IS NULL THEN
    RAISE EXCEPTION 'mission_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_mission.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
  END IF;
  IF v_mission.status NOT IN ('draft'::public.mission_status, 'open'::public.mission_status, 'in_progress'::public.mission_status) THEN
    RAISE EXCEPTION 'mission_already_closed' USING ERRCODE = '22023';
  END IF;

  SELECT count(*) INTO v_open_contracts
  FROM public.mission_contracts
  WHERE mission_id = p_mission_id
    AND status IN (
      'active'::public.contract_status,
      'delivered'::public.contract_status,
      'revision_requested'::public.contract_status,
      'disputed'::public.contract_status
    );

  IF v_open_contracts > 0 THEN
    RAISE EXCEPTION 'mission_has_active_or_disputed_contracts' USING ERRCODE = '22023';
  END IF;

  SELECT count(*) INTO v_completed_contracts
  FROM public.mission_contracts
  WHERE mission_id = p_mission_id
    AND status = 'completed'::public.contract_status;

  PERFORM set_config('app.allow_mission_rpc', '1', true);

  IF v_completed_contracts > 0 THEN
    UPDATE public.missions
    SET status = 'completed'::public.mission_status,
        completed_at = now()
    WHERE id = p_mission_id
    RETURNING * INTO v_mission;
  ELSE
    UPDATE public.missions
    SET status = 'cancelled'::public.mission_status
    WHERE id = p_mission_id
    RETURNING * INTO v_mission;
  END IF;

  PERFORM set_config('app.allow_mission_rpc', '0', true);

  RETURN v_mission;
END;
$$;

REVOKE ALL ON FUNCTION public.close_mission(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.close_mission(uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: reject_application (company rejects a pending application)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.reject_application(p_mission_id uuid, p_freelancer_id uuid)
RETURNS public.mission_applications
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission public.missions%ROWTYPE;
  v_app public.mission_applications%ROWTYPE;
BEGIN
  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = p_mission_id
  FOR UPDATE;

  IF v_mission.id IS NULL THEN
    RAISE EXCEPTION 'mission_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_mission.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_app
  FROM public.mission_applications
  WHERE mission_id = p_mission_id
    AND freelancer_id = p_freelancer_id
  FOR UPDATE;

  IF v_app.id IS NULL THEN
    RAISE EXCEPTION 'application_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_app.status IS DISTINCT FROM 'pending'::public.application_status THEN
    RAISE EXCEPTION 'only_pending_application_can_be_rejected' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('app.allow_contract_rpc', '1', true);

  UPDATE public.mission_applications
  SET status = 'rejected'::public.application_status
  WHERE id = v_app.id
  RETURNING * INTO v_app;

  PERFORM set_config('app.allow_contract_rpc', '0', true);

  RETURN v_app;
END;
$$;

REVOKE ALL ON FUNCTION public.reject_application(uuid, uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.reject_application(uuid, uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: select_freelancer_for_mission
-- Locks missions row FOR UPDATE so concurrent hires can never exceed total_slots.
-- Moves mission to 'in_progress' when all slots are filled.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.select_freelancer_for_mission(
  p_mission_id uuid,
  p_freelancer_id uuid
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission public.missions%ROWTYPE;
  v_app public.mission_applications%ROWTYPE;
  v_active_count integer;
  v_contract public.mission_contracts%ROWTYPE;
  v_new_filled integer;
  v_new_status public.mission_status;
BEGIN
  -- Lock mission first (canonical lock order prevents deadlocks).
  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = p_mission_id
  FOR UPDATE;

  IF v_mission.id IS NULL THEN
    RAISE EXCEPTION 'mission_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_mission.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_mission_owner' USING ERRCODE = '42501';
  END IF;
  IF v_mission.status IS DISTINCT FROM 'open'::public.mission_status THEN
    RAISE EXCEPTION 'mission_not_open_for_selection' USING ERRCODE = '22023';
  END IF;
  IF v_mission.deadline_at IS NOT NULL AND v_mission.deadline_at <= now() THEN
    RAISE EXCEPTION 'mission_deadline_expired' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_app
  FROM public.mission_applications
  WHERE mission_id = p_mission_id
    AND freelancer_id = p_freelancer_id
  FOR UPDATE;

  IF v_app.id IS NULL THEN
    RAISE EXCEPTION 'application_not_found' USING ERRCODE = 'P0002';
  END IF;
  IF v_app.status IS DISTINCT FROM 'pending'::public.application_status THEN
    RAISE EXCEPTION 'application_not_pending' USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.mission_contracts
    WHERE mission_id = p_mission_id AND freelancer_id = p_freelancer_id
  ) THEN
    RAISE EXCEPTION 'contract_already_exists_for_freelancer' USING ERRCODE = '23505';
  END IF;

  SELECT count(*) INTO v_active_count
  FROM public.mission_contracts
  WHERE mission_id = p_mission_id
    AND status <> 'cancelled'::public.contract_status;

  IF v_mission.filled_slots >= v_mission.total_slots OR v_active_count >= v_mission.total_slots THEN
    RAISE EXCEPTION 'slots_exhausted' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('app.allow_contract_rpc', '1', true);
  PERFORM set_config('app.allow_mission_rpc', '1', true);

  INSERT INTO public.mission_contracts (
    mission_id,
    company_id,
    application_id,
    freelancer_id,
    status
  ) VALUES (
    p_mission_id,
    v_uid,
    v_app.id,
    p_freelancer_id,
    'active'::public.contract_status
  )
  RETURNING * INTO v_contract;

  UPDATE public.mission_applications
  SET status = 'accepted'::public.application_status
  WHERE id = v_app.id;

  v_new_filled := v_active_count + 1;
  v_new_status := CASE
    WHEN v_new_filled >= v_mission.total_slots THEN 'in_progress'::public.mission_status
    ELSE v_mission.status
  END;

  UPDATE public.missions
  SET filled_slots = v_new_filled,
      status = v_new_status
  WHERE id = p_mission_id;

  PERFORM set_config('app.allow_contract_rpc', '0', true);
  PERFORM set_config('app.allow_mission_rpc', '0', true);

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES (v_contract.id, v_uid, 'company', 'created', NULL);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.select_freelancer_for_mission(uuid, uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.select_freelancer_for_mission(uuid, uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: deliver_contract (freelancer delivers work and records confirmation)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.deliver_contract(
  p_contract_id uuid,
  p_note text DEFAULT NULL
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('freelancer'::public.account_type);
  v_mission_id uuid;
  v_contract public.mission_contracts%ROWTYPE;
  v_clean_note text := NULLIF(trim(coalesce(p_note, '')), '');
BEGIN
  IF v_clean_note IS NOT NULL AND char_length(v_clean_note) > 2000 THEN
    RAISE EXCEPTION 'note_too_long' USING ERRCODE = '22023';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1 FROM public.missions WHERE id = v_mission_id FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_contract.freelancer_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_contract_freelancer' USING ERRCODE = '42501';
  END IF;
  IF v_contract.status NOT IN ('active'::public.contract_status, 'revision_requested'::public.contract_status) THEN
    RAISE EXCEPTION 'contract_cannot_be_delivered_in_current_status' USING ERRCODE = '22023';
  END IF;

  UPDATE public.mission_contracts
  SET status = 'delivered'::public.contract_status,
      delivered_at = now(),
      freelancer_confirmed_at = now(),
      company_confirmed_at = NULL,
      completion_note = v_clean_note
  WHERE id = p_contract_id
  RETURNING * INTO v_contract;

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES
    (v_contract.id, v_uid, 'freelancer', 'delivered', v_clean_note),
    (v_contract.id, v_uid, 'freelancer', 'freelancer_confirmed', NULL);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.deliver_contract(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.deliver_contract(uuid, text) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: request_contract_revision (company sends delivered work back for changes)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.request_contract_revision(
  p_contract_id uuid,
  p_reason text
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission_id uuid;
  v_contract public.mission_contracts%ROWTYPE;
  v_clean_reason text := trim(coalesce(p_reason, ''));
BEGIN
  IF char_length(v_clean_reason) < 5 OR char_length(v_clean_reason) > 2000 THEN
    RAISE EXCEPTION 'revision_reason_invalid' USING ERRCODE = '22023';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1 FROM public.missions WHERE id = v_mission_id FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_contract.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_contract_company' USING ERRCODE = '42501';
  END IF;
  IF v_contract.status IS DISTINCT FROM 'delivered'::public.contract_status THEN
    RAISE EXCEPTION 'only_delivered_contract_can_request_revision' USING ERRCODE = '22023';
  END IF;

  UPDATE public.mission_contracts
  SET status = 'revision_requested'::public.contract_status,
      revision_reason = v_clean_reason,
      freelancer_confirmed_at = NULL,
      company_confirmed_at = NULL
  WHERE id = p_contract_id
  RETURNING * INTO v_contract;

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES (v_contract.id, v_uid, 'company', 'revision_requested', v_clean_reason);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.request_contract_revision(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.request_contract_revision(uuid, text) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: confirm_contract_completion (company confirms after freelancer delivery)
-- No automatic confirmation exists. Mission becomes completed when all slots finish.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.confirm_contract_completion(
  p_contract_id uuid,
  p_note text DEFAULT NULL
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := public._require_account_type('company'::public.account_type);
  v_mission_id uuid;
  v_mission public.missions%ROWTYPE;
  v_contract public.mission_contracts%ROWTYPE;
  v_unfinished_count integer;
  v_clean_note text := NULLIF(trim(coalesce(p_note, '')), '');
BEGIN
  IF v_clean_note IS NOT NULL AND char_length(v_clean_note) > 2000 THEN
    RAISE EXCEPTION 'note_too_long' USING ERRCODE = '22023';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = v_mission_id
  FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_contract.company_id IS DISTINCT FROM v_uid THEN
    RAISE EXCEPTION 'forbidden_contract_company' USING ERRCODE = '42501';
  END IF;
  IF v_contract.status IS DISTINCT FROM 'delivered'::public.contract_status
     OR v_contract.freelancer_confirmed_at IS NULL THEN
    RAISE EXCEPTION 'contract_requires_freelancer_delivery_first' USING ERRCODE = '22023';
  END IF;

  UPDATE public.mission_contracts
  SET status = 'completed'::public.contract_status,
      company_confirmed_at = now(),
      completed_at = now()
  WHERE id = p_contract_id
  RETURNING * INTO v_contract;

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES (v_contract.id, v_uid, 'company', 'company_confirmed', v_clean_note);

  -- Auto-complete mission only when all planned slots are filled and every active contract is completed.
  SELECT count(*) INTO v_unfinished_count
  FROM public.mission_contracts
  WHERE mission_id = v_mission_id
    AND status NOT IN ('completed'::public.contract_status, 'cancelled'::public.contract_status);

  IF v_mission.filled_slots = v_mission.total_slots AND v_unfinished_count = 0 THEN
    PERFORM set_config('app.allow_mission_rpc', '1', true);
    UPDATE public.missions
    SET status = 'completed'::public.mission_status,
        completed_at = now()
    WHERE id = v_mission_id;
    PERFORM set_config('app.allow_mission_rpc', '0', true);
  END IF;

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.confirm_contract_completion(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.confirm_contract_completion(uuid, text) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: cancel_contract (releases slot and reopens mission when appropriate)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.cancel_contract(
  p_contract_id uuid,
  p_reason text
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
  v_actor_role public.contract_actor_role;
  v_mission_id uuid;
  v_mission public.missions%ROWTYPE;
  v_contract public.mission_contracts%ROWTYPE;
  v_remaining_active integer;
  v_new_mission_status public.mission_status;
  v_clean_reason text := trim(coalesce(p_reason, ''));
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'authentication_required' USING ERRCODE = '42501';
  END IF;
  IF char_length(v_clean_reason) < 5 OR char_length(v_clean_reason) > 1000 THEN
    RAISE EXCEPTION 'cancellation_reason_invalid' USING ERRCODE = '22023';
  END IF;

  SELECT p.account_type INTO v_role FROM public.profiles p WHERE p.id = v_uid;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'profile_not_found' USING ERRCODE = '42501';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = v_mission_id
  FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_uid = v_contract.company_id AND v_role = 'company'::public.account_type THEN
    v_actor_role := 'company';
  ELSIF v_uid = v_contract.freelancer_id AND v_role = 'freelancer'::public.account_type THEN
    v_actor_role := 'freelancer';
  ELSE
    RAISE EXCEPTION 'forbidden_contract_participant' USING ERRCODE = '42501';
  END IF;

  IF v_actor_role = 'company' THEN
    IF v_contract.status IS DISTINCT FROM 'active'::public.contract_status THEN
      RAISE EXCEPTION 'company_cannot_cancel_in_current_status' USING ERRCODE = '22023';
    END IF;
  ELSE
    IF v_contract.status NOT IN ('active'::public.contract_status, 'revision_requested'::public.contract_status) THEN
      RAISE EXCEPTION 'contract_cannot_be_cancelled_in_current_status' USING ERRCODE = '22023';
    END IF;
  END IF;

  UPDATE public.mission_contracts
  SET status = 'cancelled'::public.contract_status,
      cancelled_at = now(),
      cancelled_by = v_uid,
      cancellation_reason = v_clean_reason
  WHERE id = p_contract_id
  RETURNING * INTO v_contract;

  SELECT count(*) INTO v_remaining_active
  FROM public.mission_contracts
  WHERE mission_id = v_mission_id
    AND status <> 'cancelled'::public.contract_status;

  v_new_mission_status := v_mission.status;
  IF v_mission.status = 'in_progress'::public.mission_status
     AND v_remaining_active < v_mission.total_slots
     AND (v_mission.deadline_at IS NULL OR v_mission.deadline_at > now()) THEN
    v_new_mission_status := 'open'::public.mission_status;
  END IF;

  PERFORM set_config('app.allow_mission_rpc', '1', true);
  UPDATE public.missions
  SET filled_slots = v_remaining_active,
      status = v_new_mission_status
  WHERE id = v_mission_id;
  PERFORM set_config('app.allow_mission_rpc', '0', true);

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES (v_contract.id, v_uid, v_actor_role, 'cancelled', v_clean_reason);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.cancel_contract(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.cancel_contract(uuid, text) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: open_contract_dispute
-- Freelancer may open a dispute on a 'delivered' contract only after 7 days.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.open_contract_dispute(
  p_contract_id uuid,
  p_reason text
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_role public.account_type;
  v_actor_role public.contract_actor_role;
  v_mission_id uuid;
  v_contract public.mission_contracts%ROWTYPE;
  v_clean_reason text := trim(coalesce(p_reason, ''));
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'authentication_required' USING ERRCODE = '42501';
  END IF;
  IF char_length(v_clean_reason) < 10 OR char_length(v_clean_reason) > 2000 THEN
    RAISE EXCEPTION 'dispute_reason_invalid' USING ERRCODE = '22023';
  END IF;

  SELECT p.account_type INTO v_role FROM public.profiles p WHERE p.id = v_uid;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'profile_not_found' USING ERRCODE = '42501';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1 FROM public.missions WHERE id = v_mission_id FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_uid = v_contract.company_id AND v_role = 'company'::public.account_type THEN
    v_actor_role := 'company';
  ELSIF v_uid = v_contract.freelancer_id AND v_role = 'freelancer'::public.account_type THEN
    v_actor_role := 'freelancer';
  ELSE
    RAISE EXCEPTION 'forbidden_contract_participant' USING ERRCODE = '42501';
  END IF;

  IF v_contract.status NOT IN (
    'active'::public.contract_status,
    'delivered'::public.contract_status,
    'revision_requested'::public.contract_status
  ) THEN
    RAISE EXCEPTION 'contract_cannot_be_disputed_in_current_status' USING ERRCODE = '22023';
  END IF;

  IF v_actor_role = 'freelancer'
     AND v_contract.status = 'delivered'::public.contract_status
     AND (v_contract.delivered_at IS NULL OR now() < v_contract.delivered_at + interval '7 days') THEN
    RAISE EXCEPTION 'dispute_waiting_period_active' USING ERRCODE = '22023';
  END IF;

  UPDATE public.mission_contracts
  SET status = 'disputed'::public.contract_status,
      disputed_at = now(),
      dispute_opened_by = v_uid,
      dispute_reason = v_clean_reason
  WHERE id = p_contract_id
  RETURNING * INTO v_contract;

  INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
  VALUES (v_contract.id, v_uid, v_actor_role, 'disputed', v_clean_reason);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.open_contract_dispute(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.open_contract_dispute(uuid, text) TO authenticated;

-- ---------------------------------------------------------------------------
-- RPC: resolve_contract_dispute (SERVER / ADMIN ONLY via service_role)
-- Never executable by PUBLIC, anon, or authenticated users.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.resolve_contract_dispute(
  p_contract_id uuid,
  p_resolution text,
  p_note text,
  p_admin_actor_id uuid DEFAULT NULL
)
RETURNS public.mission_contracts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_jwt_role text := coalesce(auth.role(), '');
  v_mission_id uuid;
  v_mission public.missions%ROWTYPE;
  v_contract public.mission_contracts%ROWTYPE;
  v_remaining_active integer;
  v_unfinished_count integer;
  v_new_mission_status public.mission_status;
  v_clean_note text := trim(coalesce(p_note, ''));
BEGIN
  -- Defense-in-depth in addition to GRANT EXECUTE TO service_role only.
  IF auth.uid() IS NOT NULL OR v_jwt_role NOT IN ('service_role', '') THEN
    RAISE EXCEPTION 'admin_server_role_required' USING ERRCODE = '42501';
  END IF;

  IF p_resolution NOT IN ('confirm_completed', 'return_to_revision', 'cancel_and_release_slot') THEN
    RAISE EXCEPTION 'invalid_dispute_resolution' USING ERRCODE = '22023';
  END IF;

  IF char_length(v_clean_note) < 10 OR char_length(v_clean_note) > 2000 THEN
    RAISE EXCEPTION 'resolution_note_invalid' USING ERRCODE = '22023';
  END IF;

  SELECT mission_id INTO v_mission_id
  FROM public.mission_contracts
  WHERE id = p_contract_id;

  IF v_mission_id IS NULL THEN
    RAISE EXCEPTION 'contract_not_found' USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_mission
  FROM public.missions
  WHERE id = v_mission_id
  FOR UPDATE;

  SELECT * INTO v_contract
  FROM public.mission_contracts
  WHERE id = p_contract_id
  FOR UPDATE;

  IF v_contract.status IS DISTINCT FROM 'disputed'::public.contract_status THEN
    RAISE EXCEPTION 'contract_is_not_disputed' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('app.allow_mission_rpc', '1', true);

  IF p_resolution = 'confirm_completed' THEN
    UPDATE public.mission_contracts
    SET status = 'completed'::public.contract_status,
        completed_at = now(),
        admin_resolved_at = now(),
        admin_resolution = p_resolution,
        admin_resolution_note = v_clean_note
    WHERE id = p_contract_id
    RETURNING * INTO v_contract;

    INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
    VALUES (v_contract.id, p_admin_actor_id, 'admin', 'dispute_resolved', v_clean_note);

    SELECT count(*) INTO v_unfinished_count
    FROM public.mission_contracts
    WHERE mission_id = v_mission_id
      AND status NOT IN ('completed'::public.contract_status, 'cancelled'::public.contract_status);

    IF v_mission.filled_slots = v_mission.total_slots AND v_unfinished_count = 0 THEN
      UPDATE public.missions
      SET status = 'completed'::public.mission_status,
          completed_at = now()
      WHERE id = v_mission_id;
    END IF;

  ELSIF p_resolution = 'return_to_revision' THEN
    UPDATE public.mission_contracts
    SET status = 'revision_requested'::public.contract_status,
        freelancer_confirmed_at = NULL,
        company_confirmed_at = NULL,
        revision_reason = v_clean_note,
        admin_resolved_at = now(),
        admin_resolution = p_resolution,
        admin_resolution_note = v_clean_note
    WHERE id = p_contract_id
    RETURNING * INTO v_contract;

    INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
    VALUES (v_contract.id, p_admin_actor_id, 'admin', 'dispute_resolved', v_clean_note);

  ELSE
    UPDATE public.mission_contracts
    SET status = 'cancelled'::public.contract_status,
        cancelled_at = now(),
        cancelled_by = p_admin_actor_id,
        cancellation_reason = v_clean_note,
        admin_resolved_at = now(),
        admin_resolution = p_resolution,
        admin_resolution_note = v_clean_note
    WHERE id = p_contract_id
    RETURNING * INTO v_contract;

    SELECT count(*) INTO v_remaining_active
    FROM public.mission_contracts
    WHERE mission_id = v_mission_id
      AND status <> 'cancelled'::public.contract_status;

    v_new_mission_status := v_mission.status;
    IF v_mission.status = 'in_progress'::public.mission_status
       AND v_remaining_active < v_mission.total_slots
       AND (v_mission.deadline_at IS NULL OR v_mission.deadline_at > now()) THEN
      v_new_mission_status := 'open'::public.mission_status;
    END IF;

    UPDATE public.missions
    SET filled_slots = v_remaining_active,
        status = v_new_mission_status
    WHERE id = v_mission_id;

    INSERT INTO public.contract_events (contract_id, actor_id, actor_role, event_type, note)
    VALUES
      (v_contract.id, p_admin_actor_id, 'admin', 'dispute_resolved', v_clean_note),
      (v_contract.id, p_admin_actor_id, 'admin', 'cancelled', v_clean_note);
  END IF;

  PERFORM set_config('app.allow_mission_rpc', '0', true);

  RETURN v_contract;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_contract_dispute(uuid, text, text, uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.resolve_contract_dispute(uuid, text, text, uuid) TO service_role;

COMMIT;
