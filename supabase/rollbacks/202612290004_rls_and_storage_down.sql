-- Rollback for Stage 3 / Migration 0004: Storage policies, RLS policies, grants, and helper functions.
-- Note: Does NOT delete storage buckets or objects automatically to avoid accidental data loss.
-- Execute rollbacks strictly in reverse order: 0004_down -> 0003_down -> 0002_down -> 0001_down.

BEGIN;

-- Storage policies
DROP POLICY IF EXISTS deliverables_storage_insert ON storage.objects;
DROP POLICY IF EXISTS deliverables_storage_select ON storage.objects;
DROP POLICY IF EXISTS mission_docs_storage_delete ON storage.objects;
DROP POLICY IF EXISTS mission_docs_storage_update ON storage.objects;
DROP POLICY IF EXISTS mission_docs_storage_insert ON storage.objects;
DROP POLICY IF EXISTS mission_docs_storage_select ON storage.objects;
DROP POLICY IF EXISTS avatars_delete_own ON storage.objects;
DROP POLICY IF EXISTS avatars_update_own ON storage.objects;
DROP POLICY IF EXISTS avatars_insert_own ON storage.objects;

-- Table RLS policies
DROP POLICY IF EXISTS contract_events_select_participant ON public.contract_events;
DROP POLICY IF EXISTS deliverables_insert_freelancer ON public.mission_deliverables;
DROP POLICY IF EXISTS deliverables_select_participant ON public.mission_deliverables;
DROP POLICY IF EXISTS contracts_select_participant ON public.mission_contracts;
DROP POLICY IF EXISTS applications_update_freelancer_withdraw ON public.mission_applications;
DROP POLICY IF EXISTS applications_insert_freelancer ON public.mission_applications;
DROP POLICY IF EXISTS applications_select_participant ON public.mission_applications;
DROP POLICY IF EXISTS mission_docs_delete_owner ON public.mission_documents;
DROP POLICY IF EXISTS mission_docs_update_owner ON public.mission_documents;
DROP POLICY IF EXISTS mission_docs_insert_owner ON public.mission_documents;
DROP POLICY IF EXISTS mission_docs_select_owner_or_contracted ON public.mission_documents;
DROP POLICY IF EXISTS mission_private_delete_owner ON public.mission_private_details;
DROP POLICY IF EXISTS mission_private_update_owner ON public.mission_private_details;
DROP POLICY IF EXISTS mission_private_insert_owner ON public.mission_private_details;
DROP POLICY IF EXISTS mission_private_select_owner_or_contracted ON public.mission_private_details;
DROP POLICY IF EXISTS missions_delete_company_draft_only ON public.missions;
DROP POLICY IF EXISTS missions_update_company ON public.missions;
DROP POLICY IF EXISTS missions_insert_company ON public.missions;
DROP POLICY IF EXISTS missions_select_authenticated ON public.missions;
DROP POLICY IF EXISTS missions_select_anon_open ON public.missions;
DROP POLICY IF EXISTS user_contacts_update_self ON public.user_contacts;
DROP POLICY IF EXISTS user_contacts_insert_self ON public.user_contacts;
DROP POLICY IF EXISTS user_contacts_select_self ON public.user_contacts;
DROP POLICY IF EXISTS company_profiles_update_self ON public.company_profiles;
DROP POLICY IF EXISTS company_profiles_insert_self ON public.company_profiles;
DROP POLICY IF EXISTS company_profiles_select_authenticated ON public.company_profiles;
DROP POLICY IF EXISTS company_profiles_select_anon_open_mission ON public.company_profiles;
DROP POLICY IF EXISTS freelancer_profiles_update_self ON public.freelancer_profiles;
DROP POLICY IF EXISTS freelancer_profiles_insert_self ON public.freelancer_profiles;
DROP POLICY IF EXISTS freelancer_profiles_select_self_or_company ON public.freelancer_profiles;
DROP POLICY IF EXISTS profiles_update_self ON public.profiles;
DROP POLICY IF EXISTS profiles_select_self_or_company_candidate ON public.profiles;

-- Disable RLS (safe before dropping tables in lower rollbacks)
ALTER TABLE public.contract_events DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_deliverables DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_contracts DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_applications DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_documents DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.mission_private_details DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.missions DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_contacts DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_profiles DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.freelancer_profiles DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles DISABLE ROW LEVEL SECURITY;

-- Revoke grants
REVOKE ALL ON public.public_open_missions FROM anon, authenticated;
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
FROM anon, authenticated;

-- Drop helper functions introduced in 0004
DROP FUNCTION IF EXISTS public.can_read_deliverable_object(text);
DROP FUNCTION IF EXISTS public.can_upload_deliverable_object(text);
DROP FUNCTION IF EXISTS public.can_read_mission_doc_object(text);
DROP FUNCTION IF EXISTS public.can_manage_mission_doc_object(text);
DROP FUNCTION IF EXISTS public.is_mission_owner(uuid);
DROP FUNCTION IF EXISTS public.freelancer_has_active_contract(uuid);
DROP FUNCTION IF EXISTS public.company_can_view_freelancer_profile(uuid);
DROP FUNCTION IF EXISTS public.try_cast_uuid(text);

COMMIT;
