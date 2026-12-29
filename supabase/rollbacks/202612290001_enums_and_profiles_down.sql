-- Rollback for Stage 3 / Migration 0001: Auth trigger, profile tables, helper triggers, and enums.
-- WARNING: Destructive for profiles and private user contacts. Take a backup first.

BEGIN;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
DROP FUNCTION IF EXISTS public.handle_new_user();

DROP TRIGGER IF EXISTS trg_user_contacts_updated_at ON public.user_contacts;
DROP TRIGGER IF EXISTS trg_user_contacts_guard ON public.user_contacts;
DROP TRIGGER IF EXISTS trg_company_profiles_updated_at ON public.company_profiles;
DROP TRIGGER IF EXISTS trg_company_profiles_guard ON public.company_profiles;
DROP TRIGGER IF EXISTS trg_freelancer_profiles_updated_at ON public.freelancer_profiles;
DROP TRIGGER IF EXISTS trg_freelancer_profiles_guard ON public.freelancer_profiles;
DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
DROP TRIGGER IF EXISTS trg_profiles_guard ON public.profiles;

DROP FUNCTION IF EXISTS public.guard_user_contacts_write();
DROP FUNCTION IF EXISTS public.guard_company_profile_write();
DROP FUNCTION IF EXISTS public.guard_freelancer_profile_write();
DROP FUNCTION IF EXISTS public.guard_profile_write();
DROP FUNCTION IF EXISTS public.set_updated_at();

DROP TABLE IF EXISTS public.user_contacts;
DROP TABLE IF EXISTS public.company_profiles;
DROP TABLE IF EXISTS public.freelancer_profiles;
DROP TABLE IF EXISTS public.profiles;

DROP TYPE IF EXISTS public.contract_actor_role;
DROP TYPE IF EXISTS public.document_visibility;
DROP TYPE IF EXISTS public.contract_event_type;
DROP TYPE IF EXISTS public.contract_status;
DROP TYPE IF EXISTS public.application_status;
DROP TYPE IF EXISTS public.mission_status;
DROP TYPE IF EXISTS public.work_mode;
DROP TYPE IF EXISTS public.account_type;

COMMIT;
