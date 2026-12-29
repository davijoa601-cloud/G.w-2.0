-- Rollback for Stage 3 / Migration 0003: RPCs, triggers, and contract/application tables.
-- WARNING: Destructive for applications, contracts, deliverables, and audit events. Take a backup first.

BEGIN;

DROP FUNCTION IF EXISTS public.resolve_contract_dispute(uuid, text, text, uuid);
DROP FUNCTION IF EXISTS public.open_contract_dispute(uuid, text);
DROP FUNCTION IF EXISTS public.cancel_contract(uuid, text);
DROP FUNCTION IF EXISTS public.confirm_contract_completion(uuid, text);
DROP FUNCTION IF EXISTS public.request_contract_revision(uuid, text);
DROP FUNCTION IF EXISTS public.deliver_contract(uuid, text);
DROP FUNCTION IF EXISTS public.select_freelancer_for_mission(uuid, uuid);
DROP FUNCTION IF EXISTS public.reject_application(uuid, uuid);
DROP FUNCTION IF EXISTS public.close_mission(uuid);
DROP FUNCTION IF EXISTS public.publish_mission(uuid);
DROP FUNCTION IF EXISTS public._require_account_type(public.account_type);

DROP TRIGGER IF EXISTS trg_deliverables_guard ON public.mission_deliverables;
DROP TRIGGER IF EXISTS trg_contracts_updated_at ON public.mission_contracts;
DROP TRIGGER IF EXISTS trg_applications_updated_at ON public.mission_applications;
DROP TRIGGER IF EXISTS trg_applications_guard ON public.mission_applications;

DROP FUNCTION IF EXISTS public.guard_deliverable_write();
DROP FUNCTION IF EXISTS public.guard_application_write();

DROP TABLE IF EXISTS public.contract_events;
DROP TABLE IF EXISTS public.mission_deliverables;
DROP TABLE IF EXISTS public.mission_contracts;
DROP TABLE IF EXISTS public.mission_applications;

COMMIT;
