-- Rollback for Stage 3 / Migration 0002: Public view, mission triggers, and mission tables.
-- WARNING: Destructive for missions, private details, and document metadata. Take a backup first.

BEGIN;

DROP VIEW IF EXISTS public.public_open_missions;

DROP TRIGGER IF EXISTS trg_mission_documents_guard ON public.mission_documents;
DROP TRIGGER IF EXISTS trg_mission_private_details_updated_at ON public.mission_private_details;
DROP TRIGGER IF EXISTS trg_mission_private_details_guard ON public.mission_private_details;
DROP TRIGGER IF EXISTS trg_missions_updated_at ON public.missions;
DROP TRIGGER IF EXISTS trg_missions_guard ON public.missions;

DROP FUNCTION IF EXISTS public.guard_mission_documents_write();
DROP FUNCTION IF EXISTS public.guard_mission_private_details_write();
DROP FUNCTION IF EXISTS public.guard_mission_write();

DROP TABLE IF EXISTS public.mission_documents;
DROP TABLE IF EXISTS public.mission_private_details;
DROP TABLE IF EXISTS public.missions;

COMMIT;
