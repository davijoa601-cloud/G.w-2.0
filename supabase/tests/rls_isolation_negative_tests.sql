-- Stage 3 Negative RLS, Privilege, State-Machine, and Storage Verification Suite.
-- Safe to run in a local/staging Supabase database: runs inside a transaction and always ROLLBACKs.
-- Do NOT execute against production.

BEGIN;

DO $$
DECLARE
  v_company_a uuid := gen_random_uuid();
  v_company_b uuid := gen_random_uuid();
  v_free_1    uuid := gen_random_uuid();
  v_free_2    uuid := gen_random_uuid();
  v_free_3    uuid := gen_random_uuid();
  v_mission_a uuid;
  v_mission_exp uuid;
  v_mission_rev uuid;
  v_contract_1 uuid;
  v_contract_rev uuid;
  v_doc_public_to_contract uuid;
  v_doc_company_only uuid;
  v_count integer;
  v_status public.mission_status;
  v_c_status public.contract_status;
  v_filled integer;
  v_err_caught boolean;
BEGIN
  -- -------------------------------------------------------------------------
  -- Seed fixtures as superuser/owner (auth.users triggers create profiles)
  -- -------------------------------------------------------------------------
  INSERT INTO auth.users (id, email, raw_user_meta_data, aud, role)
  VALUES
    (v_company_a, 'company_a@test.local', '{"account_type":"company","display_name":"Company A","trade_name":"Alpha Corp"}'::jsonb, 'authenticated', 'authenticated'),
    (v_company_b, 'company_b@test.local', '{"account_type":"company","display_name":"Company B","trade_name":"Beta Corp"}'::jsonb, 'authenticated', 'authenticated'),
    (v_free_1,    'free_1@test.local',    '{"account_type":"freelancer","display_name":"Freelancer Um"}'::jsonb, 'authenticated', 'authenticated'),
    (v_free_2,    'free_2@test.local',    '{"account_type":"freelancer","display_name":"Freelancer Dois"}'::jsonb, 'authenticated', 'authenticated'),
    (v_free_3,    'free_3@test.local',    '{"account_type":"freelancer","display_name":"Freelancer Tres"}'::jsonb, 'authenticated', 'authenticated');

  -- Verify invalid account_type is rejected on signup
  v_err_caught := false;
  BEGIN
    INSERT INTO auth.users (id, email, raw_user_meta_data, aud, role)
    VALUES (gen_random_uuid(), 'bad@test.local', '{"account_type":"admin"}'::jsonb, 'authenticated', 'authenticated');
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: invalid account_type must be rejected at signup';

  -- Update freelancer_1 avatar path for visibility test
  UPDATE public.profiles SET avatar_path = v_free_1::text || '/avatar.png' WHERE id = v_free_1;

  -- Create mission_a as Company A (draft -> publish via RPC)
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.missions (company_id, title, description, category, work_mode, city, state, total_slots, deadline_at)
  VALUES (v_company_a, 'Missao Teste A', 'Descricao publica segura da missao A.', 'Design', 'remote', 'Sao Paulo', 'SP', 1, now() + interval '30 days')
  RETURNING id INTO v_mission_a;

  INSERT INTO public.mission_private_details (mission_id, exact_address, contact_name, contact_email, contact_phone)
  VALUES (v_mission_a, 'Rua Secreta 123', 'Contato A', 'secreto@alpha.local', '+5511999999999');

  -- Item 2: Company A cannot forge mission status or filled_slots on INSERT/UPDATE
  v_err_caught := false;
  BEGIN
    EXECUTE format(
      'INSERT INTO public.missions (company_id, title, description, category, total_slots, status) VALUES (%L, %L, %L, %L, 1, %L)',
      v_company_a, 'Missao Forjada', 'Tentativa de criar missao ja aberta.', 'Dev', 'open'
    );
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: direct INSERT with status=open must be blocked';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET filled_slots = 1 WHERE id = v_mission_a;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: direct UPDATE of filled_slots must be blocked';

  v_err_caught := false;
  BEGIN
    UPDATE public.company_profiles SET verified = true WHERE profile_id = v_company_a;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: direct UPDATE of company_profiles.verified must be blocked';

  v_err_caught := false;
  BEGIN
    UPDATE public.profiles SET account_type = 'freelancer' WHERE id = v_company_a;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: changing profiles.account_type must be blocked';

  -- Correction 2: total_slots can change in draft, NOT after leaving draft
  UPDATE public.missions SET total_slots = 2 WHERE id = v_mission_a;
  UPDATE public.missions SET total_slots = 1 WHERE id = v_mission_a;

  -- Publish mission A via RPC
  PERFORM public.publish_mission(v_mission_a);

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET total_slots = 2 WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: total_slots must not be editable once mission leaves draft';

  -- Insert mission documents (1 contracted_only, 1 company_only)
  INSERT INTO public.mission_documents (mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, visibility)
  VALUES (v_mission_a, v_company_a, v_company_a::text || '/' || v_mission_a::text || '/briefing.pdf', 'briefing.pdf', 'application/pdf', 1024, 'contracted_only')
  RETURNING id INTO v_doc_public_to_contract;

  INSERT INTO public.mission_documents (mission_id, uploaded_by, storage_path, file_name, mime_type, size_bytes, visibility)
  VALUES (v_mission_a, v_company_a, v_company_a::text || '/' || v_mission_a::text || '/internal.pdf', 'internal.pdf', 'application/pdf', 1024, 'company_only')
  RETURNING id INTO v_doc_company_only;

  -- -------------------------------------------------------------------------
  -- ANON isolation tests
  -- -------------------------------------------------------------------------
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.role', 'anon', true);
  PERFORM set_config('request.jwt.claim.sub', '', true);
  SET LOCAL ROLE anon;

  SELECT count(*) INTO v_count FROM public.public_open_missions WHERE id = v_mission_a;
  ASSERT v_count = 1, 'FAIL: anon must see open mission in public_open_missions';

  v_err_caught := false;
  BEGIN
    SELECT count(*) INTO v_count FROM public.mission_private_details;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: anon must be denied access to mission_private_details';

  v_err_caught := false;
  BEGIN
    SELECT count(*) INTO v_count FROM public.user_contacts;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: anon must be denied access to user_contacts';

  -- Item 1: anon cannot execute SECURITY DEFINER RPCs
  v_err_caught := false;
  BEGIN
    PERFORM public.publish_mission(v_mission_a);
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: anon must not execute publish_mission';

  v_err_caught := false;
  BEGIN
    PERFORM public.select_freelancer_for_mission(v_mission_a, v_free_1);
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: anon must not execute select_freelancer_for_mission';

  -- -------------------------------------------------------------------------
  -- Freelancer 1 and 2 apply to Mission A
  -- -------------------------------------------------------------------------
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_free_1::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.mission_applications (mission_id, freelancer_id, cover_letter)
  VALUES (v_mission_a, v_free_1, 'Tenho interesse na missao A.');

  -- Non-contracted freelancer cannot read mission_private_details or mission_documents
  SELECT count(*) INTO v_count FROM public.mission_private_details WHERE mission_id = v_mission_a;
  ASSERT v_count = 0, 'FAIL: non-contracted freelancer must not read mission_private_details';

  SELECT count(*) INTO v_count FROM public.mission_documents WHERE mission_id = v_mission_a;
  ASSERT v_count = 0, 'FAIL: non-contracted freelancer must not read mission_documents';

  -- Freelancer cannot execute company RPC
  v_err_caught := false;
  BEGIN
    PERFORM public.select_freelancer_for_mission(v_mission_a, v_free_1);
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: freelancer must not call select_freelancer_for_mission';

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_2::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.mission_applications (mission_id, freelancer_id, cover_letter)
  VALUES (v_mission_a, v_free_2, 'Candidatura do freelancer 2.');

  -- -------------------------------------------------------------------------
  -- Item 3: Company A sees applicant name & avatar; Company B cannot
  -- -------------------------------------------------------------------------
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  SELECT count(*) INTO v_count
  FROM public.profiles
  WHERE id = v_free_1 AND display_name = 'Freelancer Um' AND avatar_path IS NOT NULL;
  ASSERT v_count = 1, 'FAIL: company_A must see applicant display_name and avatar_path';

  -- Company A still cannot see freelancer private contacts
  SELECT count(*) INTO v_count FROM public.user_contacts WHERE profile_id = v_free_1;
  ASSERT v_count = 0, 'FAIL: company_A must not see freelancer user_contacts';

  -- Item 4: Select freelancer 1 -> fills slot (1/1) -> mission becomes in_progress
  SELECT id INTO v_contract_1
  FROM public.select_freelancer_for_mission(v_mission_a, v_free_1);

  SELECT status, filled_slots INTO v_status, v_filled
  FROM public.missions WHERE id = v_mission_a;
  ASSERT v_status = 'in_progress'::public.mission_status AND v_filled = 1,
    'FAIL: full mission must transition to in_progress with filled_slots=1';

  -- Correction 2: After first hire, mission terms (title, description, budget, location, work_mode, deadline) are locked
  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET title = 'Novo Titulo Bloqueado' WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: title must be locked after first hire';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET description = 'Nova descricao bloqueada apos contratacao.' WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: description must be locked after first hire';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET budget_cents = 999900 WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: budget_cents must be locked after first hire';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET city = 'Rio de Janeiro' WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: city (location) must be locked after first hire';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET work_mode = 'onsite'::public.work_mode WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: work_mode must be locked after first hire';

  v_err_caught := false;
  BEGIN
    UPDATE public.missions SET deadline_at = now() + interval '60 days' WHERE id = v_mission_a;
  EXCEPTION WHEN OTHERS THEN v_err_caught := true; END;
  ASSERT v_err_caught, 'FAIL: deadline_at must be locked after first hire';

  -- Selecting freelancer 2 when full must fail
  v_err_caught := false;
  BEGIN
    PERFORM public.select_freelancer_for_mission(v_mission_a, v_free_2);
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: cannot select another freelancer when mission is full';

  -- Item 4: Cancel contract releases slot and reopens mission to 'open'
  PERFORM public.cancel_contract(v_contract_1, 'Cancelamento de teste para liberar vaga.');

  SELECT status, filled_slots INTO v_status, v_filled
  FROM public.missions WHERE id = v_mission_a;
  ASSERT v_status = 'open'::public.mission_status AND v_filled = 0,
    'FAIL: cancelling contract must release slot and reopen mission';

  -- Unique contract per freelancer per mission (cannot re-select free_1 after contract exists)
  v_err_caught := false;
  BEGIN
    PERFORM public.select_freelancer_for_mission(v_mission_a, v_free_1);
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: cannot create duplicate contract for same freelancer and mission';

  -- Select freelancer 2 for remaining tests (delivery, 7-day dispute gate, admin resolve)
  SELECT id INTO v_contract_1
  FROM public.select_freelancer_for_mission(v_mission_a, v_free_2);

  -- Item 5: Company cannot confirm completion before freelancer delivers
  v_err_caught := false;
  BEGIN
    PERFORM public.confirm_contract_completion(v_contract_1, 'Tentativa prematura.');
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: company must not confirm completion before freelancer delivery';

  -- Company B isolation checks (Item 3 & general)
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_company_b::text, true);
  SET LOCAL ROLE authenticated;

  SELECT count(*) INTO v_count FROM public.profiles WHERE id = v_free_2;
  ASSERT v_count = 0, 'FAIL: company_B must not see freelancer profile from company_A mission';

  SELECT count(*) INTO v_count FROM public.mission_private_details WHERE mission_id = v_mission_a;
  ASSERT v_count = 0, 'FAIL: company_B must not see company_A mission_private_details';

  SELECT count(*) INTO v_count FROM public.mission_contracts WHERE id = v_contract_1;
  ASSERT v_count = 0, 'FAIL: company_B must not see company_A contracts';

  -- Item 6: Storage DB ownership validation (spoofed path with company_B prefix + mission_A id)
  ASSERT NOT public.can_manage_mission_doc_object(v_company_b::text || '/' || v_mission_a::text || '/fake.pdf'),
    'FAIL: company_B must not manage mission-documents for mission owned by company_A even with own prefix';
  ASSERT NOT public.can_read_mission_doc_object(v_company_a::text || '/' || v_mission_a::text || '/briefing.pdf'),
    'FAIL: company_B must not read company_A mission-documents';

  -- -------------------------------------------------------------------------
  -- Item 5 & Item 6 as Freelancer 2 (contracted) vs Freelancer 1 (cancelled)
  -- -------------------------------------------------------------------------
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_1::text, true);
  SET LOCAL ROLE authenticated;

  -- Cancelled contract must NOT grant access to mission docs or deliverables
  ASSERT NOT public.can_read_mission_doc_object(v_company_a::text || '/' || v_mission_a::text || '/briefing.pdf'),
    'FAIL: freelancer with cancelled contract must not read mission-documents';
  ASSERT NOT public.can_upload_deliverable_object(v_mission_a::text || '/' || v_contract_1::text || '/' || v_free_1::text || '/spoof.pdf'),
    'FAIL: non-owning freelancer must not upload deliverable using spoofed path';

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_2::text, true);
  SET LOCAL ROLE authenticated;

  -- Contracted freelancer reads contracted_only doc, NOT company_only doc
  ASSERT public.can_read_mission_doc_object(v_company_a::text || '/' || v_mission_a::text || '/briefing.pdf'),
    'FAIL: contracted freelancer must read contracted_only document';
  ASSERT NOT public.can_read_mission_doc_object(v_company_a::text || '/' || v_mission_a::text || '/internal.pdf'),
    'FAIL: contracted freelancer must NOT read company_only document';
  ASSERT public.can_upload_deliverable_object(v_mission_a::text || '/' || v_contract_1::text || '/' || v_free_2::text || '/final.pdf'),
    'FAIL: contracted freelancer must be allowed to upload deliverable while active';

  -- Freelancer delivers work
  PERFORM public.deliver_contract(v_contract_1, 'Entrega concluida.');

  SELECT status INTO v_c_status FROM public.mission_contracts WHERE id = v_contract_1;
  ASSERT v_c_status = 'delivered'::public.contract_status,
    'FAIL: contract must be delivered, never auto-completed';

  -- Before 7 days, freelancer cannot open dispute on delivered contract
  v_err_caught := false;
  BEGIN
    PERFORM public.open_contract_dispute(v_contract_1, 'Sem retorno logo apos a entrega.');
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: freelancer must wait 7 days after delivery before opening dispute';

  -- Simulate 8 days elapsed as table owner, then retry as freelancer 2
  RESET ROLE;
  UPDATE public.mission_contracts
  SET delivered_at = now() - interval '8 days'
  WHERE id = v_contract_1;

  PERFORM set_config('request.jwt.claim.sub', v_free_2::text, true);
  SET LOCAL ROLE authenticated;

  PERFORM public.open_contract_dispute(v_contract_1, 'Sem confirmacao apos 7 dias da entrega.');

  SELECT status INTO v_c_status FROM public.mission_contracts WHERE id = v_contract_1;
  ASSERT v_c_status = 'disputed'::public.contract_status,
    'FAIL: contract must enter disputed status after 7-day wait';

  -- Item 5: authenticated user MUST NOT execute resolve_contract_dispute
  v_err_caught := false;
  BEGIN
    PERFORM public.resolve_contract_dispute(v_contract_1, 'confirm_completed', 'Tentativa de auto-resolucao.');
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: authenticated user must never execute resolve_contract_dispute';

  -- Server role (service_role) resolves the dispute and completes contract + mission
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.role', 'service_role', true);
  PERFORM set_config('request.jwt.claim.sub', '', true);
  SET LOCAL ROLE service_role;

  PERFORM public.resolve_contract_dispute(v_contract_1, 'confirm_completed', 'Validado pelo administrador do servidor.');

  RESET ROLE;
  SELECT status INTO v_c_status FROM public.mission_contracts WHERE id = v_contract_1;
  SELECT status INTO v_status FROM public.missions WHERE id = v_mission_a;
  ASSERT v_c_status = 'completed'::public.contract_status,
    'FAIL: service_role resolution must mark contract completed';
  ASSERT v_status = 'completed'::public.mission_status,
    'FAIL: mission must auto-complete when all slots finish';

  -- -------------------------------------------------------------------------
  -- Correction 1: revision_requested — company cannot cancel; freelancer can
  -- -------------------------------------------------------------------------
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.missions (company_id, title, description, category, work_mode, city, state, total_slots, deadline_at)
  VALUES (v_company_a, 'Missao Revisao', 'Descricao para testar cancelamento em revisao.', 'Dev', 'remote', 'Curitiba', 'PR', 1, now() + interval '15 days')
  RETURNING id INTO v_mission_rev;
  PERFORM public.publish_mission(v_mission_rev);

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_3::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.mission_applications (mission_id, freelancer_id, cover_letter)
  VALUES (v_mission_rev, v_free_3, 'Candidatura para teste de revisao.');

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  SELECT id INTO v_contract_rev
  FROM public.select_freelancer_for_mission(v_mission_rev, v_free_3);

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_3::text, true);
  SET LOCAL ROLE authenticated;

  PERFORM public.deliver_contract(v_contract_rev, 'Primeira entrega.');

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  PERFORM public.request_contract_revision(v_contract_rev, 'Ajustar layout final conforme briefing.');

  v_err_caught := false;
  BEGIN
    PERFORM public.cancel_contract(v_contract_rev, 'Empresa tentando cancelar em revisao.');
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: company must NOT cancel contract in revision_requested';

  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_3::text, true);
  SET LOCAL ROLE authenticated;

  PERFORM public.cancel_contract(v_contract_rev, 'Freelancer cancelando durante revisao.');

  RESET ROLE;
  SELECT status, filled_slots INTO v_status, v_filled FROM public.missions WHERE id = v_mission_rev;
  ASSERT v_status = 'open'::public.mission_status AND v_filled = 0,
    'FAIL: freelancer cancel in revision_requested must release slot and reopen mission';

  -- -------------------------------------------------------------------------
  -- Correction 3: expired deadline_at hides mission from feed and blocks apply/hire
  -- -------------------------------------------------------------------------
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.missions (company_id, title, description, category, work_mode, city, state, total_slots, deadline_at)
  VALUES (v_company_a, 'Missao Prazo', 'Descricao para testar expiracao de prazo.', 'QA', 'remote', 'Recife', 'PE', 1, now() + interval '5 days')
  RETURNING id INTO v_mission_exp;
  PERFORM public.publish_mission(v_mission_exp);

  -- Pending application created while still valid
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_free_2::text, true);
  SET LOCAL ROLE authenticated;

  INSERT INTO public.mission_applications (mission_id, freelancer_id, cover_letter)
  VALUES (v_mission_exp, v_free_2, 'Candidatura antes do prazo expirar.');

  -- Expire mission deadline as owner
  RESET ROLE;
  UPDATE public.missions SET deadline_at = now() - interval '1 hour' WHERE id = v_mission_exp;

  -- anon must NOT see expired mission in view or table
  PERFORM set_config('request.jwt.claim.role', 'anon', true);
  PERFORM set_config('request.jwt.claim.sub', '', true);
  SET LOCAL ROLE anon;

  SELECT count(*) INTO v_count FROM public.public_open_missions WHERE id = v_mission_exp;
  ASSERT v_count = 0, 'FAIL: anon must not see expired mission in public_open_missions';
  SELECT count(*) INTO v_count FROM public.missions WHERE id = v_mission_exp;
  ASSERT v_count = 0, 'FAIL: anon must not see expired mission in missions';

  -- non-participant authenticated freelancer must NOT see expired mission or apply
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_free_1::text, true);
  SET LOCAL ROLE authenticated;

  SELECT count(*) INTO v_count FROM public.public_open_missions WHERE id = v_mission_exp;
  ASSERT v_count = 0, 'FAIL: authenticated non-participant must not see expired mission in view';
  SELECT count(*) INTO v_count FROM public.missions WHERE id = v_mission_exp;
  ASSERT v_count = 0, 'FAIL: authenticated non-participant must not see expired mission in missions';

  v_err_caught := false;
  BEGIN
    INSERT INTO public.mission_applications (mission_id, freelancer_id, cover_letter)
    VALUES (v_mission_exp, v_free_1, 'Tentativa apos o prazo.');
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: applying to an expired mission must be blocked';

  -- company must NOT select even an already-pending application after deadline expires
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  v_err_caught := false;
  BEGIN
    PERFORM public.select_freelancer_for_mission(v_mission_exp, v_free_2);
  EXCEPTION WHEN OTHERS THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: selecting a candidate on an expired mission must be blocked';

  -- -------------------------------------------------------------------------
  -- Correction 4: auth.role() enforces service_role on protected paths
  -- -------------------------------------------------------------------------
  RESET ROLE;
  PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
  PERFORM set_config('request.jwt.claim.sub', v_company_a::text, true);
  SET LOCAL ROLE authenticated;

  ASSERT auth.role() = 'authenticated', 'FAIL: auth.role() must reflect authenticated role';
  v_err_caught := false;
  BEGIN
    UPDATE public.company_profiles SET verified = true WHERE profile_id = v_company_a;
  EXCEPTION WHEN insufficient_privilege OR SQLSTATE '42501' THEN
    v_err_caught := true;
  END;
  ASSERT v_err_caught, 'FAIL: authenticated role must not flip company_profiles.verified';

  RESET ROLE;
  RAISE NOTICE 'ALL STAGE 3 NEGATIVE RLS & STATE-MACHINE ASSERTIONS PASSED.';
END $$;

ROLLBACK;
