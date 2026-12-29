# G.W. (Guild Work) — Banco, Storage e RLS (Etapa 3)

> **Importante:** Nenhum SQL deste diretório foi executado automaticamente.
> Avaliações, XP, chat e notificações serão adicionados em novas migrations nas **Etapas 8 e 9**.

## Estrutura
- `migrations/` — migrations versionadas (aplicar em ordem crescente):
  1. `202612290001_enums_and_profiles.sql`
  2. `202612290002_missions_and_privacy.sql`
  3. `202612290003_applications_contracts_and_rpcs.sql`
  4. `202612290004_rls_and_storage.sql`
- `rollbacks/` — scripts espelho (executar em ordem inversa):
  1. `202612290004_rls_and_storage_down.sql`
  2. `202612290003_applications_contracts_and_rpcs_down.sql`
  3. `202612290002_missions_and_privacy_down.sql`
  4. `202612290001_enums_and_profiles_down.sql`
- `tests/rls_isolation_negative_tests.sql` — suíte transacional com `ROLLBACK` automático ao final (valida isolamento entre contas, `anon`, colunas protegidas, RPCs `SECURITY DEFINER`, liberação de vaga, trava de 7 dias para disputa, resolução restrita a `service_role` e posse no Storage validada no banco).

## Como aplicar
Em desenvolvimento/staging via Supabase CLI:
```bash
supabase db push
```
Ou manualmente no SQL Editor do Supabase executando os arquivos `0001` → `0004` em sequência.

Antes de aplicar em produção: gere backup/snapshot (`pg_dump` ou PITR) e rode a suíte negativa em staging.

## Como reverter
Execute os arquivos em `rollbacks/` na ordem inversa (`0004_down` → `0001_down`).
Os scripts de rollback **não** apagam buckets com arquivos automaticamente para evitar perda acidental. Em produção com dados reais, prefira criar uma nova migration corretiva para frente.

## Como testar concorrência nas vagas (staging)
Após aplicar as migrations em staging, crie uma missão com `total_slots = 2`, 5 candidaturas `pending` de freelancers distintos, e dispare 5 chamadas paralelas (`Promise.all`) para `select_freelancer_for_mission`.
- Resultado esperado: exatamente **2** chamadas criam contrato (`filled_slots = 2`, `status = 'in_progress'`); as outras **3** retornam erro (`mission_not_open_for_selection` ou `slots_exhausted`).

## Regras principais
- Apenas `freelancer` e `company`, imutáveis após o cadastro.
- Zero pagamentos reais (campos de orçamento são informativos).
- Sem confirmação automática: após **7 dias** da entrega (`delivered_at`), o freelancer pode abrir disputa via `open_contract_dispute`. Somente o servidor (`service_role`) pode resolver a disputa via `resolve_contract_dispute`.
- Ao cancelar contrato em `active`/`revision_requested` (`cancel_contract`), a vaga é liberada e a missão em `in_progress` reabre para `open` (se o prazo não expirou).
- Toda função `SECURITY DEFINER` tem `search_path = public, pg_temp`, valida `auth.uid()`, papel, posse e status, e revoga `EXECUTE` de `PUBLIC` e `anon`.
- Flags internas de transação (`app.allow_mission_rpc` e `app.allow_contract_rpc`) são resetadas para `'0'` imediatamente após o `UPDATE` protegido dentro de cada RPC.
