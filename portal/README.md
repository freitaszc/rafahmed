# Portal institucional RAFAHMED

Aplicação Flask separada do sistema clínico, montada em `/portal` no app existente somente quando ativada por variável de ambiente. Não compartilha banco, tabelas, usuários, segredo ou cookies com a área clínica. O `/login` clínico não muda.

**Situação desta versão:** preparada para homologação e para um modo de produção próprio, **desligado por padrão**. Nada foi publicado. Ativar em produção somente após homologação HTTPS com dados sintéticos, confirmação do serviço oficial no Render e revisão desta PR.

## O que existe

| Bloco | Módulo | Situação |
|---|---|---|
| 03 | Modo de produção (`RAFAH_PORTAL_MODE=production`) com validação de configuração, migrações versionadas, teste de inicialização, montagem que nunca derruba o site, cookies Secure/HttpOnly, CSRF, expiração absoluta (12 h) e por inatividade (30 min), encerramento e revogação de sessões, limite de tentativas, recuperação de senha por link de uso único (30 min), TOTP obrigatório para administração e profissionais, auditoria sem dados sensíveis, HTTPS obrigatório com HSTS | Implementado e testado |
| 04 | Perfis administração RAFAHMED, profissional, gestor institucional e participante; convites individuais de uso único com expiração (24 h); confirmação de identidade e função antes de convidar profissional; cancelamento de convites; desligamento, reativação e revogação de sessões com auditoria; pesquisa por pessoa e por instituição; gestor restrito à própria instituição em todas as rotas, filtros, convites, importação e exportação | Implementado e testado |
| 05 | Instituições Empresa e Igreja; unidades, setores e grupos (empresa); programas Comunhão, Servir e PastoreAR (igreja, criados automaticamente e únicos permitidos); contratos com vigência, responsável, serviços e limite opcional por serviço; importação CSV/XLSX com prévia, validação e duplicidades, gerando convites | Implementado e testado |
| 06 | Pedidos com protocolo (RM + número), data, responsável, estados Recebido, Em análise, Agendado, Concluído e Cancelado e histórico; gestor não vê consultas individuais; profissional vê só o que lhe foi atribuído; agenda em America/Sao_Paulo com duração, bloqueios de indisponibilidade, um responsável por consulta e um ou mais profissionais por atividade institucional, reagendamento, cancelamento e bloqueio transacional de sobreposição; proteção contra envio duplicado | Implementado e testado |
| 07 | Outbox com entrega assíncrona (`portal-send`), até 5 tentativas com espera progressiva, deduplicação, registro de cada tentativa, falhas visíveis e reenvio no painel; conteúdo mínimo (protocolo e link autenticado); backend `dryrun` padrão e SMTP configurável com lista de destinatários permitidos; links de WhatsApp sem número (o usuário escolhe o contato) e opção de copiar | Implementado e testado; envio real não ativado |
| 08 | Pesquisa de ambiente de trabalho | **Desativada.** `PORTAL_SURVEY_ENABLED=1` impede o portal de iniciar. Ver pendências |
| 09 | Página pública de direitos do titular com protocolo de alta entropia mostrado uma vez (só o resumo SHA-256 é salvo), consulta que mostra apenas a situação, análise humana no painel da administração, alternativa sem código pelo contato público | Implementado e testado |
| 10 | Painel agregado por instituição (participantes por unidade, pedidos institucionais por estado, total mensal de atendimentos individuais) com supressão de grupos menores que 5 e supressão complementar; exportação CSV com as mesmas permissões | Implementado e testado; indicadores da pesquisa pendentes |

## Variáveis de ambiente

| Variável | Homologação | Produção | Observação |
|---|---|---|---|
| `RAFAH_PORTAL_STAGE=1` | sim | **não** | Liga a homologação. Não usar junto com o modo de produção |
| `RAFAH_PORTAL_MODE=production` | não | sim | Liga o modo de produção. Qualquer outro valor é recusado |
| `PORTAL_DATABASE_URL` | sim | sim | PostgreSQL exclusivo do portal (esquema `rafah_portal`). Recusado se for o mesmo banco de `DATABASE_URL` |
| `PORTAL_SECRET` | sim | sim | 32+ caracteres, diferente de `APP_SECRET_KEY`. Guardar no cofre do ambiente |
| `PORTAL_BASE_URL` | recomendado | sim | Endereço HTTPS público do portal, ex.: `https://www.rafahmed.com.br/portal`. Usado nos links das mensagens |
| `PORTAL_NOTIFY_TO` | opcional | sim | Caixa da central. Padrão `rafahmedbr@gmail.com`; validar antes com `portal-send-test` |
| `PORTAL_MAIL_BACKEND` | `dryrun` | `dryrun` ou `smtp` | `dryrun` não envia nada e marca como simulado |
| `PORTAL_SMTP_HOST`, `PORTAL_SMTP_PORT` (587), `PORTAL_SMTP_USER`, `PORTAL_SMTP_PASSWORD`, `PORTAL_MAIL_FROM` | não | se `smtp` | Credenciais exclusivas do portal |
| `PORTAL_MAIL_ALLOW` | recomendado | opcional | Lista de domínios ou e-mails permitidos (ex.: caixa de teste). Fora da lista, a entrega falha visivelmente |
| `PORTAL_PROXY_HOPS` | não | opcional | Número de proxies confiáveis à frente do app (padrão 1) |

O modo de produção recusa: banco SQLite ou igual ao clínico, segredo curto ou igual ao do app, `PORTAL_BASE_URL` sem HTTPS, debug ativo (`FLASK_DEBUG=1`), segundo fator desligado, cookies sem Secure/HttpOnly, migrações pendentes e ausência de administrador. Nesses casos o erro é registrado no log como `Portal institucional desativado nesta inicialização`, o portal não é montado (`/portal` responde 404, o link some do `/login`) e o site clínico segue normal.

## Ativar em homologação

Ambiente restrito com HTTPS, PostgreSQL novo e vazio, credenciais próprias e somente dados sintéticos.

```sh
python -m pip install -r requirements.txt -r portal/requirements.txt
export PORTAL_DATABASE_URL=...   # pelo cofre do ambiente
export PORTAL_SECRET=...         # pelo cofre do ambiente
python -m flask --app portal.portal:create_app migrate-portal
python -m flask --app portal.portal:create_app init-portal admin.homologacao@example.org --name "Administração RAFAHMED"
python -m flask --app portal.portal:create_app portal-status
# no serviço: RAFAH_PORTAL_STAGE=1 e reiniciar
```

O primeiro acesso de administração e de profissionais cadastra o aplicativo autenticador (TOTP). Fluxo sugerido: cadastrar uma empresa e uma igreja fictícias (a igreja já recebe Comunhão, Servir e PastoreAR), contrato fictício, convites de gestor, participante e dois profissionais, os cinco pedidos de referência e agendamentos com sobreposição.

## Ativar em produção

1. Confirmar o serviço oficial no Render (domínio, repositório, ramo e último deploy) e se `main` publica automaticamente. Não criar serviço duplicado nem alterar DNS.
2. Criar um PostgreSQL exclusivo do portal, com usuário próprio, e configurar as variáveis acima no cofre do serviço, **sem** `RAFAH_PORTAL_MODE` ainda.
3. Fazer o deploy pelo fluxo existente. Com a variável ausente, nada muda no site.
4. No console do serviço: `migrate-portal`, depois `init-portal` (abaixo), depois `portal-status`.
5. Definir `RAFAH_PORTAL_MODE=production` e reiniciar. Conferir `/`, `/login` (200, com o link do portal), `/portal/entrar` e o login do administrador com segundo fator, sem abrir telas clínicas.
6. Configurar o worker de notificações (cron do Render ou worker): `python -m flask --app portal.portal:create_app portal-send` a cada minuto, ou `portal-send --loop 60`. Em `dryrun`, nada sai.
7. Para envio real: definir `PORTAL_MAIL_BACKEND=smtp` e as credenciais, executar `portal-send-test rafahmedbr@gmail.com` e `portal-send`, e confirmar o recebimento na caixa antes de liberar.

## Primeiro administrador por canal seguro

Somente pelo console do serviço (shell do Render), nunca por chat ou e-mail:

```sh
python -m flask --app portal.portal:create_app init-portal email-institucional@dominio --name "Administração RAFAHMED"
```

A senha é pedida no terminal (não passar `--password` em produção, para não ficar no histórico). O segundo fator é cadastrado no primeiro acesso. Se o administrador perder o autenticador: `reset-totp email` no mesmo console, após conferir a identidade. Profissionais (Dra. Muriel, Dr. Samuel, Dra. Priscilla) são convidados pela administração somente depois que a equipe confirmar identidade, função e registro; o formulário exige essa confirmação. Perfis de gestão não recebem perfil profissional.

## Backup e restauração

```sh
pg_dump --schema=rafah_portal --format=custom --no-owner -f portal-AAAAMMDD.dump "$PORTAL_DATABASE_URL"
# restauração em banco isolado e vazio:
pg_restore --no-owner -d "$URL_DO_BANCO_ISOLADO" portal-AAAAMMDD.dump
python -m flask --app portal.portal:create_app portal-status
```

O teste `test_backup.py` faz o ciclo completo (backup, remoção do esquema, restauração, login e novo pedido) em PostgreSQL descartável. Guardar os arquivos de backup fora do repositório, com acesso restrito. Testar a restauração antes da liberação e periodicamente.

## Reversão

Remover `RAFAH_PORTAL_MODE` (ou `RAFAH_PORTAL_STAGE`) do ambiente e reiniciar. O portal deixa de ser montado, o link some do `/login` e o site clínico continua igual. Não apagar o banco do portal. Para voltar o código, reverter o merge pelo fluxo normal; as migrações só acrescentam tabelas e colunas no esquema `rafah_portal`.

## Testes

```sh
python -m pip install -r portal/requirements.txt
python -m unittest discover -s portal -p 'test_*.py' -v
PORTAL_TEST_URL=postgresql://...banco-descartavel... python -m unittest discover -s portal -p 'test_*.py' -v
```

Com `PORTAL_TEST_URL`, cada teste recria o esquema `rafah_portal` do banco indicado: usar **apenas** um banco descartável. `test_app_import.py` importa o `app.py` completo com SQLite temporário e chaves fictícias (sem `instance/web.db`) e confere `/login` 200 com o portal desligado, ligado, com configuração inválida e com banco fora do ar; ele é ignorado se as dependências do app clínico não estiverem instaladas. Nenhum teste envia mensagens reais.

## Comandos

`migrate-portal`, `portal-status`, `init-portal`, `reset-totp`, `portal-send`, `portal-send-test`, `link-company` (vínculo com o diretório de homologação, ver abaixo) e `upgrade-directory` (equivale a `migrate-portal`).

## Diretório de instituições (homologação)

`PORTAL_DIRECTORY_URL` aponta para uma conexão PostgreSQL de leitura limitada a `id` e `name` de `public.companies` da base de testes. `link-company 42 --kind Empresa` mostra a prévia; repetir com `--apply` grava o vínculo no portal. Não associar por semelhança de nome, não importar colaboradores e não conceder acesso a contas ou dados assistenciais.

## Critério de privacidade dos relatórios

Grupos com 1 a 4 pessoas aparecem como "dados insuficientes". Quando apenas um grupo é ocultado e o total é exibido, o menor grupo seguinte também é ocultado. Atendimentos individuais aparecem apenas como total mensal da instituição, sem divisão por pessoa, unidade ou especialidade, e somente com 5 ou mais. Este critério precisa ser validado pelo responsável de privacidade antes de liberar relatórios.

## Pendências

- **Publicação:** não realizada. Falta confirmar o serviço oficial no Render e o fluxo de deploy de `main`.
- **Pesquisa de ambiente de trabalho (bloco 08):** sem o instrumento aprovado e o manual de cálculo, não há questões, escalas ou escores no servidor. Nenhuma equivalência com COPSOQ é anunciada.
- **Relatórios técnicos (bloco 10):** dimensões, prioridades, evolução, PDF, inventário NR-1/GRO/PGR/AEP/NR-17 e plano de intervenção dependem da pesquisa e de revisão técnica.
- **Privacidade (bloco 09):** mapa de finalidades, bases legais, prazos de retenção e descarte para revisão do responsável; critério de supressão a validar.
- **Notificações:** envio real só após validar a caixa `rafahmedbr@gmail.com` com `portal-send-test`. WhatsApp automático não implementado (exige integração oficial e autorização); hoje há abertura individual com mensagem mínima e cópia.
- **Site e celular (bloco 11):** PWA e revisão de acessibilidade do portal não feitas; o portal não usa cache offline (`Cache-Control: no-store`).
- **Segredo TOTP:** guardado em texto no banco exclusivo do portal; considerar cifragem com chave do cofre.
- **Quantidade de pedidos:** o protocolo usa o número sequencial do pedido (RM + número).
- **XLSX em produção:** `openpyxl` está em `portal/requirements.txt`; se o serviço instala só o `requirements.txt` da raiz, acrescentá-lo lá ou usar CSV.
- Revogar sessões de quem convidou invalida os convites pendentes que essa pessoa gerou (comportamento intencional).
