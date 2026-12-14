# Portal interno RAFAHMED

Versão de homologação independente. Usar somente dados fictícios. Esta aplicação não compartilha cookies, usuários, serviços ou tabelas com o sistema clínico. Não substituir o processo de produção por este servidor.

## Teste isolado

Use Python 3.12 e o diretório portal como raiz. Use um ambiente virtual separado. Para o navegador, use HTTPS de homologação com certificado confiável e um único processo com volume privado persistente. O cookie de sessão exige HTTPS. Não use o servidor de desenvolvimento na internet.

```sh
python -m pip install -r requirements.txt
python -m unittest -v
export PORTAL_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m flask --app portal:create_app init-portal paulo@example.org
```

A inicialização pede senha e cria o primeiro administrador em instance/portal.sqlite. Mantenha o segredo fora do Git e estável entre execuções. A entrada WSGI é portal:create_app(). O ambiente de homologação deve ser restrito a testadores.

1. Em /entrar, use o administrador de teste e cadastre duas instituições.
2. Gere um convite de gestor para cada instituição e um de profissional. Em navegadores distintos, abra /ativar com cada código, e-mail e senha de teste. O código expira em 24 horas, fica armazenado apenas como resumo criptográfico e é invalidado ao uso. Não há envio externo.
3. Como gestor, convide um participante e registre uma campanha. Como participante, solicite consulta. Confira que o gestor só vê os pedidos institucionais.
4. Como administrador, atribua o pedido a um profissional. Confira a agenda e o acompanhamento do participante. O horário é o de Brasília. A agenda verifica intervalos sobrepostos para cada profissional e para o participante em consultas.
5. Teste desligamento e reativação. O vínculo anterior não recupera automaticamente a sessão. Confira o histórico de ativações, desligamentos e reativações.

## Limites

A tabela outbox registra apenas o número do pedido e o estado do envio. Não há remetente SMTP ou entrega automática. A pesquisa de cadastros exibe até 200 resultados por filtro. O modelo utiliza um vínculo por conta. Convites, contas e agendas são exclusivos desta versão. A conta inicial não migra credenciais existentes.

Antes de uso operacional, integrar ao provedor de identidade com recuperação e segundo fator, limitar tentativas, definir tratamento de dados e prazos de retenção, validar acesso por função e instituição, migrar para banco gerenciado com backup testado, revisar disponibilidade e desligamentos, implementar entrega de notificações com tentativas e controle de duplicação, e testar em homologação HTTPS. Contratos, planilhas e relatórios de NR-1 do protótipo ainda não foram migrados para este servidor.

## Integração com o aplicativo

A opção RAFAH_PORTAL_STAGE fica desativada por padrão. Não habilitar no serviço de produção. Na homologação restrita, usar a raiz do repositório com o ambiente Flask do aplicativo existente. Definir PORTAL_DATABASE_URL para uma base PostgreSQL vazia exclusiva, com credenciais diferentes das do sistema clínico, e PORTAL_SECRET para um segredo exclusivo. A inicialização usa somente o esquema rafah_portal. Não apontar para o banco de produção.

No servidor de homologação, definir RAFAH_PORTAL_STAGE=1 e executar uma vez:

    python -m flask --app portal.portal:create_app init-portal paulo@example.org

Iniciar o processo normal do app. O link em /login aparece quando a integração está habilitada. O endereço inicial é /portal/ e os convites são aceitos em /portal/ativar. A aplicação mantém as credenciais e cookies do portal separados da sessão clínica. Não há migração nem autenticação compartilhada.

Para desligar o portal, remover RAFAH_PORTAL_STAGE do ambiente e reiniciar. Não apagar o banco. O teste SQLite exige SQLite 3.35 ou posterior. Para repetir o teste PostgreSQL em uma base de teste nova e descartável, definir PORTAL_TEST_URL e executar python -m unittest -v dentro de portal. Nunca usar credenciais reais em testes.

## Diretório de instituições

Para bases de homologação já inicializadas, execute o comando Flask upgrade-directory antes de iniciar a nova versão. Ele acrescenta a tabela de vínculos no banco do portal. Em novas bases init-portal já inclui a tabela. O administrador pode consultar os códigos em Instituições e vínculos. O vínculo é uma referência, sem sincronização automática e sem login compartilhado.

Em homologação restrita, configure PORTAL_DIRECTORY_URL com uma conexão PostgreSQL privada de leitura para a base de testes, limitada a id e name de public.companies. Mantenha o mesmo diretório de origem. Não conceda acesso a contas, senhas, códigos de acesso ou dados assistenciais. Use um usuário restrito e conexão TLS verificada. Não inclua URLs com credenciais em comandos ou no Git.

    python -m flask --app portal.portal:create_app link-company 42 --kind Empresa

A consulta é uma prévia. Valide nome e tipo antes de repetir com --apply. Para uma instituição local preexistente use também --existing com o ID local conferido. Não associe instituições apenas por semelhança de nome. É possível escolher Igreja explicitamente. O vínculo não modifica a tabela de origem nem importa colaboradores. Uma divergência exige revisão manual.

## Agenda com duração e equipe

Para uma base de homologação já existente, pare as gravações e execute
`python -m flask --app portal:create_app upgrade-agenda` dentro da pasta portal
com as variáveis da homologação. O comando cria somente a tabela booking e
pode ser repetido. Em uma base vazia use init-portal. Não use o banco clínico.

Cada atividade ocupa de 5 a 480 minutos. A sugestão inicial e a duração
presumida para agendamentos anteriores são 60 minutos. Revise os horários
anteriores antes de agendar. Horários contíguos são aceitos. Treinamentos
permitem vários profissionais. Cada profissional selecionado vê a atividade
na própria agenda. A atribuição não dispara avisos externos.

Antes de liberar, rode a suíte sobre PostgreSQL descartável com PORTAL_TEST_URL.
Valide a migração e duas reservas simultâneas em homologação restrita.
