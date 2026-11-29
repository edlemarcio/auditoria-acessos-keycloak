# Homologação: etapa W6

Etapa W6 da PROPOSTA_WEB (§11): acessibilidade, testes ponta a ponta, carga, pentest, revisão do RIPD, restauração de
backup e rotação de chaves. Critérios de aceite: zero achado crítico ou alto no pentest; WCAG 2.2 AA sem pendência
bloqueante; SUS ≥ 75.

**Situação:** a parte técnica está feita e passou. Os critérios que dependem de pessoas e de terceiros ficam com os
responsáveis da proposta, com roteiro e insumos prontos:

* SUS e teste com usuários: designer;
* pentest externo: segurança da informação;
* aprovação do RIPD: encarregado de dados.

| Item | Resultado | Onde |
| --- | --- | --- |
| Restauração de backup | 36/36 | `tests/restauracao.py`, §1 |
| Rotação de chaves | incluída nos 36 | `tests/restauracao.py`, §2 |
| Pentest interno automatizado | 28/28; 8 achados corrigidos, nenhum crítico ou alto aberto | `tests/seguranca.py`, §3 |
| Dependências e SAST | sem vulnerabilidade conhecida em produção; 2 críticas em dependência de desenvolvimento (vitest) corrigidas | §3.3 |
| WCAG 2.2 AA (automatizado) | 0 violação axe; reflow, espaçamento de texto e foco em todas as telas, nos dois temas | `web/e2e/wcag22.spec.ts`, `aceite_wcag22.spec.ts`, §4 |
| Carga concorrente | 9/9: 20 analistas em 500 mil eventos, dashboard p95 0,22 s (era 18 s antes da correção) | `tests/carga_concorrente.py`, §5 |
| Regressão W-0 a W5 | todas aprovadas | §6 |
| Revisão do RIPD | insumo entregue ao encarregado | `docs/RIPD_REVISAO_W6.md` |
| Teste com usuários (SUS ≥ 75) | **a fazer, com pessoas** | `docs/ROTEIRO_TESTE_USUARIOS.md` |
| Pentest externo | **a fazer, antes da produção** | §3.4 |

## 1. Restauração de backup

O procedimento está em [OPERACAO_CHAVES_E_BACKUP.md](OPERACAO_CHAVES_E_BACKUP.md) e as ferramentas em
`infra/backup.py`. O teste usa como origem o banco do modo vault (`auditor_w0b`) e o Vault da stack. Restaura num banco
e num Vault novos (contêiner próprio, porta 8210), sem tocar a origem.

| Verificação | Resultado |
| --- | --- |
| Backup do banco (`pg_dump -Fc`) e do Vault, com SHA-256 de cada parte | 4,8 MB + 152 KB em 10,9 s |
| Parte corrompida (um byte trocado) | restauração recusada antes de tocar em qualquer coisa |
| O banco sozinho revela algo? | não: dump em texto sem o CPF do alvo; as 14 DEKs estão todas envolvidas pelo Vault |
| Vault restaurado sem a chave de abertura | sobe selado; nem o token raiz decifra (HTTP 503) |
| Restauração com a chave de abertura | **RTO de 5,9 s** (banco em 3,5 s) |
| Contagens das 44 tabelas, cabeças das 8 cadeias da trilha, selos e eventos cifrados | idênticos aos da origem; cadeias conferem |
| Pacote gerado pelo ambiente restaurado (chaveiro e assinador no Vault restaurado) | verificado offline com `--recalcular`; **mesma raiz Merkle** e mesmos arquivos de conteúdo de um pacote da origem |
| Chaveiro fora do ar | exportação falha fechado, sem recurso a chave local |
| Chaveiro derrubado no meio de uma coleta | 189 fatias voltam à fila com o cursor, nenhuma falha, worker de pé; com o chaveiro de volta, a coleta termina |

## 2. Rotação de chaves

Os comandos são `python -m auditor rotacionar --chave kek|segredos|historico|assinatura [--aposentar]`, executados pelo
Operador do Vault. Ele tem o token da política `rotacao` e o papel de banco `kc_rotacao`. O teste roda no Vault
restaurado, para não girar as chaves da stack.

| Verificação | Resultado |
| --- | --- |
| Token do Operador do Vault | não decifra, não gera DEK, não assina (403, 403, 403) |
| KEK v1 → v2 → v3 | as 16 DEKs re-envolvidas pelo `rewrap` do Vault a cada rotação; ninguém vê a DEK |
| Eventos | **não recifrados** (mesmo MD5 do conteúdo cifrado antes e depois) |
| Trilha | cada re-envolvimento registrado na cadeia da investigação; as cadeias continuam íntegras |
| Pacote depois da rotação | verifica e tem a mesma raiz Merkle |
| Segredos dos service accounts e histórico de identidade | re-envolvidos; o segredo entregue é o mesmo de antes |
| Aposentar versões antigas com linha ainda na versão antiga | recusado |
| Depois de aposentar | o envelope do backup anterior à rotação não abre mais. Por isso só se aposenta depois de expirada a retenção de 35 dias |
| K_assinatura v1 → v2 | v2 publicada, v1 com `aposentada_em`: o pacote novo (v2) verifica, o antigo (v1, carimbado antes) continua verificando, e uma assinatura v1 carimbada **depois** da rotação é recusada |

K_alvo e K_historico-hmac (HMAC) giram com recálculo, a cada dois anos, e ficam fora deste comando (§5.3).

## 3. Pentest interno

`tests/seguranca.py` roda contra a API integrada. As rotas são enumeradas da própria aplicação (83 rotas), então rota
nova entra no teste sozinha. **Não substitui o pentest externo** previsto antes da produção (§9).

### 3.1 O que é testado

1. Todas as rotas sem sessão.
2. IDOR em todas as rotas com id (investigação, pacote, pedido, notificação, verificação, link de download), com dois
   usuários sem designação.
3. CSRF em todas as rotas de escrita.
4. Cabeçalhos de segurança, cookie, CORS, TRACE e documentação da API em produção.
5. Redirecionamento aberto no login, cookie adulterado e cookie depois do logout.
6. Entradas hostis em todos os filtros de eventos (SQL, aspas, NUL, Unicode, 5.000 caracteres, cursor forjado).
7. Uploads hostis: corpo acima de 2 GB, não-zip, zip vazio, nomes com `../`, bomba de compressão de 4 GiB, bomba de
   XML no XLSX.
8. Limites de requisição por usuário.

### 3.2 Achados e correções

| # | Achado | Severidade | Correção |
| --- | --- | --- | --- |
| 1 | `/auth/logout-canal` (logout pelo canal de retorno do IdP) quebrava ao ler o corpo, porque faltava o `python-multipart`: o logout feito no Keycloak não encerrava as sessões do BFF | Média | Corpo lido sem a dependência, com limite de 16 KB; token inválido responde 400 |
| 2 | Sem limite de requisições por usuário, nem nas verificações e pacotes (exigido no §9) | Média | 600 requisições/min por usuário (429 com `Retry-After`, alerta no SIEM); 10 verificações e 10 pacotes por hora, contados no banco (valem para todas as instâncias da API); 2 verificações e 1 pacote mascarado em andamento |
| 3 | Uploads de verificação órfãos (pedido interrompido ou worker caído) ficavam em disco, e podiam ser pacotes sem máscara | Média | Faxina do worker apaga órfãos a cada minuto; pedidos parados há mais de 1 h viram "falhou" |
| 4 | NUL (`\x00`) nos filtros de eventos e data malformada em `de`/`ate` davam erro 500; cursor `apos` forjado também | Baixa | Filtros validados (tamanho, caracteres de controle, data ISO, cursor) com 422 sem eco; NUL na query recusado com 400 em qualquer rota |
| 5 | `volta` do login aceitava `/\host` e variantes, que alguns navegadores tratam como `//host` | Baixa | Só caminho relativo, sem `\`, sem controles, sem esquema, também depois de decodificar |
| 6 | Cabeçalhos: faltavam `base-uri`, `form-action`, `Permissions-Policy`, COOP/CORP e HSTS; o servidor anunciava `uvicorn` | Baixa | Acrescentados (HSTS em HTTPS); cabeçalho `server` removido |
| 7 | `/api/docs` e `/api/openapi.json` públicos | Baixa | Desligados em produção (`AUDITOR_AMBIENTE=producao`) |
| 8 | Leitura do XLSX no verificador sem limite de tamanho por parte e aceitando DTD | Baixa | Partes XML com limite de 512 MB e taxa de compressão; DTD e entidades recusadas (bomba de XML, XXE) |

Não houve IDOR, rota aberta, falha de CSRF nem injeção de SQL. As 32 montagens de SQL que o bandit aponta (B608) foram
revisadas: só nomes de coluna fixos no código entram no texto, e todo valor vem de placeholder.

### 3.3 Dependências e análise estática

| Ferramenta | Resultado |
| --- | --- |
| `pip-audit` (servidor, `requirements.txt`) | nenhuma vulnerabilidade conhecida |
| `pip-audit --require-hashes` (verificador, `requirements.lock`) | nenhuma vulnerabilidade conhecida |
| `npm audit --omit=dev` (o que vai para o navegador) | 0 |
| `npm audit` (desenvolvimento) | 2 críticas e 1 moderada no `vitest` 3 (tinypool e @vitest/mocker); corrigidas com o `vitest` 5; 0 depois |
| `bandit` | 1 alto (SHA-1 do ESSCertID v1, exigido pela RFC 2634, marcado `usedforsecurity=False`), 1 `assert` trocado por verificação explícita, B608 revisado (acima) |

### 3.4 Para o pentest externo

Escopo sugerido: BFF e API (ASVS L2), fluxo OIDC com o realm dedicado, upload de verificação, worker de pacotes,
chaveiro e assinador (mTLS), e a CLI de produção. Limitações conhecidas a informar:

* o logout pelo canal de retorno não foi exercitado de ponta a ponta na stack local, porque o Keycloak em contêiner
  não alcança a API em `localhost`; o caminho negativo (token inválido) está testado;
* o assinador usa HTTP com segredo compartilhado na stack local;
* o CPF vai em query string na Admin API dos Keycloaks auditados (§9).

## 4. Acessibilidade (WCAG 2.2 AA)

### 4.1 O que é automatizado

| Critério | Como | Cobertura |
| --- | --- | --- |
| Tudo o que o axe-core mede (2.0/2.1/2.2 A e AA, incluindo 2.5.8 Tamanho do alvo) | `semViolacoes` | as 44 telas e estados dos dublês e as telas de análise, pacotes, verificação e comparação com dados reais, nos dois temas |
| 1.4.10 Reflow | 320 px: sem rolagem horizontal da página (tabela rola dentro do próprio contêiner) | idem |
| 1.4.12 Espaçamento de texto | linha 1,5, parágrafo 2×, letras 0,12 em e palavras 0,16 em: nenhum texto cortado | idem |
| 2.4.7 e 2.4.11 Foco visível e não encoberto | cada parada do Tab: indicador de foco e elemento não escondido pelo cabeçalho fixo | idem |
| 2.1.1 Teclado | jornadas completas só com teclado (`jornadas.spec.ts`) | pedir, aprovar, analisar |

### 4.2 Achados e correções

| Achado | Critério | Correção |
| --- | --- | --- |
| Seis tabelas sem contêiner de rolagem empurravam a página a 320 px (expiração por realm, tarefas, listas para ofício, revelações) | 1.4.10 | Regiões roláveis com nome e foco (`tabela-rolavel`); `.br-table` nunca passa da largura |
| Grades com `1fr` e `minmax(300px, …)` não encolhiam abaixo do conteúdo | 1.4.10 | `minmax(0, 1fr)` e `min(100%, 300px)` |
| Rótulos `.sr-only` do mapa de calor escapavam do contêiner de rolagem e alargavam o dashboard | 1.4.10 | Contêiner posicionado |
| Botões do gov.br DS com altura fixa e `overflow: hidden` cortavam o rótulo com espaçamento aumentado | 1.4.12 | O botão cresce e o rótulo quebra linha |
| Selos de estado sem quebra a 320 px | 1.4.10 | Quebram em telas estreitas |
| Em tela estreita, o primeiro toque em "Próximo" logo depois de digitar o CPF se perdia: sair do campo mascara o valor e o layout mudava no meio do clique | usabilidade (e 2.5.2 na prática) | O botão não tira o foco no `mousedown`; a máscara e a validação acontecem no envio |

### 4.3 O que só pessoas conferem

O axe e os scripts não substituem o teste com leitor de tela, que está no roteiro:

* NVDA com Firefox e Chrome no ambiente institucional;
* VoiceOver no celular;
* a pessoa que usa zoom de 200%.

Também ficam para avaliação humana:

* 1.3.1 (a ordem de leitura faz sentido?);
* 2.4.6 (rótulos descritivos);
* 3.3.7 Entrada redundante. O assistente reaproveita os dados do rascunho e não pede de novo o identificador.
* 3.3.8 Autenticação acessível, que é a tela de login do Keycloak. O realm aceita colar senha e código OTP e não tem
  teste cognitivo, mas isso precisa ser conferido no realm dedicado de produção.

## 5. Carga concorrente

`tests/carga_concorrente.py` mede vários analistas ao mesmo tempo numa investigação sintética de 500 mil eventos. Ele
usa a API com o papel `kc_api` (RLS) e, em paralelo, gera um pacote mascarado da mesma investigação. As medições
isoladas da W3 (dashboard < 2 s p95) e da W5 (pacote de 500 mil eventos < 1 GB) continuam valendo.

**Achado e correção.** Na primeira medição, com 20 analistas, o dashboard levou **13,9 s de mediana e 18,2 s de
p95**. Na medição isolada, 1 requisição levava 2,6 s, 5 levavam 7,8 s e 20 levavam 28 s: as requisições faziam fila.

O perfil mostrou a causa. A cada abertura do dashboard, os destaques (rajadas de falha, fora do expediente, IP novo)
eram recalculados sobre os eventos brutos: 2,4 s de banco e 1,2 s de Python, que o GIL serializa.

Os destaques só mudam quando a análise é recalculada. Agora:

* o worker grava, no próprio recálculo, os destaques do filtro padrão (`analise.destaques_padrao`, migração 0016),
  idênticos ao cálculo direto;
* os demais filtros ficam em cache por investigação, versão da análise e filtros;
* a autorização continua sendo conferida antes do cache, a cada requisição.

Depois da correção, o dashboard leva 0,24 s com 1 requisição e 0,57 s com 20 simultâneas.

**Resultado** (20 analistas simultâneos por 3 min, cada um com a sua sessão, 0,5 a 2 s entre ações; 2.490
requisições, 13,8/s; em paralelo, um pacote mascarado gerado pelo worker):

| Ação | Requisições | p50 | p95 | Meta (p95) |
| --- | --- | --- | --- | --- |
| Dashboard sem filtro | 317 | 0,17 s | 0,22 s | 2 s |
| Dashboard filtrado (técnicos, aplicação) | 599 | 0,16 s | 0,22 s | 2 s |
| Eventos, primeira página | 318 | 0,12 s | 0,17 s | 1 s |
| Eventos filtrados (falhas, realm) | 628 | 0,13 s | 0,17 s | 1 s |
| Eventos, página seguinte | 316 | 0,12 s | 0,14 s | 1 s |
| Contas | 312 | 0,32 s | 0,52 s | 1 s |

Nenhum erro 5xx. O pacote gerado durante a carga terminou em 181 s e passou na verificação.

O primeiro acesso a uma combinação nova de filtros ainda calcula os destaques sobre os eventos. Com 500 mil eventos,
leva até cerca de 2 a 8 s; esses são os máximos da tabela.

A API roda num processo só. Em produção, mais processos atrás do proxy aumentam a vazão. Os limites de requisição por
usuário em memória valem por processo; os de verificações e pacotes, contados no banco, valem para todos.

## 6. Regressão

Todas as suítes das etapas anteriores rodaram contra a stack real depois das mudanças da W6:

| Suíte | Etapa | Resultado |
| --- | --- | --- |
| `tests/w0.py` | W-0 | aprovado (15) |
| `tests/cadeia.py` | W0b | aprovado (12) |
| `tests/acesso.py` | W1 | aprovado (93) |
| `tests/gestao.py` | W2 | 122/122 |
| `tests/analise.py` | W3 | 53/53 |
| `tests/revelacao.py` | W4 | 40/40 |
| `tests/pacote_v2.py` | W5 | aprovado |
| `tests/reexecucao.py` | W5 | 20/20 |
| `web/` vitest, typecheck, lint | — | 35/35; sem erro |
| `web/` Playwright com dublês (axe, WCAG 2.2, jornadas só com teclado) | W2 a W6 | 230 aprovados |
| `web/` aceite contra a API integrada (W2 a W5 e WCAG 2.2) | W2 a W6 | 9/9 (W2, W3, W4, W5 e WCAG 2.2, temas claro e escuro) |

Duas falhas da primeira rodada eram do ambiente:

* duas APIs disputavam a porta 8000;
* a varredura de dado pessoal acusava `::1` em bytes cifrados aleatórios. `::1` é o endereço de loopback e entrou na
  lista de endereços técnicos, como o `127.0.0.1`.

No aceite da W5, a verificação pela web foi barrada pelo novo limite de 10 verificações por hora, porque o pentest
tinha acabado de usar a cota do mesmo usuário. A tela mostrou a mensagem do limite, como deve. Com a cota zerada, o
aceite passou.

A regressão também pegou um erro do primeiro cache de destaques, corrigido antes do commit: o destaque "IP novo" do
filtro padrão era gravado com todas as categorias.

## 7. Pendências

| Pendência | Responsável | Bloqueia |
| --- | --- | --- |
| Teste com usuários, com pelo menos 12 participantes e pelo menos 1 usuária de leitor de tela; SUS ≥ 75 (roteiro pronto) | Designer | aceite da W6 |
| Pentest externo, sem achado crítico ou alto | Segurança da informação | produção |
| Aprovação da revisão do RIPD e do termo de consentimento do teste | Encarregado de dados | teste com usuários e produção |
| **Guarda e expurgo (§5.7)**: rotina de expurgo e destruição da `DEK_t`. Não está implementada (achado da revisão do RIPD) | Equipe | produção |
| AC-Raiz da ICP-Brasil no verificador e ACT credenciada | Administração e contratos | produção |
| Assinador por mTLS; regras do chaveiro no modo vault para as finalidades da W2, W4 e W5 | Equipe | produção |
| Logout pelo canal de retorno de ponta a ponta no realm dedicado | Equipe e segurança da informação | produção |
