# Guarda e expurgo

Como o sistema cumpre o §5.7 da PROPOSTA_WEB (versão 0.10.0). Código em `auditor/expurgo.py`, teste ponta a ponta em
`tests/expurgo.py` (68/68 contra a stack local).

## 1. Linha do tempo de uma investigação terminada

Vale para investigações concluídas, concluídas com lacunas, interrompidas, que falharam ou canceladas.

| Marco | Quando | Quem | O que acontece |
| --- | --- | --- | --- |
| Análise concluída | O investigador marca, ou o sistema marca 60 dias depois do fim da coleta | Investigador designado ou sistema | Começa a contar o prazo de contestação |
| Descarte de terceiros | 90 dias depois da conclusão da análise | Sistema | Ver §2 |
| Gatilho | Arquivamento ou trânsito em julgado, com a data | Investigador designado ou solicitante | Expurgo previsto = data + prazo da tabela de temporalidade |
| Aviso | 30 dias antes do expurgo previsto | Sistema | Notificação e e-mail ao investigador, ao aprovador e ao solicitante |
| Pedido de expurgo | No expurgo previsto, e nunca antes de 30 dias do aviso | Sistema abre; aprovador sem vínculo decide | Quatro olhos |
| Expurgo | Logo depois da aprovação | Worker de pacotes | Ver §3 |
| Expurgo efetivo | 35 dias depois do expurgo | — | O último backup com a chave expira; a data fica na trilha |

**Retenção legal.** Enquanto houver processo em curso ou ordem judicial:
* o descarte, o aviso, o pedido e o expurgo ficam suspensos;
* um pedido de expurgo aberto é cancelado.

Quem pode pôr a retenção: quem tem vínculo com a investigação e qualquer aprovador. Proteger nunca é arriscado.

Quem pode levantar: só um aprovador sem vínculo, com autenticação recente.
* Ao levantar, o aviso de 30 dias recomeça.
* A contagem do prazo de terceiros passa a contar da data em que a retenção foi levantada.

**Expurgo antecipado.** É pedido por quem tem vínculo, com motivo, e decidido por um aprovador sem vínculo. Não é
possível pedi-lo durante a retenção.

**Tabela de temporalidade.** Fica na tabela `temporalidade`: uma linha por tipo de processo, com o prazo em meses e o
fundamento.
* Quem mantém é a coordenação: `PUT /api/temporalidade/{tipo}`.
* A linha `*` é o padrão, de 60 meses, até a tabela do órgão ser cadastrada. **Este valor precisa ser confirmado com
  o gestor do sistema.**
* Mudar a tabela não muda expurgos já previstos: vale para os gatilhos informados depois.

## 2. Descarte dos dados de terceiros e de contas excluídas

O descarte cobre os dados da varredura de falhas sem conta (tentativas de outras pessoas com o identificador) e os
das contas excluídas pelo investigador. Não é preciso nenhuma chave para fazê-lo.

**Apagado:**
* o conteúdo cifrado dos eventos, das contas e dos dados de conta (sessões e alterações administrativas);
* os corpos e os parâmetros originais das requisições dessas contas;
* a `DEK_t`, que é destruída.

**Mantido:**
* as folhas, as raízes e as contagens das fatias. A cadeia de custódia continua verificável: a conferência antes de
  exportar aceita a folha gravada desses eventos e confere a raiz com o selo. Conteúdo ausente em conta incluída
  continua bloqueando o pacote;
* os pseudônimos. Eles morrem com a DEK principal, no expurgo.

**Consequências:**
* as contas da varredura passam a "excluídas", com decisão do sistema registrada. Os números da análise são
  recalculados;
* nenhum desses itens pode mais ser revelado (410). Uma conta excluída não pode ser reincluída: é preciso reexecutar;
* o pacote gerado depois declara os eventos descartados, e o verificador os mostra.

**Diferença em relação à proposta.** A proposta prevê os dados de terceiros cifrados com a `DEK_t` desde a coleta, e
o descarte seria só a destruição dessa chave. Hoje esses dados são cifrados com a DEK principal: a `DEK_t` é gerada,
mas ainda não é usada. Por isso o descarte apaga o próprio conteúdo cifrado, além de destruir a `DEK_t`.
* O efeito no banco vivo é o mesmo.
* Nos backups, os dados descartados continuam legíveis com a DEK principal até a expiração (35 dias), o mesmo prazo
  do expurgo.
* Cifrar com a `DEK_t` na coleta fica para depois e consta do RIPD.
* As requisições coletadas antes da 0.10.0 não têm a conta gravada. Nelas, só os corpos da varredura são apagados no
  descarte; os das contas excluídas somem no expurgo.

## 3. Expurgo

O expurgo roda no worker de pacotes, que tem acesso aos arquivos.

1. Guarda a prova de cada pacote, se ainda não estiver no banco (desde a 0.10.0, ela é guardada na geração):
   * SHA-256 e assinatura do manifesto;
   * raízes Merkle da custódia e das requisições;
   * cabeça da trilha;
   * identificação da chave pública;
   * carimbos do tempo do manifesto e das âncoras.
2. Apaga os arquivos dos pacotes, as verificações pela web desses pacotes, os links de download e a comparação de
   execuções, nos dois sentidos.
3. Soma a investigação na **estatística institucional**: por mês e unidade, sem `investigacao_id`. A leitura só mostra
   células com 5 investigações ou mais.
4. Apaga o `historico_identidade` do alvo, se não houver outra investigação dele.
5. Apaga eventos, requisições, pseudônimos, agregados, destaques, análise, documento, sessões de análise,
   revelações, decisões e dados de conta.
   * Das contas ficam só a instância, o realm e o pseudônimo, para as fatias continuarem tendo dono.
   * Ficam também os selos e a trilha.
6. Destrói todas as DEKs e apaga os campos do alvo (cifrado, HMAC, máscara), o processo (cifrado e HMAC), a
   justificativa, a origem, as contas informadas e a chave privada da trilha.
7. Muda o estado para "Expurgada" e grava na trilha a data do expurgo efetivo (+35 dias).

Se a investigação entrar em retenção entre a aprovação e o job, o expurgo não roda e a trilha registra o bloqueio.

**O que resta**, conforme a tabela do §5.7:
* metadados: número, estados, datas e perfis;
* a guarda;
* a prova de cada pacote;
* a trilha, cujos campos livres não abrem mais;
* os selos;
* a estatística.

O pacote em poder do processo continua verificável com `kc-verificar`, só com as chaves públicas. O manifesto dele
tem o hash preservado no sistema, e o teste confere isso.

## 4. Telas, API e CLI

**Tela da investigação.** O cartão "Guarda e expurgo" mostra as datas e as ações permitidas ao usuário, que vêm do
servidor.
* O aprovador sem vínculo passa a ver os metadados das investigações em retenção legal e das que têm pedido de
  expurgo, sem a justificativa.
* A decisão do expurgo fica em Aprovações ("Expurgo programado" ou "Expurgo antecipado").
* Depois do expurgo, a tela mostra o aviso do §7.13 e a tabela dos pacotes entregues, com o hash do manifesto e a
  chave.

**Rotas da API:**

```
POST /api/investigacoes/{id}/guarda/gatilho            {gatilho, data}
POST /api/investigacoes/{id}/guarda/analise-concluida
POST /api/investigacoes/{id}/guarda/retencao           {ativar, motivo}
POST /api/investigacoes/{id}/guarda/expurgo-antecipado {motivo}
POST /api/aprovacoes/{pedido}/decidir                  {aprovar, motivo}   (expurgo e expurgo_antecipado)
GET  /api/temporalidade        PUT /api/temporalidade/{tipo} {meses, fundamento}
GET  /api/estatistica-institucional
```

**CLI de produção:** `gatilho`, `analise-concluida`, `retencao --ativar|--levantar`, `expurgar` (pede o expurgo
antecipado), `temporalidade` e `estatistica`.

## 5. Pendências

* Confirmar a tabela de temporalidade do órgão e o prazo padrão de 60 meses.
* Cifrar com a `DEK_t` desde a coleta (§2).
* Pôr na tela da coordenação a manutenção da tabela de temporalidade; hoje ela é feita só pela API.
