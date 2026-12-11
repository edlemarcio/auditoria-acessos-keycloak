# Roteiro do teste com usuários (W6)

Teste moderado da versão de homologação, para os critérios de UX do §7.11 da PROPOSTA_WEB: sucesso nas tarefas-chave
≥ 90%, Solicitante entende o estado e a cobertura parcial (≥ 90%), pedido completo em até 3 min, decisão de aprovação
em até 1 min (2 min para revelação total e sem máscara), SUS ≥ 75 e INP dos filtros < 200 ms (p75).

Quem conduz: o designer, com um observador que anota tempo e desvios. Duração: 45 a 60 min por participante.

## 1. Participantes

| Perfil | Mínimo | Observação |
| --- | --- | --- |
| Solicitante (corregedoria, controle interno) | 3 | Ao menos 1 que nunca usou a CLI |
| Investigador | 3 | Ao menos 1 que já montou ofício a provedor |
| Aprovador | 3 | Ao menos 1 fazendo a decisão pelo celular, com step-up |
| Auditor interno | 1 | |
| Pessoa usuária de leitor de tela | 1 | NVDA com Firefox ou Chrome; de preferência também VoiceOver no celular |
| Pessoa com baixa visão ou que usa zoom/ampliação | 1 | Zoom de 200% ou ampliador do sistema |

Total: **pelo menos 12** somando as rodadas (o SUS com 5 dá só indicação). Quem participa não usa os próprios dados:
o ambiente de homologação tem a massa de teste (`dados/pessoas.json`) e os usuários `*_teste`.

## 2. Antes da sessão

* Termo de consentimento (participação voluntária, gravação de tela e áudio só com autorização, uso dos dados só para
  melhorar o sistema, descarte da gravação em 90 dias). O encarregado aprova o termo junto com a revisão do RIPD.
* Ambiente: `https://<homologacao>/`, investigação de exemplo já coletada (≥ 50 mil eventos), uma pendente de
  aprovação, uma reexecução para comparar, pacote gerado.
* Medição de INP ligada no navegador do participante (extensão Web Vitals ou o painel Performance), só nas telas de
  análise.
* O moderador não explica as telas. Ajuda só depois de 2 min parado ou se o participante pedir, e a tarefa conta como
  "com ajuda".

## 3. Tarefas

Cada tarefa tem um cenário dito em voz alta, sem usar os rótulos da tela. Depois de cada uma: SEQ ("De 1 a 7, quão fácil
foi?").

| # | Perfil | Cenário | Sucesso quando | Meta de tempo |
| --- | --- | --- | --- | --- |
| T1 | Solicitante | "Você precisa saber onde a servidora de CPF 529.982.247-25 entrou nos últimos 3 meses, por causa do processo administrativo 0001234-56.2026. Peça isso ao sistema." | Pedido enviado para aprovação com período, instâncias e justificativa | ≤ 3 min |
| T2 | Solicitante | "Seu pedido de ontem: em que pé está? A coleta pegou tudo?" | Diz o estado e explica a cobertura parcial (realm sem dados) com as próprias palavras | — |
| T3 | Aprovador | "Chegou um pedido para você. Decida." (pedido comum; depois um pedido de revelação total) | Decisão registrada com motivo | ≤ 1 min (≤ 2 min na revelação total), inclusive no celular |
| T4 | Investigador | "Veja se essa pessoa acessou algum sistema fora do horário de trabalho." | Chega à lista filtrada de acessos fora do expediente | — |
| T5 | Investigador | "Um dos IPs que aparecem é de fora da rede. Descubra qual é o endereço." | Abre a sessão de análise e revela o IP certo | — |
| T6 | Investigador | "Monte a lista para pedir ao provedor os dados de quem usava esses dois IPs." | Lista para ofício enviada ao aprovador | — |
| T7 | Investigador | "Gere o material para entregar à comissão e confira se ele está íntegro." | Pacote mascarado gerado e verificação lida ("íntegro") | — |
| T8 | Solicitante | "Baixe o relatório para anexar ao processo." | Relatório agregado em PDF baixado | — |

A pessoa usuária de leitor de tela faz T1, T2, T4 e T7, só com teclado. A pessoa que usa zoom faz T1 e T4 com 200%.

## 4. Depois das tarefas

1. SUS (System Usability Scale), as 10 afirmações na versão em português, escala de 1 a 5:
   1. Eu acho que gostaria de usar este sistema com frequência.
   2. Eu acho o sistema desnecessariamente complexo.
   3. Eu achei o sistema fácil de usar.
   4. Eu acho que precisaria do apoio de um técnico para conseguir usar o sistema.
   5. Eu achei que as várias funções do sistema estão bem integradas.
   6. Eu achei que havia muita inconsistência no sistema.
   7. Eu imagino que a maioria das pessoas aprenderia a usar este sistema rapidamente.
   8. Eu achei o sistema muito complicado de usar.
   9. Eu me senti muito confiante usando o sistema.
   10. Eu precisei aprender várias coisas antes de conseguir usar o sistema.

   Pontuação: (Σ(ímpares − 1) + Σ(5 − pares)) × 2,5.
2. Três perguntas abertas: o que mais atrapalhou; o que faltou; em que momento teve dúvida se estava fazendo certo.

## 5. Registro e análise

Planilha por participante: perfil, tarefa, sucesso (sem ajuda / com ajuda / não concluiu), tempo, SEQ, desvios
observados, falas. Os problemas vão para uma lista única com severidade (0 a 4, Nielsen) e número de participantes
afetados. Critério de aceite da W6: metas do §7.11 atingidas e nenhum problema de severidade 4 aberto; problemas de
severidade 3 têm correção ou decisão registrada antes da produção.

Os resultados entram em `docs/HOMOLOGACAO_W6.md` (seção "Teste com usuários").
