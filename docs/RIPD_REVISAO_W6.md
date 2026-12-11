# Revisão do RIPD na W6: o que mudou desde a revisão da W4

Insumo para o encarregado de dados (PROPOSTA_WEB §10.4: o RIPD é revisado na W4 e na W6). Lista as operações de
tratamento criadas ou alteradas na W5 (pacotes e prova) e na W6 (homologação), o risco de cada uma e a medida adotada.
A aprovação é do encarregado; este texto não a substitui.

## 1. Operações novas ou alteradas

| # | Operação | Dados envolvidos | Onde fica e por quanto tempo | Risco | Medida |
| --- | --- | --- | --- | --- | --- |
| 1 | **Pacote v2** (mascarado e sem máscara) | Eventos da investigação (mascarado: só pseudônimos; sem máscara: valores originais), compromissos com sal, prova Merkle | Worker de pacotes; mascarado pelo prazo da investigação, sem máscara 24 h | Reidentificação a partir do mascarado; vazamento do sem máscara | Varredura de dado pessoal = 0 no mascarado; força bruta de IPv4 e CPF sobre o mascarado sem nenhuma confirmação (229.986 tentativas, W5); sem máscara só com quatro olhos e destino declarado |
| 2 | **Carimbo do tempo** (ACT, RFC 3161) | Só o SHA-256 do manifesto e das âncoras diárias | Enviado à ACT; a resposta fica no pacote | A ACT saber que existe uma investigação | A ACT recebe só um hash de 32 bytes, sem nome, processo ou data da coleta |
| 3 | **Verificação de pacote pela web** | O arquivo enviado (pode ser um pacote sem máscara) | Disco do worker de pacotes até o fim da verificação (minutos); depois apagado. Fica o registro: quem enviou, SHA-256, tamanho, resultado | Pacote sem máscara retido no servidor | Apagado logo após a verificação; órfãos (upload interrompido, worker caído) apagados pela faxina a cada minuto (W6); verificação pedida fica na trilha; limite de 10 por hora e 2 em andamento por usuário |
| 4 | **Reexecução vinculada** e herança de rótulos | Valores originais das duas investigações, comparados no servidor | Só em memória, no momento do fechamento da nova coleta | Ligação de investigações do mesmo alvo | Só entre investigações vinculadas, do mesmo alvo e aprovadas; o valor nunca sai do servidor; a ligação deixa de existir se a origem for expurgada |
| 5 | **Comparação de execuções** (tabela `comparacao`) | Totais e listas de diferenças, **só com rótulos** (`IP 3`, `Conta 2`) | Banco do auditor, por investigação | Rótulos permitem correlacionar as duas execuções | Só investigador designado (RLS); o Solicitante não vê; **precisa entrar no expurgo** (ver §3) |
| 6 | **Relatório agregado em PDF** (Solicitante) | Totais, cobertura e destaques agregados, sem dado individual | Baixado pelo Solicitante | Dado individual no relatório | Gerado só da visão agregada; sem IP, conta ou sessão |
| 7 | **Backup** do banco e do Vault (W6) | Banco: tudo cifrado, DEKs envolvidas; Vault: chaves | Retenção máxima de 35 dias (§5.7) | Cópia do banco fora do ambiente | O banco sozinho não abre nada (teste da W6: dump em texto sem o CPF do alvo; DEKs só envolvidas pelo Vault); o Vault restaurado sobe selado e só abre com a chave de abertura |
| 8 | **Rotação de chaves** (W6) | Envelopes das DEKs, segredos e histórico | Re-envolvidos no Vault; ninguém vê o texto em claro | Versão antiga da chave abrir dados depois de "aposentada" | Aposentar versões antigas só depois de expirada a retenção dos backups; o comando recusa se ainda houver linha na versão antiga |
| 9 | **Limites e alertas** (W6) | `sub` do usuário que excede o limite de requisições | SIEM | — | Só o identificador técnico do usuário e o limite, sem a rota nem o filtro |

## 2. O que não mudou

Base legal por finalidade (§10.1), perfis e quatro olhos, revelação com sessão de análise e cota (W4), descarte de
terceiros (`DEK_t`), aviso de rede compartilhada no ofício, minimização do corpo HTTP.

## 3. Pendências que o RIPD deve registrar

1. **Guarda e expurgo (§5.7): implementados na 0.10.0** (semanas de reserva), conforme `docs/GUARDA_E_EXPURGO.md`:
   * prazo pela tabela de temporalidade, retenção legal, aviso de 30 dias e quatro olhos;
   * descarte dos dados de terceiros e das contas excluídas 90 dias depois da conclusão da análise;
   * o expurgo apaga também `comparacao` e as `verificacao` dos pacotes da investigação;
   * prova dos pacotes preservada e estatística institucional sem `investigacao_id`, com no mínimo 5 investigações
     por célula.

   **Diferença a registrar:** os dados de terceiros ainda são cifrados com a DEK principal, não com a `DEK_t`. O
   descarte apaga o próprio conteúdo cifrado no banco vivo, e nos backups ele some em até 35 dias, o mesmo prazo do
   expurgo. Cifrar com a `DEK_t` desde a coleta fica como melhoria.

   **Também a confirmar:** o prazo padrão de 60 meses, até a tabela do órgão ser cadastrada.
2. **AC-Raiz da ICP-Brasil** ainda não estão no verificador: até a contratação da ACT credenciada, o carimbo é de
   homologação e não atesta data perante terceiros (o verificador avisa).
3. **Canal do assinador** em HTTP com segredo compartilhado na stack local; em produção, mTLS como o chaveiro.
4. **Teste com usuários** (roteiro em `docs/ROTEIRO_TESTE_USUARIOS.md`): o termo de consentimento e o tratamento das
   gravações (descarte em 90 dias) precisam da aprovação do encarregado antes das sessões.
5. **Limitação conhecida, mantida:** a busca de usuário na Admin API do Keycloak manda o CPF em query string, que pode
   ficar no log de acesso das instâncias auditadas (§9).
