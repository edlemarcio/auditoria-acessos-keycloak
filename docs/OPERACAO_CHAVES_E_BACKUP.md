# Operação: backup, restauração e rotação de chaves

Procedimentos do Operador do Vault e da infraestrutura (PROPOSTA_WEB §5.3 e §12), testados na W6 por
`tests/restauracao.py`. Os comandos abaixo são os da stack local; em produção, onde muda, está indicado.

## 1. Backup

O backup tem duas partes que só servem juntas e que devem ficar em **lugares separados**:

| Parte | Conteúdo | Sozinha, revela algo? |
| --- | --- | --- |
| Banco do auditor (`pg_dump -Fc`) | Eventos e colunas pessoais cifrados; DEKs envolvidas pela KEK | Não: sem o Vault aberto, as DEKs não desembrulham |
| Vault (armazenamento) | KEK, chaves de uso, políticas, tokens, AC dos certificados | Não: continua selado e não tem dado |

```
python infra/backup.py backup --banco auditor --saida backups/AAAA-MM-DD
```

Grava `banco.dump`, `vault.tar` e `backup.json` (SHA-256 e tamanho de cada parte, resumo do banco com contagens e as
cabeças das cadeias da trilha). Em produção: Vault em Raft com `vault operator raft snapshot save`, auto-unseal e chaves
de abertura divididas; o backup do banco é diário, com **retenção máxima de 35 dias** (§5.7) e cópia fora do site.

## 2. Restauração (cerimônia de recuperação)

1. Conferir a integridade: `restaurar` recusa qualquer parte cujo SHA-256 não bata com `backup.json`.
2. Restaurar num banco e num Vault **novos**, sem sobrescrever o ambiente atual:
   ```
   python infra/backup.py restaurar --dir backups/AAAA-MM-DD --banco auditor_restaurado --vault-porta 8210
   ```
   O Vault restaurado sobe **selado**. A chave de abertura vem do Operador do Vault (em produção, as frações das
   chaves divididas, com o quórum definido na instalação).
3. Conferir antes de apontar os serviços: contagens iguais às do `backup.json`, `python -m auditor verificar-cadeia`
   sem problemas, e um pacote gerado pelo ambiente restaurado aprovado por `kc-verificar --recalcular`.
4. Apontar `chaveiro`, `assinador`, API e workers para o banco e o Vault restaurados.

Medido na W6 (stack local): ver `docs/HOMOLOGACAO_W6.md`, seção "Restauração".

## 3. Rotação de chaves

Calendário (§5.3): KEK, `K_historico`, `K_segredos` e `K_assinatura` anuais; `K_alvo` bienal com recálculo (fora deste
comando). A rotação por **re-envolvimento** não recifra eventos: a DEK de cada investigação continua a mesma, só o
envelope muda de versão.

O Operador do Vault usa um token da política `rotacao` (`infra/vault_setup.py`): gira e faz `rewrap`, mas **não
decifra, não gera DEK e não assina**. No banco, o papel `kc_rotacao` só troca envelopes
(`infra/papeis.sql`, `-v senha_rotacao=...`).

```
export ROTACAO_DSN=postgresql://kc_rotacao:...@.../auditor ROTACAO_VAULT_TOKEN_FILE=chaves/vault/rotacao.token
python -m auditor rotacionar --chave kek          # versão nova + rewrap de todas as DEKs
python -m auditor rotacionar --chave segredos
python -m auditor rotacionar --chave historico
python -m auditor rotacionar --chave assinatura   # versão nova publicada; a anterior fica só para verificação
```

Cada re-envolvimento entra na trilha (`reenvolver_chave`, na cadeia da investigação) e no SIEM. O comando é
idempotente: rodar de novo só trata as linhas que ainda estão em versão anterior.

### 3.1 Aposentar versões antigas

```
python -m auditor rotacionar --chave kek --aposentar
```

Sobe o `min_decryption_version` para a versão atual. Depois disso, envelopes das versões antigas **não abrem mais,
inclusive os que estão nos backups anteriores à rotação**. Por isso:

* só aposentar **depois de expirada a retenção** do último backup feito antes da rotação (35 dias);
* o comando recusa se ainda houver alguma linha na versão antiga.

### 3.2 K_assinatura

A versão nova vai para `chaves_publicas/chaves.json` e para a lista embutida do verificador. A anterior recebe
`aposentada_em` e continua valendo para verificar os pacotes que ela assinou antes dessa data. O verificador recusa
assinatura com versão aposentada cujo carimbo do tempo seja posterior à aposentadoria. Publicar a lista nova junto com
o verificador (nova versão do `kc-verificar`) e no repositório público das chaves.

## 4. Chaveiro fora do ar

Sem chaveiro, nada é decifrado e não há recurso a chave local (falha fechado). A coleta pausa: as fatias voltam para a
fila com o cursor salvo e sem gastar tentativa, e terminam quando o chaveiro volta. Testado na W6 derrubando o chaveiro
no meio de uma coleta no ambiente restaurado.
