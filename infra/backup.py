"""Backup e restauração do auditor (banco + Vault), na stack local (W6, PROPOSTA_WEB §5.3 e §12).

  python infra/backup.py backup --banco auditor --saida backups/2026-11-28
  python infra/backup.py restaurar --dir backups/2026-11-28 --banco auditor_restaurado --vault-porta 8210

O backup tem duas partes, que só servem juntas:

  banco.dump   pg_dump -Fc do banco do auditor: eventos e colunas pessoais cifrados, DEKs **envolvidas** pela KEK
  vault.tar    armazenamento do Vault (KEK, chaves de uso, políticas, tokens, AC dos certificados); continua selado
               e só abre com a chave de abertura (cerimônia de recuperação, Operador do Vault)
  backup.json  SHA-256 de cada parte, horário e o resumo do banco (contagens e cabeças das cadeias da trilha)

O banco sozinho não revela nada: sem o Vault aberto, as DEKs não desembrulham. O Vault sozinho não tem dado.
Produção: Vault em Raft (`vault operator raft snapshot save`) com auto-unseal e chaves divididas, backups do banco
com retenção máxima de 35 dias (§5.7) e cópia fora do site; aqui o Vault de um nó usa armazenamento em arquivo.

Restauração: banco novo com pg_restore e um Vault novo (contêiner e volume próprios) com o armazenamento do backup,
aberto com a chave de abertura. Nada é sobrescrito: o ambiente de origem continua de pé.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

RAIZ = Path(__file__).resolve().parents[1]
PG = "kc-auditor-pg-auditor-1"
VAULT = "kc-auditor-vault-1"
IMAGEM_VAULT = "hashicorp/vault:1.18.3"
CONFIG_VAULT = ('{"storage": {"file": {"path": "/vault/file"}}, "listener": {"tcp": {"address": "0.0.0.0:8200", '
                '"tls_disable": true}}, "disable_mlock": true, "api_addr": "http://127.0.0.1:8200"}')


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _psql(banco: str, sql: str) -> str:
    return subprocess.run(["docker", "exec", PG, "psql", "-U", "keycloak", "-d", banco, "-AtXc", sql],
                          check=True, capture_output=True, text=True).stdout.strip()


def resumo(banco: str) -> dict:
    """Contagem por tabela e cabeça de cada cadeia da trilha (para conferir a restauração)."""
    tabelas = _psql(banco, "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1").split()
    cont = {t: int(_psql(banco, f'SELECT count(*) FROM "{t}"')) for t in tabelas}
    cab = dict(l.split("|") for l in _psql(banco, "SELECT DISTINCT ON (cadeia) cadeia, hash FROM trilha_auditoria "
                                                   "ORDER BY cadeia, seq DESC").splitlines())
    selos = _psql(banco, "SELECT md5(string_agg(raiz, ',' ORDER BY investigacao_id, tarefa_id, versao)) FROM selo")
    cifra = _psql(banco, "SELECT md5(string_agg(md5(cifrado), ',' ORDER BY investigacao_id, instancia_id, realm, id)) "
                         "FROM evento")
    return {"tabelas": cont, "cabecas_trilha": cab, "selos_md5": selos, "eventos_cifrados_md5": cifra}


def backup(banco: str, saida: Path) -> dict:
    saida.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    with (saida / "banco.dump").open("wb") as f:
        subprocess.run(["docker", "exec", PG, "pg_dump", "-U", "keycloak", "-Fc", "-d", banco], stdout=f, check=True)
    with (saida / "vault.tar").open("wb") as f:
        subprocess.run(["docker", "exec", VAULT, "tar", "-C", "/vault/file", "-cf", "-", "."], stdout=f, check=True)
    m = {"formato": 1, "criado_em": datetime.now(timezone.utc).isoformat(timespec="seconds"), "banco": banco,
         "partes": {n: {"sha256": _sha(saida / n), "bytes": (saida / n).stat().st_size}
                    for n in ("banco.dump", "vault.tar")},
         "resumo": resumo(banco), "duracao_s": round(time.time() - t0, 1)}
    (saida / "backup.json").write_text(json.dumps(m, ensure_ascii=False, indent=1) + "\n")
    return m


def conferir(d: Path) -> list[str]:
    """Problemas de integridade do backup (SHA-256 de cada parte contra backup.json)."""
    m = json.loads((d / "backup.json").read_text())
    return [f"{n}: SHA-256 não confere com backup.json" for n, p in m["partes"].items()
            if not (d / n).exists() or _sha(d / n) != p["sha256"]]


def restaurar(d: Path, banco: str, vault_porta: int, chave_abertura: str | None = None) -> dict:
    prob = conferir(d)
    if prob:
        raise SystemExit("backup corrompido, restauração recusada: " + "; ".join(prob))
    t0 = time.time()
    # banco
    subprocess.run(["docker", "exec", PG, "dropdb", "-U", "keycloak", "--if-exists", "--force", banco], check=True)
    subprocess.run(["docker", "exec", PG, "createdb", "-U", "keycloak", banco], check=True)
    with (d / "banco.dump").open("rb") as f:
        subprocess.run(["docker", "exec", "-i", PG, "pg_restore", "-U", "keycloak", "--exit-on-error", "-d", banco],
                       stdin=f, check=True)
    t_banco = time.time() - t0
    # Vault: contêiner e volume novos com o armazenamento do backup
    nome = f"kc-auditor-vault-restaurado-{vault_porta}"
    subprocess.run(["docker", "rm", "-f", nome], capture_output=True)
    subprocess.run(["docker", "volume", "rm", "-f", nome], capture_output=True)
    with (d / "vault.tar").open("rb") as f:
        subprocess.run(["docker", "run", "--rm", "-i", "-v", f"{nome}:/vault/file", "--entrypoint", "sh", IMAGEM_VAULT,
                        "-c", "tar -xf - -C /vault/file && chown -R vault:vault /vault/file"], stdin=f, check=True)
    subprocess.run(["docker", "run", "-d", "--name", nome, "-p", f"127.0.0.1:{vault_porta}:8200", "-e", "SKIP_SETCAP=true",
                    "-e", f"VAULT_LOCAL_CONFIG={CONFIG_VAULT}", "-v", f"{nome}:/vault/file", IMAGEM_VAULT, "server"],
                   check=True, capture_output=True)
    url = f"http://127.0.0.1:{vault_porta}"
    with httpx.Client(base_url=url, timeout=5, trust_env=False) as c:
        for _ in range(60):
            try:
                st = c.get("/v1/sys/seal-status").json()
                break
            except (httpx.TransportError, ValueError):
                time.sleep(0.5)
        else:
            raise SystemExit("Vault restaurado não respondeu")
        selado = st["sealed"]
        if selado and chave_abertura:   # cerimônia de recuperação: a chave de abertura vem do Operador do Vault
            c.put("/v1/sys/unseal", json={"key": chave_abertura}).raise_for_status()
        aberto = not c.get("/v1/sys/seal-status").json()["sealed"]
    return {"banco": banco, "vault": url, "conteiner": nome, "selado_ao_subir": selado, "aberto": aberto,
            "duracao_banco_s": round(t_banco, 1), "duracao_total_s": round(time.time() - t0, 1)}


def descartar(banco: str, vault_porta: int):
    nome = f"kc-auditor-vault-restaurado-{vault_porta}"
    subprocess.run(["docker", "rm", "-f", nome], capture_output=True)
    subprocess.run(["docker", "volume", "rm", "-f", nome], capture_output=True)
    subprocess.run(["docker", "exec", PG, "dropdb", "-U", "keycloak", "--if-exists", "--force", banco],
                   capture_output=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    b = sp.add_parser("backup"); b.add_argument("--banco", required=True); b.add_argument("--saida", required=True)
    r = sp.add_parser("restaurar"); r.add_argument("--dir", required=True); r.add_argument("--banco", required=True)
    r.add_argument("--vault-porta", type=int, default=8210)
    r.add_argument("--chave-abertura-arquivo", help="init.json do Vault (padrão: chaves/vault/init.json)",
                   default=str(RAIZ / "chaves" / "vault" / "init.json"))
    a = ap.parse_args()
    if a.cmd == "backup":
        m = backup(a.banco, Path(a.saida))
        print(json.dumps({k: m[k] for k in ("criado_em", "partes", "duracao_s")}, indent=1))
    else:
        chave = json.loads(Path(a.chave_abertura_arquivo).read_text())["keys_base64"][0]
        print(json.dumps(restaurar(Path(a.dir), a.banco, a.vault_porta, chave), indent=1))


if __name__ == "__main__":
    sys.exit(main())
