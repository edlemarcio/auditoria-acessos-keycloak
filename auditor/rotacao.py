"""Rotação das chaves do Vault (W6, PROPOSTA_WEB §5.3), feita pelo Operador do Vault.

  ROTACAO_DSN=postgresql://kc_rotacao:...@localhost:5435/auditor \\
  VAULT_ADDR=http://127.0.0.1:8200 ROTACAO_VAULT_TOKEN_FILE=chaves/vault/rotacao.token \\
    python -m auditor rotacionar --chave kek|segredos|historico|assinatura [--aposentar]

Rotação por re-envolvimento: `transit/<chave>/rotate` cria a versão nova, `transit/rewrap` troca o envelope de cada
linha para ela sem que o texto em claro saia do Vault. Nem o operador nem este processo veem DEK, segredo ou
histórico; os eventos não são recifrados (a DEK não muda).

  kek         DEKs envolvidas (chave_investigacao), contexto por investigação e classe
  segredos    segredos dos service accounts (instancia.segredo_cifrado), contexto por instância
  historico   historico_identidade.cifrado, contexto por alvo, instância e realm
  assinatura  K_assinatura: versão nova no Vault, publicada em chaves_publicas/ e no verificador; a anterior fica
              só para verificação, com `aposentada_em` (assinatura carimbada depois disso é recusada pelo verificador)

`--aposentar` (só para kek, segredos, historico) sobe o `min_decryption_version` para a versão atual: os envelopes
das versões antigas deixam de abrir, **inclusive os de backups anteriores à rotação**. Só depois de expirado o
último backup que os contém (retenção de 35 dias, §5.7) e sem nenhuma linha ainda na versão antiga.

Cada linha re-envolvida entra na trilha (`rotacao:operador_vault`), na cadeia da investigação quando há uma.
K_alvo e K_historico-hmac (HMAC) giram com recálculo, bienalmente: fora do escopo deste comando (§5.3).
"""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import siem

RAIZ = Path(__file__).resolve().parents[1]
NOMES = {"kek": "kc-auditor-kek", "segredos": "kc-auditor-segredos", "historico": "kc-auditor-historico",
         "assinatura": "kc-auditor-assinatura"}
DESTINOS_CHAVE = [RAIZ / "chaves_publicas" / "chaves.json", RAIZ / "verificador" / "kc_verificar" / "chaves" / "chaves.json"]


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class Vault:
    def __init__(self, addr: str | None = None, token: str | None = None):
        tf = os.environ.get("ROTACAO_VAULT_TOKEN_FILE")
        token = token or (Path(tf).read_text().strip() if tf else os.environ.get("VAULT_TOKEN"))
        if not token:
            raise SystemExit("defina ROTACAO_VAULT_TOKEN_FILE (token da política 'rotacao' do Operador do Vault)")
        self.c = httpx.Client(base_url=addr or os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"),
                              headers={"X-Vault-Token": token}, timeout=15, trust_env=False)

    def req(self, metodo: str, caminho: str, **corpo) -> dict:
        r = self.c.request(metodo, f"/v1/{caminho}", json=corpo or None)
        if r.status_code >= 300:
            raise RuntimeError(f"Vault {metodo} {caminho}: HTTP {r.status_code} {r.text[:200]}")
        return r.json().get("data", {}) if r.content else {}

    def chave(self, nome: str) -> dict:
        return self.req("GET", f"transit/keys/{nome}")

    def rotacionar(self, nome: str) -> int:
        self.req("POST", f"transit/keys/{nome}/rotate")
        return self.chave(nome)["latest_version"]

    def rewrap(self, nome: str, cifrado: str, contexto: str) -> str:
        return self.req("POST", f"transit/rewrap/{nome}", ciphertext=cifrado, context=contexto)["ciphertext"]


def _versao(cifrado: str) -> int:
    return int(cifrado.split(":")[1][1:])


def _linhas(cx, chave: str):
    """(rótulo, investigação, cifrado, contexto, UPDATE) de cada linha cifrada pela chave."""
    if chave == "kek":
        for r in cx.execute("SELECT investigacao_id, classe, envelope FROM chave_investigacao WHERE key_id=%s "
                            "AND destruida_em IS NULL ORDER BY 1, 2", (NOMES["kek"],)):
            yield (f"DEK {r['classe']} da investigação {r['investigacao_id']}", r["investigacao_id"],
                   bytes(r["envelope"]).decode(), _b64(f"kc-auditor/kek|{r['investigacao_id']}|{r['classe']}".encode()),
                   ("UPDATE chave_investigacao SET envelope=%s, versao=%s WHERE investigacao_id=%s AND classe=%s",
                    (r["investigacao_id"], r["classe"])))
    elif chave == "segredos":
        for r in cx.execute("SELECT id, nome, segredo_cifrado FROM instancia WHERE segredo_cifrado IS NOT NULL "
                            "ORDER BY id"):
            c = bytes(r["segredo_cifrado"])
            if c.startswith(b"vault:"):
                yield (f"segredo da instância {r['nome']}", None, c.decode(), _b64(f"instancia|{r['nome']}".encode()),
                       ("UPDATE instancia SET segredo_cifrado=%s WHERE id=%s", (r["id"],)))
    elif chave == "historico":
        for r in cx.execute("SELECT alvo_hmac, instancia_id, realm, uid_hmac, cifrado FROM historico_identidade "
                            "WHERE cifrado IS NOT NULL ORDER BY 1, 2, 3, 4"):
            c = bytes(r["cifrado"])
            if c.startswith(b"vault:"):
                yield ("histórico de identidade", None, c.decode(),
                       _b64(f"historico|{r['alvo_hmac']}|{r['instancia_id']}|{r['realm']}".encode()),
                       ("UPDATE historico_identidade SET cifrado=%s WHERE alvo_hmac=%s AND instancia_id=%s AND realm=%s "
                        "AND uid_hmac IS NOT DISTINCT FROM %s",
                        (r["alvo_hmac"], r["instancia_id"], r["realm"], r["uid_hmac"])))


def reenvolver(cx, v: Vault, chave: str, girar: bool = True) -> dict:
    """Gira a chave (opcional) e re-envolve todas as linhas que estão em versão anterior. Idempotente."""
    from .db import trilha
    nome = NOMES[chave]
    atual = v.rotacionar(nome) if girar else v.chave(nome)["latest_version"]
    feitas = ja = 0
    por_inv: dict[int | None, int] = {}
    for rotulo, inv, cifrado, ctx, (sql, chave_linha) in list(_linhas(cx, chave)):
        if _versao(cifrado) >= atual:
            ja += 1
            continue
        novo = v.rewrap(nome, cifrado, ctx)
        args = (novo.encode(), atual, *chave_linha) if chave == "kek" else (novo.encode(), *chave_linha)
        with cx.transaction():
            cx.execute(sql, args)
        feitas += 1
        por_inv[inv] = por_inv.get(inv, 0) + 1
    for inv, n in sorted(por_inv.items(), key=lambda x: (x[0] is None, x[0] or 0)):
        trilha(cx, "rotacao:operador_vault", "reenvolver_chave", inv, chave=nome, versao=atual, linhas=n)
    siem.enviar("rotacao_chave", chave=nome, versao=atual, reenvolvidas=feitas)
    return {"chave": nome, "versao": atual, "reenvolvidas": feitas, "ja_na_versao": ja}


def aposentar(cx, v: Vault, chave: str) -> dict:
    """Sobe o min_decryption_version. Recusa se alguma linha ainda estiver em versão anterior."""
    from .db import trilha
    nome = NOMES[chave]
    atual = v.chave(nome)["latest_version"]
    velhas = sum(1 for _r, _i, c, _x, _s in _linhas(cx, chave) if _versao(c) < atual)
    if velhas:
        raise RuntimeError(f"{velhas} linha(s) ainda na versão antiga de {nome}: re-envolva antes de aposentar")
    v.req("POST", f"transit/keys/{nome}/config", min_decryption_version=atual)
    trilha(cx, "rotacao:operador_vault", "aposentar_versoes", None, chave=nome, min_versao=atual)
    siem.enviar("aposentar_versoes_chave", chave=nome, min_versao=atual)
    return {"chave": nome, "min_decryption_version": atual}


def girar_assinatura(v: Vault, destinos: list[Path] | None = None, uso: str | None = None) -> dict:
    """K_assinatura: versão nova no Vault e publicação. A anterior recebe `aposentada_em` (só verificação)."""
    nome = NOMES["assinatura"]
    ver = v.rotacionar(nome)
    d = v.chave(nome)
    bruta = base64.b64decode(d["keys"][str(ver)]["public_key"])
    import hashlib
    nova = {"key_id": f"vault:{nome}:v{ver}", "algoritmo": "Ed25519",
            "impressao_digital": hashlib.sha256(bruta).hexdigest(), "chave_publica": _b64(bruta)}
    agora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for p in destinos or DESTINOS_CHAVE:
        lista = json.loads(p.read_text()) if p.exists() else {"formato": 1, "chaves": []}
        for k in lista["chaves"]:
            if k["key_id"].startswith(f"vault:{nome}:v") and k["key_id"] != nova["key_id"] and not k.get("aposentada_em"):
                k["aposentada_em"] = agora
        if not any(k["key_id"] == nova["key_id"] for k in lista["chaves"]):
            lista["chaves"].append(nova | {"uso": uso or os.environ.get("ASSINADOR_USO", "homologação"),
                                           "publicada_em": agora[:10], "revogada_em": None})
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(lista, ensure_ascii=False, indent=1) + "\n")
    siem.enviar("rotacao_chave", chave=nome, versao=ver)
    return nova | {"aposentada_anterior_em": agora}


def main(chave: str, aposentar_antigas: bool = False) -> dict:
    v = Vault()
    if chave == "assinatura":
        return girar_assinatura(v)
    from psycopg import connect
    from psycopg.rows import dict_row
    with connect(os.environ["ROTACAO_DSN"], autocommit=True, row_factory=dict_row) as cx:
        return aposentar(cx, v, chave) if aposentar_antigas else reenvolver(cx, v, chave)
