"""Teste de restauração de backup e de rotação de chaves (W6, PROPOSTA_WEB §11 e §12), no modo vault.

Origem: o banco do teste do chaveiro (auditor_w0b, modo vault) e o Vault da stack. Tudo o que é restaurado e girado
fica num banco e num Vault novos (auditor_restaurado e um contêiner na porta 8210). Na origem só fica o registro, na
trilha, da DEK entregue para o pacote de comparação (o pedido de pacote do teste é apagado).

  source env (AUDITOR_DSN com kc_auditor_app; AUDITOR_TSA_URL da ACT de homologação)
  python tests/restauracao.py [--banco auditor_w0b] [--manter]

Restauração
1. Backup do banco e do Vault com SHA-256 de cada parte; parte corrompida faz a restauração ser recusada.
2. O banco sozinho não revela nada: DEKs só envolvidas pelo Vault, nenhum CPF da massa de teste no dump em texto.
3. Restauração num banco e num Vault novos: o Vault restaurado sobe selado e só abre com a chave de abertura;
   contagens, cabeças das cadeias, selos e eventos cifrados iguais aos da origem; cadeias da trilha conferem.
4. Pelo ambiente restaurado (chaveiro e assinador apontando para o Vault restaurado): pacote gerado, verificado
   offline com --recalcular, com a mesma raiz Merkle e os mesmos arquivos de um pacote da origem.
5. Chaveiro fora do ar no ambiente restaurado: a exportação falha fechado e volta a funcionar quando ele volta.
   Coleta com o chaveiro caindo no meio: as fatias voltam para a fila com o cursor e a coleta termina depois.

Rotação (no Vault restaurado)
6. KEK: versão nova e re-envolvimento de todas as DEKs pelo Operador do Vault, que não decifra nem gera DEK; eventos
   não recifrados (mesmo md5); pacote depois da rotação com a mesma raiz Merkle.
7. Segredos dos service accounts e histórico: re-envolvidos; o segredo entregue continua o mesmo.
8. Aposentar versões: recusado enquanto houver linha na versão antiga; depois, o envelope do backup anterior à
   rotação deixa de abrir (por isso só depois da retenção de 35 dias).
9. K_assinatura: versão nova publicada; pacote novo assinado com ela verifica; pacote antigo continua verificando;
   assinatura com a versão aposentada carimbada depois da rotação é recusada pelo verificador.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import httpx

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "infra"))
import backup as bk  # noqa: E402

VPORTA = 8210
CPORTA = 8444
BANCO_R = "auditor_restaurado"
TRAB = RAIZ / "saida" / "teste_restauracao"
VERIF = [sys.executable, "-m", "kc_verificar"]
falhas: list[str] = []
oks = [0]


def checar(ok: bool, nome: str, detalhe="") -> bool:
    print(f"{'OK   ' if ok else 'FALHA'} {nome}{(' — ' + str(detalhe)) if detalhe != '' else ''}", flush=True)
    ok = bool(ok)
    oks[0] += ok
    if not ok:
        falhas.append(nome)
    return ok


def dsn(papel_dsn: str, banco: str) -> str:
    return re.sub(r"/[^/?]+(\?|$)", f"/{banco}\\1", papel_dsn, count=1) if "/" in papel_dsn.split("@")[-1] else papel_dsn


def psql(banco: str, sql: str, stdin: str | None = None, **vars_) -> str:
    cmd = ["docker", "exec", "-i", bk.PG, "psql", "-U", "keycloak", "-d", banco, "-v", "ON_ERROR_STOP=1", "-AtX"]
    for k, v in vars_.items():
        cmd += ["-v", f"{k}={v}"]
    cmd += ["-f", "-"] if stdin is not None else ["-c", sql]
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr[-400:])
    return r.stdout.strip()


def esperar_porta(porta: int, p: subprocess.Popen | None = None, s: float = 20):
    t = time.time()
    while time.time() - t < s:
        try:
            socket.create_connection(("127.0.0.1", porta), 0.2).close()
            return
        except OSError:
            if p and p.poll() is not None:
                break
            time.sleep(0.2)
    raise SystemExit(f"porta {porta} não abriu: " + (p.stdout.read() if p and p.stdout else ""))


class Ambiente:
    """Processos do auditor contra o banco e o Vault restaurados."""

    def __init__(self, banco: str, vault: str, dsn_app: str, dsn_chaveiro: str, porta: int = CPORTA):
        self.vault, self.banco, self.porta = vault, banco, porta
        self.env = {k: v for k, v in os.environ.items() if k not in ("AUDITOR_CHAVE",)}
        self.env |= {"AUDITOR_MODO": "vault", "AUDITOR_DSN": dsn_app, "AUDITOR_CHAVEIRO": f"https://127.0.0.1:{porta}",
                     "VAULT_ADDR": vault, "ASSINADOR_VAULT_TOKEN_FILE": str(RAIZ / "chaves/vault/assinador.token"),
                     "AUDITOR_SIEM": str(TRAB / "siem.jsonl")}
        self.env.pop("ASSINADOR_URL", None)
        self.env.pop("AUDITOR_DSN_API", None)
        self.dsn_chaveiro = dsn_chaveiro
        self.ch: subprocess.Popen | None = None

    def subir_chaveiro(self):
        try:
            socket.create_connection(("127.0.0.1", self.porta), 0.2).close()
            raise SystemExit(f"porta {self.porta} já em uso: outro chaveiro de pé")
        except OSError:
            pass
        env = self.env | {"CHAVEIRO_DSN": self.dsn_chaveiro,
                          "CHAVEIRO_VAULT_TOKEN_FILE": str(RAIZ / "chaves/vault/chaveiro.token")}
        self.ch = subprocess.Popen([sys.executable, "-m", "auditor", "chaveiro", "--porta", str(self.porta)], cwd=RAIZ,
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        esperar_porta(self.porta, self.ch)

    def parar_chaveiro(self):
        if self.ch:
            self.ch.terminate()
            self.ch.wait(10)
            self.ch = None

    def auditor(self, *args, identidade: str, timeout=900, bg=False):
        env = self.env | {"AUDITOR_IDENTIDADE": identidade}
        if bg:
            return subprocess.Popen([sys.executable, "-m", "auditor", *args], cwd=RAIZ, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return subprocess.run([sys.executable, "-m", "auditor", *args], cwd=RAIZ, env=env, capture_output=True,
                              text=True, timeout=timeout)

    def pacote(self, inv: int, nome: str) -> tuple[subprocess.CompletedProcess, Path | None]:
        psql(self.banco, f"INSERT INTO pacote (investigacao_id, sem_mascara, pedido_por) VALUES ({inv}, false, "
                         "'teste-restauracao')")
        saida = TRAB / nome
        shutil.rmtree(saida, ignore_errors=True)
        r = self.auditor("exportar", "--id", str(inv), "--saida", str(saida), identidade="pacotes")
        psql(self.banco, f"UPDATE pacote SET status='pronto' WHERE investigacao_id={inv} AND status='gerando'")
        zs = sorted(saida.glob("*.zip")) if saida.exists() else []
        return r, (zs[0] if zs else None)


def verificar(zp: Path, *extra) -> tuple[bool, str]:
    env = dict(os.environ, PYTHONPATH=str(RAIZ / "verificador"))
    r = subprocess.run([*VERIF, str(zp), "--homologacao", "--json", *extra], cwd=TRAB, env=env, capture_output=True,
                       text=True)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return False, (r.stdout + r.stderr)[-400:]
    falhas_ = [i["texto"] for i in d.get("itens", []) if i["nivel"] == "falha"]
    return d.get("integro", False) and not falhas_, "; ".join(falhas_)[:400] or d.get("frase", "")


def manifesto(zp: Path) -> dict:
    with zipfile.ZipFile(zp) as z:
        return json.loads(z.read("manifesto.json"))


def arquivos_sem_geracao(zp: Path) -> dict:
    """SHA-256 dos arquivos de conteúdo (sem o que carrega horário de geração, assinatura e carimbo)."""
    fora = re.compile(r"^(manifesto\.(json|sig|tsr)|lcr/|relatorio|LEIA-ME|cadeia_custodia|trilha|ancoras/|"
                      r"investigacao_\d+\.xlsx)")
    with zipfile.ZipFile(zp) as z:
        return {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if not fora.match(n)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--banco", default="auditor_w0b")
    ap.add_argument("--manter", action="store_true", help="não apaga o ambiente restaurado no fim")
    a = ap.parse_args()
    shutil.rmtree(TRAB, ignore_errors=True)
    TRAB.mkdir(parents=True)
    init = json.loads((RAIZ / "chaves/vault/init.json").read_text())
    app_dsn = os.environ["AUDITOR_DSN"]
    papel = f"kc_chaveiro_rest_{secrets.token_hex(3)}"
    senha_ch, senha_rot = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    ambiente = None
    try:
        # ------------------------------------------------------------ 1. backup
        alvo = json.loads((RAIZ / "dados/pessoas.json").read_text())["casos"]["ALVO"]["cpf"]
        dbk = TRAB / "backup"
        m = bk.backup(a.banco, dbk)
        checar(bool(m["partes"]["banco.dump"]["bytes"] and m["partes"]["vault.tar"]["bytes"]),
               "1 backup do banco (pg_dump -Fc) e do Vault com SHA-256 em backup.json",
               {n: p["bytes"] for n, p in m["partes"].items()} | {"duracao_s": m["duracao_s"]})
        ruim = TRAB / "backup_corrompido"
        shutil.copytree(dbk, ruim)
        b = bytearray((ruim / "banco.dump").read_bytes())
        b[len(b) // 2] ^= 0xFF
        (ruim / "banco.dump").write_bytes(bytes(b))
        try:
            bk.restaurar(ruim, BANCO_R + "_x", VPORTA + 1)
            checar(False, "1 backup corrompido: restauração recusada", "restaurou")
        except SystemExit as e:
            checar("SHA-256 não confere" in str(e), "1 backup corrompido: restauração recusada antes de tocar em nada",
                   str(e)[:120])
        shutil.rmtree(ruim)

        # ------------------------------------------------------------ 2. o banco sozinho
        texto = subprocess.run(["docker", "exec", bk.PG, "pg_dump", "-U", "keycloak", "-Fp", "-d", a.banco],
                               capture_output=True, text=True).stdout
        digs = re.sub(r"\D", "", alvo)
        checar(alvo not in texto and digs not in texto and f"{digs[:3]}.{digs[3:6]}.{digs[6:9]}-{digs[9:]}" not in texto,
               "2 dump do banco em texto sem o CPF do alvo (com e sem máscara)", f"{len(texto) // 1024} KiB varridos")
        env_ = re.findall(r"vault:v\d+:", texto)
        sem_vault = psql(a.banco, "SELECT count(*) FROM chave_investigacao WHERE envelope NOT LIKE 'vault:v%'")
        checar(sem_vault == "0" and len(env_) > 0, "2 todas as DEKs do banco estão envolvidas pelo Vault (sem ele, não "
               "abrem)", f"{psql(a.banco, 'SELECT count(*) FROM chave_investigacao')} DEKs")

        # ------------------------------------------------------------ 3. restauração
        sem_chave = bk.restaurar(dbk, BANCO_R, VPORTA, None)
        checar(sem_chave["selado_ao_subir"] and not sem_chave["aberto"],
               "3 Vault restaurado sobe selado: sem a chave de abertura não entrega nada")
        r = httpx.post(f"{sem_chave['vault']}/v1/transit/decrypt/kc-auditor-kek", trust_env=False,
                       headers={"X-Vault-Token": init["root_token"]}, json={"ciphertext": "vault:v1:x"})
        checar(r.status_code == 503, "3 selado, nem o token raiz decifra", r.status_code)
        rest = bk.restaurar(dbk, BANCO_R, VPORTA, init["keys_base64"][0])
        checar(rest["aberto"], "3 restauração: banco novo e Vault novo aberto com a chave de abertura (cerimônia)",
               f"RTO {rest['duracao_total_s']} s (banco {rest['duracao_banco_s']} s)")
        orig, novo = bk.resumo(a.banco), bk.resumo(BANCO_R)
        checar(orig["tabelas"] == novo["tabelas"], "3 contagens de todas as tabelas iguais às da origem",
               f"{len(novo['tabelas'])} tabelas, {novo['tabelas'].get('evento')} eventos")
        checar(orig["cabecas_trilha"] == novo["cabecas_trilha"], "3 cabeças das cadeias da trilha iguais",
               f"{len(novo['cabecas_trilha'])} cadeias")
        checar(orig["selos_md5"] == novo["selos_md5"] and orig["eventos_cifrados_md5"] == novo["eventos_cifrados_md5"],
               "3 selos e eventos cifrados idênticos")
        env_dono = dict(os.environ, AUDITOR_DSN=dsn(app_dsn, BANCO_R), AUDITOR_MODO="vault")
        env_dono.pop("AUDITOR_CHAVE", None)
        vc = subprocess.run([sys.executable, "-c", "import json; from auditor.db import conectar, verificar_cadeia\n"
                             "with conectar() as cx: print(json.dumps({k: v for k, v in verificar_cadeia(cx).items() "
                             "if v}))"], cwd=RAIZ, env=env_dono, capture_output=True, text=True)
        checar(vc.returncode == 0 and vc.stdout.strip() == "{}", "3 todas as cadeias da trilha conferem no banco "
               "restaurado", (vc.stdout + vc.stderr).strip()[-200:])

        # ------------------------------------------------------------ 4. pacote pelo ambiente restaurado
        psql(BANCO_R, f"CREATE ROLE {papel} LOGIN INHERIT PASSWORD '{senha_ch}' IN ROLE kc_chaveiro")
        host = app_dsn.split("@")[1].split("/")[0]
        ambiente = Ambiente(BANCO_R, rest["vault"], dsn(app_dsn, BANCO_R),
                            f"postgresql://{papel}:{senha_ch}@{host}/{BANCO_R}")
        ambiente.subir_chaveiro()
        inv = int(psql(BANCO_R, "SELECT id FROM investigacao WHERE status IN ('concluida','concluida_com_lacunas') "
                                "ORDER BY id DESC LIMIT 1"))
        r, z_rest = ambiente.pacote(inv, "pacote_restaurado")
        checar(r.returncode == 0 and z_rest is not None, f"4 pacote da investigação {inv} gerado pelo ambiente "
               "restaurado (DEK pelo chaveiro, assinatura pelo Vault restaurado)", (r.stdout + r.stderr).strip()[-300:])
        ok, det = verificar(z_rest, "--recalcular") if z_rest else (False, "sem pacote")
        checar(ok, "4 verificador offline aprova o pacote restaurado, com --recalcular", det)
        # o mesmo pacote gerado na origem (chaveiro e Vault da origem)
        papel_o = f"{papel}_o"
        psql(a.banco, f"CREATE ROLE {papel_o} LOGIN INHERIT PASSWORD '{senha_ch}' IN ROLE kc_chaveiro")
        origem = Ambiente(a.banco, "http://127.0.0.1:8200", dsn(app_dsn, a.banco),
                          f"postgresql://{papel_o}:{senha_ch}@{host}/{a.banco}", porta=CPORTA + 1)
        origem.subir_chaveiro()
        try:
            r, z_orig = origem.pacote(inv, "pacote_origem")
        finally:
            origem.parar_chaveiro()
            psql(a.banco, f"DROP ROLE IF EXISTS {papel_o}")
            psql(a.banco, "DELETE FROM pacote WHERE pedido_por='teste-restauracao'")
        if not (z_orig and z_rest):
            raise SystemExit("sem os dois pacotes para comparar: " + (r.stdout + r.stderr)[-300:])
        mo, mr = manifesto(z_orig), manifesto(z_rest)
        checar(mo["custodia"]["raiz_merkle"] == mr["custodia"]["raiz_merkle"]
               and mo["assinatura"] == mr["assinatura"],
               "4 mesma raiz Merkle e mesma chave de assinatura nos pacotes da origem e do restaurado",
               mr["custodia"]["raiz_merkle"][:16])
        fo, fr = arquivos_sem_geracao(z_orig), arquivos_sem_geracao(z_rest)
        checar(fo == fr, "4 mesmos arquivos de conteúdo (eventos, consolidado, pseudônimos, fatias)",
               f"{len(fr)} arquivos" if fo == fr else sorted(k for k in fo.keys() | fr.keys() if fo.get(k) != fr.get(k)))

        # ------------------------------------------------------------ 5. chaveiro fora do ar
        ambiente.parar_chaveiro()
        r, z = ambiente.pacote(inv, "pacote_sem_chaveiro")
        checar(r.returncode != 0 and z is None and "chaveiro" in (r.stdout + r.stderr).lower(),
               "5 chaveiro fora do ar: exportação falha fechado, sem recurso a chave local",
               (r.stdout + r.stderr).strip().splitlines()[-1][:160] if (r.stdout + r.stderr).strip() else "")
        ambiente.subir_chaveiro()
        coleta_com_queda(ambiente, alvo)

        # ------------------------------------------------------------ 6. rotação da KEK
        raiz_tok = {"X-Vault-Token": init["root_token"]}
        from vault_setup import POLITICAS  # noqa: E402  (a mesma política da stack)
        POLITICA = POLITICAS["rotacao"]
        vr = httpx.Client(base_url=rest["vault"], headers=raiz_tok, trust_env=False, timeout=10)
        vr.put("/v1/sys/policies/acl/rotacao", json={"policy": POLITICA}).raise_for_status()
        tok_rot = vr.post("/v1/auth/token/create", json={"policies": ["rotacao"], "ttl": "1h"}).json()["auth"][
            "client_token"]
        (TRAB / "rotacao.token").write_text(tok_rot)
        snippet = (RAIZ / "infra/papeis.sql").read_text().split("\\if :{?senha_rotacao}")[1].split("\\endif")[0]
        psql(BANCO_R, "", stdin=snippet, senha_rotacao=f"'{senha_rot}'")
        rot_env = ambiente.env | {"ROTACAO_DSN": f"postgresql://kc_rotacao:{senha_rot}@{host}/{BANCO_R}",
                                  "ROTACAO_VAULT_TOKEN_FILE": str(TRAB / "rotacao.token")}
        vo = httpx.Client(base_url=rest["vault"], headers={"X-Vault-Token": tok_rot}, trust_env=False, timeout=10)
        env1 = psql(BANCO_R, f"SELECT encode(envelope,'escape') FROM chave_investigacao WHERE investigacao_id={inv} "
                             "AND classe='principal'")
        ctx1 = base64.b64encode(f"kc-auditor/kek|{inv}|principal".encode()).decode()
        negados = [vo.post(f"/v1/transit/{op}/kc-auditor-kek", json={"ciphertext": env1, "context": ctx1}).status_code
                   for op in ("decrypt",)] + [
            vo.post("/v1/transit/datakey/plaintext/kc-auditor-kek", json={"context": ctx1}).status_code,
            vo.post("/v1/transit/sign/kc-auditor-assinatura", json={"input": "eA=="}).status_code]
        checar(negados == [403, 403, 403], "6 o token do Operador do Vault não decifra, não gera DEK e não assina",
               negados)
        md5_antes = bk.resumo(BANCO_R)["eventos_cifrados_md5"]

        def rotacionar(chave, *extra):
            return subprocess.run([sys.executable, "-m", "auditor", "rotacionar", "--chave", chave, *extra], cwd=RAIZ,
                                  env=rot_env, capture_output=True, text=True, timeout=300)

        r = rotacionar("kek")
        res = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else {}
        n_deks = int(psql(BANCO_R, "SELECT count(*) FROM chave_investigacao WHERE destruida_em IS NULL"))
        v2 = int(psql(BANCO_R, "SELECT count(*) FROM chave_investigacao WHERE versao=2 AND envelope LIKE 'vault:v2:%'"))
        checar(r.returncode == 0 and res.get("versao") == 2 and res.get("reenvolvidas") == n_deks == v2,
               "6 KEK girada (v2) e todas as DEKs re-envolvidas pelo rewrap do Vault", res or r.stderr[-300:])
        r2 = rotacionar("kek")
        checar(r2.returncode == 0 and json.loads(r2.stdout.splitlines()[-1])["reenvolvidas"] == n_deks,
               "6 segunda rotação (v3) re-envolve de novo; idempotente por versão", r2.stdout.strip()[-120:])
        checar(bk.resumo(BANCO_R)["eventos_cifrados_md5"] == md5_antes, "6 eventos não recifrados (a DEK não muda)")
        tr = psql(BANCO_R, "SELECT count(*) FROM trilha_auditoria WHERE acao='reenvolver_chave'")
        checar(int(tr) > 0, "6 re-envolvimento registrado na trilha de cada investigação", f"{tr} registros")
        vc = subprocess.run([sys.executable, "-c", "import json; from auditor.db import conectar, verificar_cadeia\n"
                             "with conectar() as cx: print(json.dumps({k: v for k, v in verificar_cadeia(cx).items() "
                             "if v}))"], cwd=RAIZ, env=env_dono, capture_output=True, text=True)
        checar(vc.stdout.strip() == "{}", "6 cadeias continuam íntegras depois da rotação", vc.stdout.strip()[-200:])
        r, z_rot = ambiente.pacote(inv, "pacote_pos_rotacao")
        ok, det = verificar(z_rot, "--recalcular") if z_rot else (False, (r.stdout + r.stderr)[-300:])
        checar(ok and manifesto(z_rot)["custodia"]["raiz_merkle"] == mr["custodia"]["raiz_merkle"],
               "6 pacote depois da rotação: verifica e tem a mesma raiz Merkle", det)

        # ------------------------------------------------------------ 7. segredos e histórico
        def segredo_sha(inst_id):
            p = subprocess.run([sys.executable, "-c", f"import hashlib; from auditor import chaves\n"
                                f"print(hashlib.sha256(chaves.pedir('/v1/segredo', instancia_id={inst_id}, "
                                f"finalidade='sonda')['segredo'].encode()).hexdigest())"],
                               cwd=RAIZ, env=ambiente.env | {"AUDITOR_IDENTIDADE": "operador"}, capture_output=True,
                               text=True)
            return p.stdout.strip() or p.stderr[-200:]
        inst = int(psql(BANCO_R, "SELECT min(id) FROM instancia WHERE segredo_cifrado IS NOT NULL"))
        s_antes = segredo_sha(inst)
        r = rotacionar("segredos")
        res = json.loads(r.stdout.splitlines()[-1]) if r.returncode == 0 else {}
        s_depois = segredo_sha(inst)
        checar(r.returncode == 0 and res.get("reenvolvidas", 0) > 0 and len(s_antes) == 64 and s_antes == s_depois,
               "7 segredos dos service accounts re-envolvidos; o segredo entregue é o mesmo", res or r.stderr[-200:])
        r = rotacionar("historico")
        res = json.loads(r.stdout.splitlines()[-1]) if r.returncode == 0 else {}
        n_hist = int(psql(BANCO_R, "SELECT count(*) FROM historico_identidade WHERE cifrado IS NOT NULL"))
        checar(r.returncode == 0 and res.get("reenvolvidas") == n_hist, "7 histórico de identidade re-envolvido",
               res or r.stderr[-200:])

        # ------------------------------------------------------------ 8. aposentar versões antigas
        vr.post("/v1/transit/keys/kc-auditor-segredos/rotate").raise_for_status()   # versão nova sem re-envolver
        r = rotacionar("segredos", "--aposentar")
        checar(r.returncode != 0 and "ainda na versão antiga" in r.stderr, "8 aposentar recusado com linha ainda na "
               "versão antiga", r.stderr.strip().splitlines()[-1][:140] if r.stderr.strip() else r.returncode)
        r = rotacionar("kek", "--aposentar")
        checar(r.returncode == 0, "8 KEK: versões antigas aposentadas (min_decryption_version)", r.stdout.strip()[-120:])
        d = vr.post("/v1/transit/decrypt/kc-auditor-kek", json={"ciphertext": env1, "context": ctx1})
        checar(d.status_code == 400 and re.search(r"too old|disallowed|min", d.text.lower()), "8 o envelope do backup anterior à rotação não abre "
               "mais: aposentar só depois de expirada a retenção dos backups", f"{d.status_code} {d.text[:90]}")
        r, z = ambiente.pacote(inv, "pacote_pos_aposentar")
        checar(z is not None and verificar(z)[0], "8 com a versão atual, tudo continua legível")

        # ------------------------------------------------------------ 9. K_assinatura
        lista = TRAB / "chaves_publicadas.json"
        shutil.copy(RAIZ / "chaves_publicas/chaves.json", lista)
        g = subprocess.run([sys.executable, "-c", "import json, sys; from pathlib import Path; "
                            "from auditor.rotacao import Vault, girar_assinatura\n"
                            f"print(json.dumps(girar_assinatura(Vault(), [Path({str(lista)!r})])))"],
                           cwd=RAIZ, env=rot_env, capture_output=True, text=True)
        nova = json.loads(g.stdout.strip().splitlines()[-1]) if g.returncode == 0 else {}
        pub = json.loads(lista.read_text())["chaves"]
        v1 = next((k for k in pub if k["key_id"] == "vault:kc-auditor-assinatura:v1"), {})
        checar(nova.get("key_id") == "vault:kc-auditor-assinatura:v2" and v1.get("aposentada_em"),
               "9 K_assinatura v2 publicada; v1 fica só para verificação (aposentada_em)", g.stderr[-200:])
        r, z_v2 = ambiente.pacote(inv, "pacote_assinatura_v2")
        ok, det = verificar(z_v2, "--chaves", str(lista)) if z_v2 else (False, (r.stdout + r.stderr)[-300:])
        checar(ok and manifesto(z_v2)["assinatura"]["key_id"].endswith(":v2"), "9 pacote novo assinado com a v2 "
               "verifica com a lista publicada", det)
        ok, det = verificar(z_rest, "--chaves", str(lista))
        checar(ok, "9 pacote anterior (v1, carimbado antes da rotação) continua verificando", det)
        forjado = assinar_com_versao_antiga(z_v2, vr, v1, TRAB / "pacote_v1_depois.zip")
        ok, det = verificar(forjado, "--chaves", str(lista))
        checar(not ok and "substituída" in det, "9 assinatura com a v1 carimbada depois da rotação é recusada", det[:160])
    finally:
        if ambiente:
            ambiente.parar_chaveiro()
        for b in (BANCO_R,):
            try:
                psql(b, f"DROP OWNED BY {papel}; DROP ROLE IF EXISTS {papel}")
            except Exception:  # noqa: BLE001
                pass
        if not a.manter:
            bk.descartar(BANCO_R, VPORTA)
            subprocess.run(["docker", "exec", bk.PG, "psql", "-U", "keycloak", "-d", "postgres", "-c",
                            f"DROP ROLE IF EXISTS {papel}"], capture_output=True)
        bk.descartar(BANCO_R + "_x", VPORTA + 1)
        (TRAB / "rotacao.token").unlink(missing_ok=True)
    print(f"\n{oks[0]} ok, {len(falhas)} falha(s)")
    sys.exit(1 if falhas else 0)


def coleta_com_queda(amb: Ambiente, alvo: str, dias: int = 20):
    """Coleta no ambiente restaurado com o chaveiro caindo no meio (§5.3): as fatias voltam à fila com o cursor e a
    coleta termina quando ele volta."""
    from datetime import date, timedelta
    ate = date.today() - timedelta(days=1)
    r = amb.auditor("investigar", "--cpf", alvo, "--de", (ate - timedelta(days=dias)).isoformat(), "--ate",
                    ate.isoformat(), "--operador", "teste-restauracao", "--justificativa",
                    "Teste de restauração W6", "--varredura", identidade="operador", timeout=300)
    if not checar(r.returncode == 0 and "investigação " in r.stdout, "5 nova investigação aberta no ambiente "
                  "restaurado (DEKs pelo Vault restaurado)", (r.stdout + r.stderr).strip()[-200:]):
        return
    inv = int(r.stdout.split("investigação ")[1].split()[0])
    w = amb.auditor("worker", "--threads", "2", "--ocioso", "40", identidade="worker", bg=True)
    try:
        t, caiu = time.time(), False
        while time.time() - t < 600:
            st = dict(l.split("|") for l in psql(amb.banco, f"SELECT status, count(*) FROM tarefa WHERE "
                                                             f"investigacao_id={inv} GROUP BY 1").splitlines() if l)
            if int(st.get("concluida", 0)) >= 1 and (int(st.get("pendente", 0)) + int(st.get("executando", 0))) >= 2:
                amb.parar_chaveiro()
                caiu = True
                break
            if psql(amb.banco, f"SELECT status FROM investigacao WHERE id={inv}") in ("concluida",
                                                                                     "concluida_com_lacunas"):
                break
            time.sleep(0.5)
        if not caiu:
            checar(False, "5 chaveiro derrubado no meio da coleta", "a coleta terminou antes (aumente os dias)")
            return
        time.sleep(15)
        st = psql(amb.banco, f"SELECT count(*) FILTER (WHERE status='falhou'), count(*) FILTER (WHERE status IN "
                             f"('pendente','executando')), (SELECT status FROM investigacao WHERE id={inv}) FROM tarefa "
                             f"WHERE investigacao_id={inv}").split("|")
        checar(st[0] == "0" and int(st[1]) > 0 and w.poll() is None and st[2] == "coletando",
               "5 chaveiro caiu no meio da coleta: fatias de volta à fila, nenhuma falha, worker de pé",
               f"{st[1]} fatias aguardando, status {st[2]}")
        amb.subir_chaveiro()
        t = time.time()
        while time.time() - t < 900:
            s = psql(amb.banco, f"SELECT status FROM investigacao WHERE id={inv}")
            if s in ("concluida", "concluida_com_lacunas", "falhou", "parcial"):
                break
            time.sleep(2)
        falhou = psql(amb.banco, f"SELECT count(*) FROM tarefa WHERE investigacao_id={inv} AND status='falhou'")
        checar(s in ("concluida", "concluida_com_lacunas") and falhou == "0",
               "5 chaveiro de volta: a coleta retoma do cursor e termina", f"status {s}")
    finally:
        w.terminate()
        try:
            w.wait(20)
        except subprocess.TimeoutExpired:
            w.kill()


def assinar_com_versao_antiga(zp: Path, vault: httpx.Client, v1: dict, destino: Path) -> Path:
    """Simula quem ainda tivesse acesso à v1 depois da rotação: re-assina o manifesto com ela e carimba agora."""
    sys.path.insert(0, str(RAIZ))
    from auditor import carimbo, merkle
    with zipfile.ZipFile(zp) as z:
        itens = {n: z.read(n) for n in z.namelist()}
    m = json.loads(itens["manifesto.json"])
    m["assinatura"] = {"key_id": v1["key_id"], "algoritmo": "Ed25519", "impressao_digital": v1["impressao_digital"]}
    corpo = merkle.jcs(m)
    s = vault.post("/v1/transit/sign/kc-auditor-assinatura", json={"input": base64.b64encode(corpo).decode(),
                                                                    "key_version": 1})
    s.raise_for_status()
    itens["manifesto.json"] = corpo
    itens["manifesto.sig"] = base64.b64decode(s.json()["data"]["signature"].split(":", 2)[2])
    itens["manifesto.tsr"] = carimbo.pedir(hashlib.sha256(corpo).digest())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in itens.items():
            z.writestr(n, b)
    destino.write_bytes(buf.getvalue())
    return destino


if __name__ == "__main__":
    main()
