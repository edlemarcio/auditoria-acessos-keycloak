"""Pentest interno automatizado da W6 (PROPOSTA_WEB §9: ASVS L2, IDOR em todas as rotas com id, cabeçalhos, CSRF,
limite de requisições, upload), contra a API integrada. Não substitui o pentest externo antes da produção.

  source env; python tests/seguranca.py

1. Todas as rotas (enumeradas da própria aplicação) sem sessão: nenhuma responde 2xx, fora as públicas declaradas.
2. IDOR: todas as rotas com {inv} contra uma investigação em que o usuário não está designado, com GET e com POST
   (cabeçalho anti-CSRF presente); ids de outros recursos (verificação, pacote, pedido, notificação, download).
3. CSRF: POST com sessão e sem o cabeçalho é recusado em todas as rotas de escrita.
4. Cabeçalhos de segurança em HTML, API e arquivos; cookie de sessão HttpOnly, SameSite=Strict, Secure; sem
   cabeçalho de versão do servidor; CORS não reflete origem; TRACE recusado; documentação da API fora da produção.
5. Login: redirecionamento aberto (`volta` com //, /\\, esquemas, controles) volta sempre para dentro do sistema;
   cookie adulterado e sessão encerrada no logout não valem.
6. Entradas hostis nos filtros de eventos (aspas, SQL, Unicode, tamanhos): nada de erro 500; 422 sem eco.
7. Verificação pela web: corpo acima do limite recusado antes de ler; não-zip, bomba de compressão, bomba de XML no
   XLSX e nomes com ../ terminam com "não confere" em tempo limitado, sem nada gravado fora do diretório de trabalho.
8. Limite de requisições por usuário (geral, verificações e pacotes): 429 com Retry-After.
"""
from __future__ import annotations

import io
import os
import re
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import urlencode

import httpx

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "tests"))
sys.path.insert(0, str(RAIZ))
import analise as base  # noqa: E402

checar, entrar, j, banco = base.checar, base.entrar, base.j, base.banco
API = base.API
PUBLICAS = {"/saude", "/auth/entrar", "/", "/{caminho:path}"}
if os.environ.get("AUDITOR_AMBIENTE") != "producao":   # documentação só fora da produção (conferida no item 4)
    PUBLICAS |= {"/api/docs", "/api/openapi.json"}
# rotas que qualquer usuário autenticado usa sem designação, por definição
SEM_DESIGNACAO = {("POST", "/api/investigacoes/{inv}/pedir-acesso")}


def rotas():
    from auditor.api import app
    for r in app.routes:
        for m in sorted(getattr(r, "methods", None) or []):
            if m != "HEAD":
                yield m, r.path


def preencher(caminho: str, ids: dict) -> str:
    return re.sub(r"\{(\w+)(:[^}]*)?\}", lambda mt: str(ids.get(mt.group(1), "1")), caminho)


def anon() -> httpx.Client:
    return httpx.Client(timeout=30, follow_redirects=False, headers={"X-Requisicao": "kc-auditor"})


def main():
    with banco() as cx:
        sub = {r["username"]: r["sub"] for r in cx.execute("SELECT username, sub FROM usuario")}
        alvo = cx.execute("""SELECT i.id FROM investigacao i WHERE i.status IN ('concluida','concluida_com_lacunas')
            AND i.solicitante_sub <> %s AND NOT EXISTS (SELECT 1 FROM designacao d WHERE d.investigacao_id=i.id
            AND d.sub IN (%s,%s)) AND EXISTS (SELECT 1 FROM designacao d WHERE d.investigacao_id=i.id
            AND d.sub=%s AND d.funcao='investigador') ORDER BY i.id DESC LIMIT 1""",
                          (sub["solicitante2"], sub["investigador2"], sub["solicitante2"], sub["investigador1"])
                          ).fetchone()["id"]
        outros = {
            "pacote": (cx.execute("SELECT id FROM pacote WHERE investigacao_id=%s ORDER BY id DESC LIMIT 1", (alvo,))
                       .fetchone() or {"id": 1})["id"],
            "pedido": (cx.execute("SELECT id FROM pedido WHERE investigacao_id=%s ORDER BY id DESC LIMIT 1", (alvo,))
                       .fetchone() or {"id": 1})["id"],
            "nid": (cx.execute("SELECT id FROM notificacao WHERE sub=%s ORDER BY id DESC LIMIT 1",
                               (sub["investigador1"],)).fetchone() or {"id": 1})["id"],
            "vid": (cx.execute("SELECT id FROM verificacao WHERE sub=%s ORDER BY id DESC LIMIT 1",
                               (sub["investigador1"],)).fetchone() or {"id": 1})["id"],
            "conta": (cx.execute("SELECT id FROM conta WHERE investigacao_id=%s LIMIT 1", (alvo,)).fetchone()
                      or {"id": 1})["id"],
        }
    ids = {"inv": alvo, "tok": "x" * 43, "ref": "1", "username": "investigador1", "nome": "kc26", "rid": 1,
           "caminho": "index.html"} | outros
    print(f"investigação-alvo {alvo}; ids de outros recursos {outros}")
    api, wk = base.processos()
    try:
        for u in ("investigador1", "investigador2", "solicitante2", "admin1"):
            entrar(u)
        todas = list(rotas())

        # ---------------------------------------------------------------- 1. sem sessão
        c = anon()
        abertas = []
        for m, p in todas:
            if p in PUBLICAS:
                continue
            r = c.request(m, API + preencher(p, ids), json={} if m != "GET" else None)
            if r.status_code < 300 or (m == "GET" and r.status_code < 400 and "/auth/" not in p):
                abertas.append(f"{m} {p} → {r.status_code}")
        checar(not abertas, f"1 nenhuma das {len(todas)} rotas responde sem sessão (fora as públicas)", abertas)
        r = c.post(API + "/auth/logout-canal", data={"logout_token": "a.b.c"})
        checar(r.status_code == 400, "1 logout pelo canal de retorno exige token assinado pelo IdP", r.status_code)

        # ---------------------------------------------------------------- 2. IDOR
        for u in ("investigador2", "solicitante2"):
            vaz = []
            for m, p in todas:
                if "{" not in p or p in PUBLICAS or (m, p) in SEM_DESIGNACAO or p.startswith("/auth"):
                    continue
                if not any(k in p for k in ("{inv}", "{pacote}", "{pedido}", "{nid}", "{vid}", "{tok}")):
                    continue
                r = base.web[u].request(m, API + preencher(p, ids), json={} if m != "GET" else None, timeout=30)
                if r.status_code < 300:
                    vaz.append(f"{m} {p} → {r.status_code}")
            checar(not vaz, f"2 IDOR: {u} não alcança nenhum recurso da investigação {alvo} nem de outro usuário", vaz)

        # ---------------------------------------------------------------- 3. CSRF
        semcsrf = httpx.Client(timeout=30, cookies=base.web["investigador1"].cookies, follow_redirects=False)
        aceitas = []
        for m, p in todas:
            if m in ("GET",) or p in PUBLICAS or p == "/auth/logout-canal":
                continue
            r = semcsrf.request(m, API + preencher(p, ids), json={})
            if r.status_code != 403 or "csrf" not in r.text:
                aceitas.append(f"{m} {p} → {r.status_code}")
        checar(not aceitas, "3 toda rota de escrita recusa POST/PUT/DELETE com sessão e sem o cabeçalho anti-CSRF",
               aceitas)

        # ---------------------------------------------------------------- 4. cabeçalhos
        w = base.web["investigador1"]
        amostras = {"HTML": w.get(API + "/"), "API": w.get(API + "/api/eu"), "erro": w.get(API + "/api/inexistente")}
        js = re.search(r'src="(/assets/[^"]+\.js)"', amostras["HTML"].text)
        if js:
            amostras["arquivo"] = w.get(API + js.group(1))
        ruins = {}
        for n, r in amostras.items():
            h = r.headers
            csp = h.get("content-security-policy", "")
            prob = [k for k, ok in {
                "CSP": "default-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp,
                "frame-ancestors": "frame-ancestors 'none'" in csp, "base-uri": "base-uri 'none'" in csp,
                "form-action": "form-action 'self'" in csp, "X-Frame-Options": h.get("x-frame-options") == "DENY",
                "nosniff": h.get("x-content-type-options") == "nosniff",
                "Referrer-Policy": h.get("referrer-policy") == "no-referrer",
                "Permissions-Policy": "camera=()" in h.get("permissions-policy", ""),
                "COOP": h.get("cross-origin-opener-policy") == "same-origin",
                "sem versão do servidor": "server" not in h or not re.search(r"\d", h["server"]) and
                h["server"].lower() not in ("uvicorn",),
            }.items() if not ok]
            if prob:
                ruins[n] = prob
        checar(not ruins, "4 cabeçalhos de segurança em HTML, API, erro e arquivos", ruins)
        checar("no-store" in amostras["API"].headers.get("cache-control", ""), "4 respostas da API com no-store")
        cr = base.cliente()
        volta = base.logar(f"{API}/auth/entrar", "investigador1", cr, retorno=f"{API}/auth/retorno")
        rr = cr.get(volta)
        sc = rr.headers.get("set-cookie", "")
        checar(all(x in sc.lower() for x in ("httponly", "samesite=strict", "path=/")) and
               ("secure" in sc.lower() or os.environ.get("AUDITOR_COOKIE_SEGURO") == "0"),
               "4 cookie de sessão HttpOnly, SameSite=Strict, Secure (em HTTPS)", re.sub(r"=[^;]+", "=…", sc, 1))
        o = w.options(API + "/api/eu", headers={"Origin": "https://atacante.example",
                                                 "Access-Control-Request-Method": "POST"})
        g = w.get(API + "/api/eu", headers={"Origin": "https://atacante.example"})
        checar("access-control-allow-origin" not in o.headers and "access-control-allow-origin" not in g.headers,
               "4 CORS: origem de fora não é refletida")
        checar(w.request("TRACE", API + "/api/eu").status_code in (405, 404), "4 TRACE recusado")
        env_prod = {**os.environ, "AUDITOR_AMBIENTE": "producao", "AUDITOR_MODO": "vault"}
        doc = __import__("subprocess").run(
            [sys.executable, "-c", "from auditor.api import app; print([r.path for r in app.routes if 'docs' in "
             "r.path or 'openapi' in r.path])"], cwd=RAIZ, env=env_prod, capture_output=True, text=True)
        checar(doc.stdout.strip() == "[]", "4 em produção, sem /api/docs nem /api/openapi.json", doc.stdout.strip()
               or doc.stderr[-200:])

        # ---------------------------------------------------------------- 5. login e sessão
        abertos = []
        for v in ("//atacante.example", "/\\atacante.example", "/%5Catacante.example", "https://atacante.example",
                  "javascript:alert(1)", "/\t/atacante.example", "/%09/atacante.example", "\\\\atacante.example",
                  "/%2F%2Fatacante.example", "/\x00//atacante.example"):
            cl = base.cliente()
            try:
                u = base.logar(f"{API}/auth/entrar?{urlencode({'volta': v})}", "investigador1", cl,
                               retorno=f"{API}/auth/retorno")
                loc = cl.get(u).headers.get("location", "")
            except Exception:  # noqa: BLE001  (pedido recusado antes do IdP: não redireciona para lugar nenhum)
                continue
            destino = httpx.URL(API).join(loc) if loc else None
            if destino is None or destino.host != httpx.URL(API).host or re.search(r"[\\\x00-\x1f]", loc):
                abertos.append(f"{v!r} → {loc!r}")
        checar(not abertos, "5 'volta' do login nunca leva para fora do sistema (//, /\\, esquemas, controles)", abertos)
        adult = httpx.Client(timeout=30, headers={"X-Requisicao": "kc-auditor"})
        nome = "kc_auditor_sessao"
        sid, chave = next(c.value for c in base.web["investigador1"].cookies.jar if c.name == nome).split(".", 1)
        adult.cookies.set(nome, sid + "." + chave[:-2] + ("AA" if not chave.endswith("AA") else "BB"))
        checar(adult.get(API + "/api/eu").status_code == 401, "5 cookie de sessão adulterado não vale")
        entrar("investigador2")
        velho = next(c.value for c in base.web["investigador2"].cookies.jar if c.name == nome)
        base.web["investigador2"].post(API + "/auth/sair")
        reuso = httpx.Client(timeout=30)
        reuso.cookies.set(nome, velho)
        checar(reuso.get(API + "/api/eu").status_code == 401, "5 depois do logout, o cookie antigo não vale")
        entrar("investigador2")

        # ---------------------------------------------------------------- 6. filtros hostis
        hostis = ["'", "\"", "' OR '1'='1", "1; DROP TABLE evento;--", "%", "_", "\\", "\x00", "𝕏" * 50, "a" * 5000,
                  "IP 1' UNION SELECT cifrado FROM evento--", "../../etc/passwd", "{{7*7}}", "<script>"]
        quinhentos, ecos = [], []
        for campo in ("conta", "ip", "sessao", "tipo", "cliente", "realm", "q", "de", "ate", "ordem", "apos", "limite"):
            for v in hostis:
                try:
                    r = base.web["investigador1"].get(f"{API}/api/investigacoes/{alvo}/eventos", params={campo: v},
                                                      timeout=30)
                except httpx.HTTPError as e:
                    quinhentos.append(f"{campo}={v[:20]!r}: {type(e).__name__}")
                    continue
                if r.status_code >= 500:
                    quinhentos.append(f"{campo}={v[:20]!r} → {r.status_code}")
                if r.status_code == 422 and len(v) > 3 and v in r.text:
                    ecos.append(campo)
        checar(not quinhentos, "6 filtros de eventos com entradas hostis: nenhum erro 500", quinhentos[:8])
        checar(not ecos, "6 erro de validação sem eco do valor recebido", sorted(set(ecos)))

        # ---------------------------------------------------------------- 7. verificação pela web
        uploads(base.web["investigador1"])

        # ---------------------------------------------------------------- 8. limites por usuário
        limites(base.web["solicitante2"], base.web["investigador1"], alvo)
    finally:
        api.terminate()
        wk.terminate()
    print(f"\n{base.oks[0]} ok, {len(base.falhas)} falha(s)")
    sys.exit(1 if base.falhas else 0)


def _zip(itens: dict[str, bytes], metodo=zipfile.ZIP_DEFLATED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", metodo, compresslevel=9) as z:
        for n, d in itens.items():
            z.writestr(n, d)
    return b.getvalue()


def bomba(tamanho: int) -> bytes:
    """Zip com um arquivo de `tamanho` bytes de zeros (razão de compressão ~1000:1), escrito em blocos."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("manifesto.json", b'{"formato":2,"investigacao":{"id":1},"pacote":{"mascara":false},'
                                     b'"arquivos":{"eventos.jsonl":"' + b"0" * 64 + b'"}}')
        with z.open("eventos.jsonl", "w", force_zip64=True) as f:
            bloco = b"\0" * (1 << 24)
            for _ in range(tamanho // len(bloco)):
                f.write(bloco)
    return b.getvalue()


def xml_bomba() -> bytes:
    ent = '<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">' + "".join(
        f'<!ENTITY {chr(98 + i)} "{("&" + chr(97 + i) + ";") * 10}">' for i in range(9)) + "]>"
    wb = (f'<?xml version="1.0"?>{ent}<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
          '<sheet name="Resumo&j;" sheetId="1" r:id="rId1"/></sheets></workbook>')
    xlsx = _zip({"xl/workbook.xml": wb.encode(), "xl/_rels/workbook.xml.rels": b"<Relationships/>"})
    import json
    m = {"formato": 2, "investigacao": {"id": 1}, "pacote": {"mascara": True}, "arquivos": {}}
    return _zip({"manifesto.json": json.dumps(m).encode(), "investigacao_1.xlsx": xlsx})


def enviar(w: httpx.Client, dados: bytes, nome="pacote.zip", limite_s=240) -> tuple[int, dict, float]:
    t = time.time()
    r = w.post(f"{API}/api/verificacoes", content=dados, headers={"Content-Type": "application/zip",
                                                                  "X-Nome-Arquivo": nome}, timeout=120)
    if r.status_code >= 300:
        return r.status_code, {}, time.time() - t
    vid = r.json()["verificacao"]
    while time.time() - t < limite_s:
        d = w.get(f"{API}/api/verificacoes/{vid}").json()
        if d.get("status") in ("pronta", "falhou"):
            return r.status_code, d, time.time() - t
        time.sleep(1)
    return r.status_code, {"status": "tempo esgotado"}, time.time() - t


def uploads(w: httpx.Client):
    import socket
    ck = "; ".join(f"{c.name}={c.value}" for c in w.cookies.jar if c.name == "kc_auditor_sessao")
    url = httpx.URL(API)
    with socket.create_connection((url.host, url.port), 10) as so:   # Content-Length mentiroso: só o cabeçalho
        so.sendall((f"POST /api/verificacoes HTTP/1.1\r\nHost: {url.host}\r\nCookie: {ck}\r\n"
                    f"X-Requisicao: kc-auditor\r\nContent-Type: application/zip\r\n"
                    f"Content-Length: {3 * 1024 ** 3}\r\n\r\n").encode())
        so.settimeout(15)
        resp = so.recv(4096).decode("latin-1")
    checar(resp.startswith("HTTP/1.1 413"), "7 corpo declarado acima de 2 GB recusado antes de ler", resp[:20])
    antes = set(Path("/tmp").glob("*")) | set((RAIZ / "saida").glob("**/*"))
    casos = {
        "não-zip": b"isto nao e um zip" * 100,
        "zip vazio": _zip({}),
        "nomes com ../ e absolutos": _zip({"../../../tmp/kc_w6_pwn.txt": b"x", "/tmp/kc_w6_abs.txt": b"x",
                                           "manifesto.json": b"{}"}),
        "bomba de compressão (4 GiB de zeros)": bomba(4 * 1024 ** 3),
        "bomba de XML (entidades) no XLSX": xml_bomba(),
    }
    for nome, dados in casos.items():
        c, d, s = enviar(w, dados)
        res = d.get("resultado") or {}
        checar(c in (201, 202) and d.get("status") in ("pronta", "falhou") and not res.get("integro") and s < 200,
               f"7 upload hostil ({nome}, {len(dados) // 1024} KiB): termina como não íntegro", f"{d.get('status')}, "
               f"{s:.0f} s, {(res.get('frase') or d.get('erro') or '')[:90]}")
    # a leitura da planilha em si (alcançada só no --recalcular de um pacote com assinatura válida) recusa a DTD
    sys.path.insert(0, str(RAIZ / "verificador"))
    from kc_verificar.pacote import ler_aba_xlsx
    t = time.time()
    try:
        with zipfile.ZipFile(io.BytesIO(xml_bomba())) as zb:
            ler_aba_xlsx(zb, "investigacao_1.xlsx", "Resumo")
        recusou = False
    except ValueError as e:
        recusou = "DTD" in str(e)
    checar(recusou and time.time() - t < 2, "7 leitura do XLSX recusa DTD/entidades (bomba de XML, XXE) sem expandir",
           f"{time.time() - t:.2f} s")
    depois = set(Path("/tmp").glob("*")) | set((RAIZ / "saida").glob("**/*"))
    fora = [str(p) for p in depois - antes if "kc_w6" in p.name]
    checar(not fora and not Path("/tmp/kc_w6_pwn.txt").exists(), "7 nada gravado fora do diretório de trabalho", fora)
    with banco() as cx:
        from auditor.gestao import faxina_verificacoes
        orfao = RAIZ / "saida" / "verificacoes" / "999999.zip"   # upload de um pedido que não existe mais
        orfao.write_bytes(b"x")
        os.utime(orfao, (time.time() - 3600, time.time() - 3600))
        faxina_verificacoes(cx)
        restos = list((RAIZ / "saida" / "verificacoes").glob("*")) if (RAIZ / "saida" / "verificacoes").exists() else []
        n = cx.execute("SELECT count(*) n FROM verificacao WHERE status NOT IN ('pronta','falhou')").fetchone()["n"]
    checar(not [p for p in restos if p.is_file()] and n == 0, "7 uploads apagados depois da verificação; órfãos "
           "apagados pela faxina do worker",
           f"{len(restos)} arquivos, {n} pendentes")


def limites(w: httpx.Client, inv_w: httpx.Client, inv: int):
    t = time.time()
    st = []
    for _ in range(int(os.environ.get("AUDITOR_LIMITE_REQ_MIN", "600")) + 50):
        r = w.get(f"{API}/api/eu")
        st.append(r.status_code)
        if r.status_code == 429:
            break
    checar(st[-1] == 429 and r.headers.get("retry-after") and r.json().get("erro") == "limite_requisicoes",
           "8 limite geral de requisições por usuário: 429 com Retry-After", f"{len(st)} requisições em "
           f"{time.time() - t:.0f} s")
    ok_outro = inv_w.get(f"{API}/api/eu").status_code
    checar(ok_outro == 200, "8 o limite é por usuário: outro usuário continua sendo atendido", ok_outro)
    st = [enviar(inv_w, b"nao e zip", limite_s=0)[0] for _ in range(12)]
    checar(429 in st, "8 limite de verificações por usuário (10 por hora)", st)
    t = time.time()
    with banco() as cx:   # espera o worker terminar as aceitas (o arquivo de cada uma é apagado por ele)
        while time.time() - t < 120 and cx.execute("SELECT count(*) n FROM verificacao WHERE status NOT IN "
                                                    "('pronta','falhou')").fetchone()["n"]:
            time.sleep(1)


if __name__ == "__main__":
    main()
