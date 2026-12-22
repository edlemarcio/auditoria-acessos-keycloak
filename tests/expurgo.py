"""Guarda e expurgo (PROPOSTA_WEB §5.7) contra a stack real, pela API, com o relógio adiantado só para a investigação
do teste (expurgo.vencer(..., investigacoes=[N])).

  AUDITOR_DSN=<kc_auditor_app>/auditor_w2b AUDITOR_CHAVE=... python tests/expurgo.py

Cria uma investigação nova (kc26, 30 dias, com varredura de falhas sem conta), coletada pelo worker, e percorre:
 1. guarda: gatilho (arquivamento) só por quem tem vínculo; data futura recusada; expurgo previsto = data + prazo da
    tabela de temporalidade;
 2. retenção legal: estado "Em retenção legal" e visão da lista; suspende prazos e pedidos; levantar só por aprovador
    sem vínculo;
 3. expurgo antecipado: pedido por quem tem vínculo, decidido por aprovador sem vínculo (quatro olhos);
 4. terceiros: 90 dias depois da conclusão da análise, o conteúdo da varredura e da conta excluída some e a DEK_t é
    destruída; folhas e raízes ficam; a conta excluída não volta; revelação de terceiro responde 410; pacote novo
    continua íntegro;
 5. aviso 30 dias antes ao investigador, ao aprovador e ao solicitante; pedido programado só depois dos 30 dias;
 6. expurgo aprovado por aprovador sem vínculo: dados, alvo, processo, pacotes em disco e verificações apagados; DEKs
    destruídas; prova do pacote preservada (o pacote baixado antes continua verificável e confere com o hash
    guardado); data efetiva = +35 dias na trilha; cadeia íntegra; estatística sem investigação; nenhum CPF do alvo.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "tests"))
sys.path.insert(0, str(RAIZ))
import analise as base  # noqa: E402

checar, entrar, j, banco = base.checar, base.entrar, base.j, base.banco
AGORA = datetime.now(timezone.utc)


def esperar(u, caminho, ok, limite_s=900, passo=3):
    t, d = time.time(), None
    while time.time() - t < limite_s:
        c, d = j(u, "GET", caminho)
        if c == 200 and ok(d):
            return d
        time.sleep(passo)
    return d


def vencer(N, dias):
    from auditor import expurgo
    from auditor.db import conectar
    with conectar() as cx:
        return expurgo.vencer(cx, AGORA + timedelta(days=dias), [N])


def acoes_guarda(u, N):
    return (j(u, "GET", f"/api/investigacoes/{N}")[1].get("guarda") or {}).get("acoes", [])


def main():
    with banco() as cx:
        sub = {r["username"]: r["sub"] for r in cx.execute("SELECT username, sub FROM usuario")}
    api, wk = base.processos()
    try:
        for u in ("solicitante1", "aprovador1", "aprovador2", "investigador1", "investigador2", "coordenador1"):
            entrar(u)
        # ------------------------------------------------------------ 0. investigação nova, coletada
        hoje = date.today()
        c, r = j("solicitante1", "POST", "/api/investigacoes", json={
            "cpf": base.ALVO, "de": (hoje - timedelta(days=30)).isoformat() + "T00:00:00",
            "ate": hoje.isoformat() + "T00:00:00", "justificativa": "Teste de guarda e expurgo - processo 0042/2026",
            "instancias": ["kc26"], "varredura": True, "tipo_processo": "disciplinar", "processo": "PAD 0042/2026"})
        N = r.get("investigacao")
        checar(c == 201 and N, "0 pedido criado", r)
        c, r = j("aprovador1", "POST", f"/api/investigacoes/{N}/aprovar",
                 json={"investigador": "investigador1", "motivo": "Aprovado para o teste de expurgo"})
        checar(c == 200, "0 aprovado", r)
        c, _ = j("investigador1", "POST", f"/api/investigacoes/{N}/iniciar")
        d = esperar("investigador1", f"/api/investigacoes/{N}",
                    lambda v: v.get("status") in ("concluida", "concluida_com_lacunas", "falhou"))
        checar(d.get("status") in ("concluida", "concluida_com_lacunas"), f"0 investigação {N} coletada", d.get("status"))
        with banco() as cx:
            n_var = cx.execute("SELECT count(*) n FROM evento e JOIN conta c ON c.id=e.conta_id WHERE "
                               "e.investigacao_id=%s AND c.via='varredura'", (N,)).fetchone()["n"]
            cs = cx.execute("SELECT c.id, count(e.*) n FROM conta c JOIN evento e ON e.conta_id=c.id WHERE "
                            "c.investigacao_id=%s AND c.via<>'varredura' AND c.incluida GROUP BY 1 ORDER BY 2 LIMIT 1",
                            (N,)).fetchone()
            hist0 = cx.execute("SELECT count(*) n FROM historico_identidade h JOIN investigacao i ON "
                               "i.alvo_hmac=h.alvo_hmac WHERE i.id=%s", (N,)).fetchone()["n"]
        checar(n_var > 0, "0 a varredura trouxe eventos de terceiros", n_var)
        EXC = cs["id"]
        c, _ = j("investigador1", "POST", f"/api/investigacoes/{N}/contas/{EXC}/excluir",
                 json={"motivo": "Conta de outra pessoa com o mesmo nome (teste)"})
        checar(c == 202, "0 uma conta excluída com justificativa", c)

        # pacote mascarado entregue (P1), baixado, e verificado pela web
        c, r = j("investigador1", "POST", f"/api/investigacoes/{N}/pacotes", json={"sem_mascara": False})
        P1 = r.get("pacote")
        ps = esperar("investigador1", f"/api/investigacoes/{N}/pacotes",
                     lambda l: any(p["pacote"] == P1 and p["status"] in ("pronto", "falhou") for p in l))
        p1 = next(p for p in ps if p["pacote"] == P1)
        checar(p1["status"] == "pronto" and (p1["verificacao"] or {}).get("integro"), "0 pacote P1 pronto e íntegro")
        c, lk = j("investigador1", "POST", f"/api/pacotes/{P1}/link")
        zip1 = Path(tempfile.mkdtemp(prefix="expurgo_")) / "p1.zip"
        r = base.web["investigador1"].get(f"{base.API}{lk['link']}" if lk["link"].startswith("/") else lk["link"],
                                          timeout=120)
        zip1.write_bytes(r.content)
        with zipfile.ZipFile(zip1) as z:
            sha_m1 = hashlib.sha256(z.read("manifesto.json")).hexdigest()
            raiz1 = json.loads(z.read("manifesto.json"))["custodia"]["raiz_merkle"]
        with banco() as cx:
            pv = cx.execute("SELECT prova FROM pacote WHERE id=%s", (P1,)).fetchone()["prova"]
        checar(pv and pv["manifesto_sha256"] == sha_m1 and pv["raizes"]["custodia"] == raiz1 and pv["assinatura"]
               and pv["chave"].get("key_id"), "0 prova do pacote guardada na geração (hash, assinatura, raiz, chave)")
        r = base.web["investigador1"].post(f"{base.API}/api/verificacoes", content=zip1.read_bytes(),
                                           headers={"Content-Type": "application/zip", "X-Nome-Arquivo": "p1.zip"})
        vid = r.json().get("verificacao")
        esperar("investigador1", f"/api/verificacoes/{vid}", lambda v: v["status"] in ("pronta", "falhou"))

        # ------------------------------------------------------------ 1. gatilho
        G = f"/api/investigacoes/{N}/guarda"
        a = acoes_guarda("investigador1", N)
        checar({"informar_gatilho", "concluir_analise", "ativar_retencao", "pedir_expurgo_antecipado"} <= set(a),
               "1 ações da guarda para o investigador designado", a)
        checar(j("investigador2", "POST", f"{G}/gatilho", json={"gatilho": "arquivamento", "data": "2020-01-01"})[0]
               in (403, 404), "1 sem vínculo não informa o gatilho")
        checar(j("investigador1", "POST", f"{G}/gatilho", json={"gatilho": "arquivamento",
                                                                "data": (hoje + timedelta(days=2)).isoformat()})[0] == 422,
               "1 data futura recusada")
        checar(j("investigador1", "POST", f"{G}/gatilho", json={"gatilho": "outro", "data": "2020-01-01"})[0] == 422,
               "1 gatilho fora da lista recusado")
        gat = date(hoje.year - 5, hoje.month, 1) - timedelta(days=40)   # prazo padrão: 60 meses → expurgo já vencido
        c, r = j("investigador1", "POST", f"{G}/gatilho", json={"gatilho": "arquivamento", "data": gat.isoformat()})
        from auditor.expurgo import _somar_meses
        checar(c == 200 and r["expurgo_em"] == _somar_meses(gat, 60).isoformat(),
               "1 expurgo previsto = data do arquivamento + 60 meses (linha '*' da temporalidade)", r)

        # ------------------------------------------------------------ 2. retenção legal
        c, _ = j("investigador1", "POST", f"{G}/retencao", json={"ativar": True, "motivo": "Processo judicial em curso nº 9"})
        c2, v = j("investigador1", "GET", f"/api/investigacoes/{N}")
        checar(c == 200 and v["status"] == "retencao_legal" and v["guarda"]["retencao_legal"],
               "2 estado público 'Em retenção legal'", v.get("status"))
        c, l = j("investigador1", "GET", "/api/investigacoes?visao=retencao")
        checar(any(x["id"] == N for x in l["itens"]), "2 aparece na visão 'Em retenção legal'")
        with banco() as cx:   # o worker (relógio real) pode já ter avisado: o expurgo previsto está vencido
            g0 = cx.execute("SELECT * FROM guarda WHERE investigacao_id=%s", (N,)).fetchone()
        f = vencer(N, 40)
        with banco() as cx:
            g = cx.execute("SELECT * FROM guarda WHERE investigacao_id=%s", (N,)).fetchone()
            np = cx.execute("SELECT count(*) n FROM pedido WHERE investigacao_id=%s AND tipo='expurgo'", (N,)).fetchone()["n"]
        checar(g["aviso_em"] == g0["aviso_em"] and not f["avisos"] and not f["pedidos"] and np == 0,
               "2 em retenção: nenhum aviso novo nem pedido de expurgo, mesmo 40 dias depois", f)
        checar(j("investigador1", "POST", f"{G}/expurgo-antecipado", json={"motivo": "Não precisa mais dos dados"})[0]
               == 409, "2 expurgo antecipado recusado em retenção")
        checar(j("investigador1", "POST", f"{G}/retencao", json={"ativar": False, "motivo": "Processo encerrado agora"})[0]
               in (403, 404), "2 o investigador não levanta a retenção")
        checar("levantar_retencao" in acoes_guarda("aprovador2", N), "2 o aprovador sem vínculo vê a investigação em "
               "retenção e a ação 'levantar'")
        with banco(base.DSN_DONO) as cx:
            cx.execute("UPDATE investigacao SET sigilosa=true WHERE id=%s", (N,))
        checar(j("aprovador2", "GET", f"/api/investigacoes/{N}")[0] in (403, 404)
               and j("aprovador2", "POST", f"{G}/retencao", json={"ativar": False, "motivo": "Sigilosa sem coordenação"})[0]
               in (403, 404), "2 sigilosa: aprovador fora da coordenação não vê nem levanta")
        checar("levantar_retencao" in acoes_guarda("coordenador1", N), "2 sigilosa: a coordenação vê e pode levantar")
        with banco(base.DSN_DONO) as cx:
            cx.execute("UPDATE investigacao SET sigilosa=false WHERE id=%s", (N,))
        c, _ = j("aprovador2", "POST", f"{G}/retencao", json={"ativar": False, "motivo": "Trânsito em julgado informado"})
        v = j("investigador1", "GET", f"/api/investigacoes/{N}")[1]
        checar(c == 200 and v["status"] in ("concluida", "concluida_com_lacunas"), "2 aprovador sem vínculo levanta",
               (c, v.get("status")))

        # ------------------------------------------------------------ 3. expurgo antecipado (quatro olhos)
        c, r = j("investigador1", "POST", f"{G}/expurgo-antecipado", json={"motivo": "Dados não são mais necessários"})
        PA = r.get("pedido")
        checar(c == 202 and PA, "3 pedido de expurgo antecipado aberto", r)
        checar(j("investigador1", "POST", f"{G}/expurgo-antecipado", json={"motivo": "De novo, para ver o limite"})[0]
               == 409, "3 só um pedido aberto por vez")
        checar(j("investigador1", "POST", f"/api/aprovacoes/{PA}/decidir", json={"aprovar": True, "motivo": "eu mesmo"})[0]
               == 403, "3 quem pediu não decide")
        checar(j("solicitante1", "POST", f"/api/aprovacoes/{PA}/decidir", json={"aprovar": True, "motivo": "solicitante"})[0]
               == 403, "3 o solicitante não decide")
        lista = j("aprovador2", "GET", "/api/aprovacoes")[1]
        checar(any(x["pedido"] == PA and x["tipo"] == "expurgo_antecipado" for x in lista),
               "3 o pedido aparece para o aprovador sem vínculo")
        c, r = j("aprovador2", "POST", f"/api/aprovacoes/{PA}/decidir",
                 json={"aprovar": False, "motivo": "Ainda há prazo de contestação"})
        checar(c == 200 and r["status"] == "recusado", "3 aprovador sem vínculo recusa", r)

        # ------------------------------------------------------------ 4. terceiros (DEK_t)
        c, _ = j("investigador1", "POST", f"{G}/analise-concluida")
        checar(c == 200 and j("investigador1", "POST", f"{G}/analise-concluida")[0] == 409,
               "4 investigador marca 'análise concluída' (uma vez)")
        f = vencer(N, 89)
        checar(N not in f["terceiros"], "4 antes de 90 dias os dados de terceiros ficam")
        with banco() as cx:
            ids_t = [x["id"] for x in cx.execute("SELECT id FROM conta WHERE investigacao_id=%s AND (via='varredura' OR "
                                                 "NOT incluida)", (N,))]
            folhas0 = cx.execute("SELECT count(*) n, md5(string_agg(folha, ',' ORDER BY id, folha)) h FROM evento WHERE "
                                 "investigacao_id=%s", (N,)).fetchone()
        f = vencer(N, 91)
        checar(N in f["terceiros"], "4 aos 90 dias da conclusão da análise: descarte", f)
        with banco() as cx:
            q = lambda sql: cx.execute(sql, (N, ids_t)).fetchone()["n"]  # noqa: E731
            checar(q("SELECT count(*) n FROM evento WHERE investigacao_id=%s AND conta_id = ANY(%s) AND cifrado IS NOT "
                     "NULL") == 0 and q("SELECT count(*) n FROM conta WHERE investigacao_id=%s AND id = ANY(%s) AND "
                                        "cifrado IS NOT NULL") == 0
                   and q("SELECT count(*) n FROM conta_extra WHERE investigacao_id=%s AND conta_id = ANY(%s)") == 0,
                   "4 eventos, contas e dados de conta de terceiros e da conta excluída sem conteúdo")
            checar(cx.execute("SELECT count(*) n FROM requisicao WHERE investigacao_id=%s AND (corpo_tipo='linhas' OR "
                              "conta_id = ANY(%s)) AND corpo_cifrado IS NOT NULL", (N, ids_t)).fetchone()["n"] == 0,
                   "4 corpos de requisição da varredura e da conta excluída apagados")
            k = {x["classe"]: x for x in cx.execute("SELECT classe, destruida_em, length(envelope) l FROM "
                                                     "chave_investigacao WHERE investigacao_id=%s", (N,))}
            checar(k["terceiros"]["destruida_em"] and k["terceiros"]["l"] == 0 and not k["principal"]["destruida_em"],
                   "4 DEK_t destruída; a DEK principal continua")
            folhas1 = cx.execute("SELECT count(*) n, md5(string_agg(folha, ',' ORDER BY id, folha)) h FROM evento WHERE "
                                 "investigacao_id=%s", (N,)).fetchone()
            checar(folhas0 == folhas1, "4 folhas (e raízes das fatias) iguais: a cadeia de custódia continua verificável")
            checar(cx.execute("SELECT count(*) n FROM evento WHERE investigacao_id=%s AND NOT (conta_id = ANY(%s)) AND "
                              "cifrado IS NULL", (N, ids_t)).fetchone()["n"] == 0, "4 eventos do alvo intactos")
            tr = cx.execute("SELECT detalhe FROM trilha_auditoria WHERE cadeia=%s AND acao='descartar_terceiros'",
                            (N,)).fetchone()
        checar(tr and tr["detalhe"].get("efetivo_em"), "4 descarte na trilha, com a data efetiva (backups)", tr)
        c, r = j("investigador1", "POST", f"/api/investigacoes/{N}/contas/{EXC}/incluir",
                 json={"motivo": "Reincluir a conta depois do prazo"})
        checar(c == 409 and r.get("erro") == "descartada", "4 conta excluída não volta depois do descarte", r)
        c, _ = j("investigador1", "POST", f"/api/investigacoes/{N}/sessao-analise",
                 json={"motivo_codigo": "identificar_autoria"})
        contas = j("investigador1", "GET", f"/api/investigacoes/{N}/contas")[1]["contas"]
        rot_t = next((x["conta"] for x in contas if x["id"] == EXC), None)
        c, r = j("investigador1", "POST", f"/api/investigacoes/{N}/revelar", json={"classe": "conta", "rotulo": rot_t})
        checar(c == 410 and r.get("erro") == "descartado", "4 revelar a conta excluída depois do descarte: 410", (c, r))
        j("investigador1", "POST", f"/api/investigacoes/{N}/sessao-analise/encerrar")
        checar(j("investigador1", "GET", f"/api/investigacoes/{N}/dashboard")[0] == 200, "4 dashboard do alvo continua")
        c, r = j("investigador1", "POST", f"/api/investigacoes/{N}/pacotes", json={"sem_mascara": False})
        P2 = r.get("pacote")
        ps = esperar("investigador1", f"/api/investigacoes/{N}/pacotes",
                     lambda l: any(p["pacote"] == P2 and p["status"] in ("pronto", "falhou") for p in l))
        p2 = next(p for p in ps if p["pacote"] == P2)
        checar(p2["status"] == "pronto" and (p2["verificacao"] or {}).get("integro"),
               "4 pacote gerado depois do descarte continua íntegro", (p2.get("verificacao") or {}).get("frase"))
        itens = [x["texto"] for x in (p2.get("verificacao") or {}).get("itens", [])]
        checar(any("descartados no fim do prazo" in t for t in itens), "4 o verificador declara os eventos descartados")

        # ------------------------------------------------------------ 5. aviso e pedido programado
        with banco() as cx:
            g = cx.execute("SELECT aviso_em FROM guarda WHERE investigacao_id=%s", (N,)).fetchone()
            av = {x["sub"] for x in cx.execute("SELECT sub FROM notificacao WHERE investigacao_id=%s AND "
                                                "tipo='aviso_expurgo'", (N,))}
        checar(g["aviso_em"] is not None and {sub["investigador1"], sub["solicitante1"], sub["aprovador1"]} <= av,
               "5 aviso de expurgo ao investigador, ao solicitante e ao aprovador")
        f = vencer(N, 110)
        checar(N not in f["pedidos"], "5 sem pedido antes de 30 dias do aviso")
        f = vencer(N, 122)
        checar(N in f["pedidos"], "5 30 dias depois do aviso: pedido de expurgo programado", f)
        with banco() as cx:
            PE = cx.execute("SELECT id FROM pedido WHERE investigacao_id=%s AND tipo='expurgo' AND status='aguardando'",
                            (N,)).fetchone()["id"]
        checar(j("investigador1", "POST", f"/api/aprovacoes/{PE}/decidir", json={"aprovar": True, "motivo": "eu"})[0]
               == 403, "5 investigador não decide o expurgo")
        c, r = j("aprovador2", "POST", f"/api/aprovacoes/{PE}/decidir",
                 json={"aprovar": True, "motivo": "Prazo de guarda vencido e sem retenção legal"})
        checar(c == 200 and r["status"] == "aprovado", "5 aprovador sem vínculo aprova", r)

        # ------------------------------------------------------------ 6. expurgo
        v = esperar("investigador1", f"/api/investigacoes/{N}", lambda v: v.get("status") == "expurgada", 300)
        checar(v.get("status") == "expurgada", "6 investigação expurgada pelo worker de pacotes", v.get("status"))
        checar(not v.get("alvo_mascarado") and not v.get("processo") and not v.get("justificativa"),
               "6 detalhe sem alvo, processo e justificativa")
        pv = {p["pacote"]: p for p in (v.get("expurgo") or {}).get("pacotes", [])}
        checar(P1 in pv and pv[P1]["manifesto_sha256"] == sha_m1 and pv[P1]["prova"]["assinatura"],
               "6 restam hash e assinatura do manifesto de cada pacote")
        checar(j("investigador1", "GET", f"/api/investigacoes/{N}/dashboard")[0] == 409,
               "6 dashboard indisponível (409)")
        checar(j("investigador1", "POST", f"/api/investigacoes/{N}/pacotes", json={"sem_mascara": False})[0] == 409,
               "6 não gera pacote novo")
        with banco(base.DSN_DONO) as cx:
            cont = {t: cx.execute(f"SELECT count(*) n FROM {t} WHERE investigacao_id=%s", (N,)).fetchone()["n"]
                    for t in ("evento", "conta_extra", "requisicao", "pseudonimo", "agregado_hora", "agregado_ip",
                              "destaque", "analise", "documento", "revelacao", "sessao_analise", "conta_decisao")}
            checar(not any(cont.values()), "6 dados apagados do banco vivo", {k: v for k, v in cont.items() if v})
            i = cx.execute("SELECT * FROM investigacao WHERE id=%s", (N,)).fetchone()
            checar(all(i[c] is None for c in ("alvo_cifrado", "alvo_hmac", "alvo_mascarado", "processo_cifrado",
                                              "processo_hmac", "justificativa", "justificativa_cifrada")),
                   "6 campos do alvo, do processo e da justificativa apagados")
            checar(cx.execute("SELECT count(*) n FROM conta WHERE investigacao_id=%s AND (cifrado IS NOT NULL OR "
                              "username IS NOT NULL OR user_id IS NOT NULL)", (N,)).fetchone()["n"] == 0,
                   "6 contas sem dado pessoal (fica o pseudônimo das fatias)")
            checar(cx.execute("SELECT count(*) n FROM chave_investigacao WHERE investigacao_id=%s AND (destruida_em IS "
                              "NULL OR length(envelope) > 0)", (N,)).fetchone()["n"] == 0, "6 todas as DEKs destruídas")
            checar(cx.execute("SELECT count(*) n FROM selo WHERE investigacao_id=%s", (N,)).fetchone()["n"] > 0,
                   "6 selos (raízes e contagens das fatias) ficam")
            checar(cx.execute("SELECT count(*) n FROM verificacao WHERE resultado->'resumo'->>'investigacao' = %s",
                              (str(N),)).fetchone()["n"] == 0, "6 verificações de pacote da investigação apagadas")
            arqs = [x["arquivo"] for x in cx.execute("SELECT arquivo FROM pacote WHERE investigacao_id=%s", (N,))]
            checar(not any(arqs) and not any((RAIZ / "saida/pacotes" / str(p)).exists() for p in (P1, P2)),
                   "6 arquivos de pacote apagados do disco")
            g = cx.execute("SELECT * FROM guarda WHERE investigacao_id=%s", (N,)).fetchone()
            tr = cx.execute("SELECT detalhe FROM trilha_auditoria WHERE cadeia=%s AND acao='expurgar'", (N,)).fetchone()
            checar(g["expurgo_efetivo_em"] - g["expurgada_em"] == timedelta(days=35) and tr
                   and tr["detalhe"]["efetivo_em"] == g["expurgo_efetivo_em"].date().isoformat(),
                   "6 data efetiva = expurgo + 35 dias (retenção dos backups), na trilha")
            hist1 = cx.execute("SELECT count(*) n FROM historico_identidade h WHERE h.alvo_hmac IN (SELECT alvo_hmac "
                               "FROM investigacao WHERE status<>'expurgada' AND alvo_hmac IS NOT NULL)").fetchone()["n"]
            checar(hist0 == 0 or hist1 > 0, "6 historico_identidade fica: há outras investigações do mesmo alvo")
            est = cx.execute("SELECT * FROM estatistica_institucional WHERE tipo_processo='disciplinar'").fetchall()
            colunas = {c.name for c in cx.execute("SELECT * FROM estatistica_institucional LIMIT 0").description}
            checar(est and "investigacao_id" not in colunas, "6 estatística institucional somada, sem investigação")
            txt = json.dumps([dict(i), dict(g)] + [dict(x) for x in cx.execute(
                "SELECT prova, verificacao FROM pacote WHERE investigacao_id=%s", (N,))] + [dict(x) for x in cx.execute(
                "SELECT detalhe FROM trilha_auditoria WHERE cadeia=%s", (N,))], default=str)
            checar(base.ALVO not in txt and base.ALVO[:9] not in txt, "6 nenhum CPF do alvo no que resta")
        lst = j("aprovador2", "GET", "/api/estatistica-institucional")[1]
        checar(all(x["investigacoes"] >= 5 for x in lst), "6 estatística só mostra células com 5 investigações ou mais")
        c, r = j("auditor1", "GET", f"/api/trilha/verificar?investigacao={N}") if "auditor1" in base.web else (None, None)
        if c is None:
            entrar("auditor1")
            c, r = j("auditor1", "GET", f"/api/trilha/verificar?investigacao={N}")
        checar(c == 200 and r["integras"] == r["cadeias"], "6 cadeia da investigação íntegra depois do expurgo", r)
        from auditor import chaves, sigilo
        try:
            sigilo.Cofre(N, "exportar")
            ilegivel = False
        except chaves.Recusado:
            ilegivel = True
        checar(ilegivel, "6 a DEK não abre mais")
        from auditor.casos import verificar_gerado
        vr = verificar_gerado(zip1)
        with zipfile.ZipFile(zip1) as z:
            checar(vr["integro"] and hashlib.sha256(z.read("manifesto.json")).hexdigest() == pv[P1]["manifesto_sha256"],
                   "6 o pacote nos autos continua verificável e confere com o hash guardado", vr.get("frase"))
        for u, campo in (("investigador1", "retencao"), ("aprovador2", "pedido")):
            checar(j(u, "POST", f"{G}/retencao", json={"ativar": True, "motivo": "Depois do expurgo não"})[0] == 409,
                   f"6 nada de guarda depois do expurgo ({u})")

        # ------------------------------------------------------------ temporalidade
        checar(j("aprovador2", "PUT", "/api/temporalidade/disciplinar",
                 json={"meses": 120, "fundamento": "Tabela de temporalidade, item 12"})[0] == 403,
               "7 só a coordenação mantém a tabela de temporalidade")
        c, _ = j("coordenador1", "PUT", "/api/temporalidade/disciplinar",
                 json={"meses": 120, "fundamento": "Tabela de temporalidade, item 12 (teste)"})
        t = {x["tipo_processo"]: x["meses"] for x in j("aprovador2", "GET", "/api/temporalidade")[1]}
        checar(c == 200 and t.get("disciplinar") == 120 and t.get("*") == 60, "7 coordenação cadastra o prazo", t)
        with banco(base.DSN_DONO) as cx:
            cx.execute("DELETE FROM temporalidade WHERE tipo_processo='disciplinar'")
    finally:
        for p in (api, wk):
            p.terminate()
    print(f"\n{base.oks[0]} ok, {len(base.falhas)} falha(s)")
    for f in base.falhas:
        print("  -", f)
    sys.exit(1 if base.falhas else 0)


if __name__ == "__main__":
    main()
