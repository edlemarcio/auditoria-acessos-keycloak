"""Guarda e expurgo (PROPOSTA_WEB §5.7).

Linha do tempo de uma investigação terminada (concluída, com lacunas, interrompida, falhou ou cancelada):

1. **Análise concluída**: o investigador marca, ou o sistema marca 60 dias depois do fim da coleta.
2. **Dados de terceiros e de contas excluídas**: 90 dias depois da conclusão da análise (com retenção legal, a
   contagem só começa quando ela é levantada), o conteúdo cifrado desses eventos, das contas, dos dados de conta e
   dos corpos de requisição é apagado e a `DEK_t` é destruída. Ficam as folhas, as raízes e as contagens das fatias,
   para a cadeia de custódia continuar verificável; a revelação seletiva desses eventos deixa de ser possível. Conta
   excluída não pode mais ser reincluída: é preciso reexecutar.
3. **Gatilho**: o investigador ou o solicitante informa o arquivamento ou o trânsito em julgado e a data. O expurgo
   fica previsto para a data + o prazo da tabela de temporalidade do tipo de processo.
4. **Aviso** ao investigador, ao aprovador e ao solicitante 30 dias antes. O expurgo nunca acontece antes de 30 dias
   do aviso.
5. **Pedido de expurgo**: na data, o sistema abre o pedido; um aprovador sem vínculo com a investigação o decide
   (quatro olhos). O expurgo antecipado é pedido por quem tem vínculo e decidido do mesmo jeito.
6. **Expurgo** (worker de pacotes, que tem os arquivos): guarda a prova de cada pacote, destrói as DEKs, apaga os
   dados, os campos do alvo e do processo, os pacotes em disco, as verificações e a comparação; apaga o
   `historico_identidade` se for a última investigação do alvo; soma a investigação na estatística institucional.
   Fica efetivo quando o último backup com a DEK expira (35 dias); essa data vai para a trilha.

Retenção legal (processo em curso, ordem judicial) suspende os passos 2, 4, 5 e 6. Qualquer pessoa com vínculo e
qualquer aprovador põem a retenção (proteger nunca é arriscado); levantar é de um aprovador sem vínculo, com
autenticação recente.
"""
from __future__ import annotations

import base64
import json
import shutil
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from psycopg.types.json import Jsonb

from . import gestao
from .acesso import Ator, Negado, funcoes, sem_acesso
from .db import conectar, trilha

TERMINADAS = ("concluida", "concluida_com_lacunas", "parcial", "falhou", "cancelada")
ANALISE_AUTOMATICA = timedelta(days=60)
PRAZO_TERCEIROS = timedelta(days=90)
AVISO = timedelta(days=30)
RETENCAO_BACKUP = timedelta(days=35)
TIPOS_PEDIDO = ("expurgo", "expurgo_antecipado")
GATILHOS = {"arquivamento": "arquivamento", "transito_em_julgado": "trânsito em julgado"}
K_MINIMO = 5   # estatística institucional: células com menos investigações não aparecem


def _agora(agora=None) -> datetime:
    return agora or datetime.now(timezone.utc)


def _somar_meses(d: date, meses: int) -> date:
    m = d.month - 1 + meses
    a, m = d.year + m // 12, m % 12 + 1
    dias = [31, 29 if a % 4 == 0 and (a % 100 or a % 400 == 0) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return date(a, m, min(d.day, dias[m - 1]))


def prazo_meses(cx, tipo_processo: str | None) -> tuple[int, str]:
    r = cx.execute("SELECT tipo_processo, meses FROM temporalidade WHERE tipo_processo = ANY(%s) "
                   "ORDER BY tipo_processo = '*' LIMIT 1", ([tipo_processo or "*", "*"],)).fetchone()
    return (r["meses"], r["tipo_processo"]) if r else (60, "*")


def _inv(cx, inv_id: int, lock: bool = False) -> dict:
    i = cx.execute("SELECT * FROM investigacao WHERE id=%s" + (" FOR UPDATE" if lock else ""), (inv_id,)).fetchone()
    if not i or i["status"] in ("abrindo", "descartada", "rascunho"):
        raise Negado("inexistente", "Investigação inexistente", 404)
    return i


def _linha(cx, inv_id: int) -> dict:
    cx.execute("INSERT INTO guarda (investigacao_id) VALUES (%s) ON CONFLICT DO NOTHING", (inv_id,))
    return cx.execute("SELECT * FROM guarda WHERE investigacao_id=%s FOR UPDATE", (inv_id,)).fetchone()


def _terminada(i: dict):
    if i["status"] == "expurgada":
        raise Negado("expurgada", "Investigação expurgada", 409)
    if i["status"] not in TERMINADAS or i["lacrada"]:
        raise Negado("estado", "Guarda e expurgo valem depois que a coleta termina", 409)


def _vinculo(cx, ator: Ator, i: dict) -> set:
    f = funcoes(cx, i["id"], ator.sub)
    ok = set()
    if "investigador" in f and ator.tem("investigador"):
        ok.add("investigador")
    if "solicitante" in f and i["solicitante_sub"] == ator.sub and ator.tem("solicitante"):
        ok.add("solicitante")
    return ok


def _sem_vinculo(cx, ator: Ator, inv_id: int) -> bool:
    return not (funcoes(cx, inv_id, ator.sub) & {"investigador", "solicitante"})


def _aprovador_que_decide(cx, ator: Ator, i: dict) -> bool:
    """Aprovador sem vínculo; numa investigação sigilosa, só da coordenação (os outros nem a veem)."""
    return ator.tem("aprovador") and _sem_vinculo(cx, ator, i["id"]) and (not i["sigilosa"] or ator.coordenador)


# ------------------------------------------------------------------ o que a tela mostra
def visao(cx, ator: Ator, i: dict) -> dict | None:
    """Bloco "Guarda" do detalhe. Só datas e estados: nada do alvo nem do processo."""
    g = cx.execute("SELECT * FROM guarda WHERE investigacao_id=%s", (i["id"],)).fetchone()
    if i["status"] not in TERMINADAS + ("expurgada",) or i["lacrada"]:
        return None
    g = g or {}
    meses, base = prazo_meses(cx, i["tipo_processo"])
    fim_coleta = i["concluido_em"] or i["atualizado_em"]
    analise = g.get("analise_concluida_em")
    analise_prevista = None if analise else fim_coleta + ANALISE_AUTOMATICA
    inicio_terceiros = max([x for x in (analise or analise_prevista, g.get("retencao_levantada_em")) if x])
    pend = cx.execute("SELECT id, tipo, solicitante_sub, criado_em FROM pedido WHERE investigacao_id=%s AND "
                      "tipo = ANY(%s) AND status='aguardando' ORDER BY id DESC LIMIT 1",
                      (i["id"], list(TIPOS_PEDIDO))).fetchone()
    vinc = _vinculo(cx, ator, i)
    acoes = []
    if i["status"] != "expurgada":
        if vinc:
            acoes.append("informar_gatilho")
        if "investigador" in vinc and not analise:
            acoes.append("concluir_analise")
        if not g.get("retencao") and (vinc or ator.tem("aprovador")):
            acoes.append("ativar_retencao")
        if g.get("retencao") and _aprovador_que_decide(cx, ator, i):
            acoes.append("levantar_retencao")
        if vinc and not g.get("retencao") and not pend:
            acoes.append("pedir_expurgo_antecipado")
    return {
        "gatilho": g.get("gatilho"), "gatilho_em": g.get("gatilho_em") and g["gatilho_em"].isoformat(),
        "temporalidade": {"meses": meses, "tipo_processo": base},
        "expurgo_em": g.get("expurgo_em") and g["expurgo_em"].isoformat(),
        "aviso_em": gestao.iso(g.get("aviso_em")),
        "retencao_legal": bool(g.get("retencao")), "retencao_desde": gestao.iso(g.get("retencao_desde")),
        "analise_concluida_em": gestao.iso(analise), "analise_automatica_em": gestao.iso(analise_prevista),
        "terceiros_descartados_em": gestao.iso(g.get("terceiros_descartados_em")),
        "terceiros_descarte_em": None if g.get("terceiros_descartados_em") or g.get("retencao") else
        gestao.iso(inicio_terceiros + PRAZO_TERCEIROS),
        "expurgada_em": gestao.iso(g.get("expurgada_em")), "expurgo_efetivo_em": gestao.iso(g.get("expurgo_efetivo_em")),
        "pedido": {"id": pend["id"], "tipo": pend["tipo"], "desde": gestao.iso(pend["criado_em"])} if pend else None,
        "acoes": acoes,
    }


def visao_expurgada(cx, i: dict) -> dict:
    """O que resta (§5.7): metadados, hash e assinatura do manifesto de cada pacote e a verificação."""
    return {"pacotes": [{"pacote": p["id"], "nome": p["nome"], "sem_mascara": p["sem_mascara"], "sha256": p["sha256"],
                         "manifesto_sha256": p["manifesto_sha256"], "criado_em": p["criado_em"].isoformat(),
                         "prova": {k: (p["prova"] or {}).get(k) for k in ("assinatura", "chave", "raizes", "carimbo")}}
                        for p in cx.execute("SELECT * FROM pacote WHERE investigacao_id=%s AND manifesto_sha256 IS NOT "
                                            "NULL ORDER BY id", (i["id"],))]}


# ------------------------------------------------------------------ ações de quem tem vínculo
def informar_gatilho(ator: Ator, inv_id: int, gatilho: str, data: str) -> dict:
    if gatilho not in GATILHOS:
        raise Negado("validacao", "gatilho: arquivamento ou transito_em_julgado", 422)
    try:
        d = date.fromisoformat(data)
    except (TypeError, ValueError) as e:
        raise Negado("validacao", "data: AAAA-MM-DD", 422) from e
    if d > date.today() or d.year < 2000:
        raise Negado("validacao", "A data do gatilho não pode estar no futuro", 422)
    with conectar() as cx, cx.transaction():
        i = _inv(cx, inv_id, lock=True)
        if not _vinculo(cx, ator, i):
            raise sem_acesso()
        _terminada(i)
        g = _linha(cx, inv_id)
        if g["aviso_em"] and g["gatilho"]:
            raise Negado("estado", "O aviso de expurgo já foi enviado: para mudar a data, ponha a investigação em "
                                   "retenção legal", 409)
        meses, base = prazo_meses(cx, i["tipo_processo"])
        prev = _somar_meses(d, meses)
        cx.execute("UPDATE guarda SET gatilho=%s, gatilho_em=%s, gatilho_por=%s, gatilho_informado_em=now(), "
                   "expurgo_em=%s WHERE investigacao_id=%s", (gatilho, d, ator.sub, prev, inv_id))
        trilha(cx, ator.sub, "informar_gatilho_guarda", inv_id, gatilho=gatilho, data=d.isoformat(), meses=meses,
               temporalidade=base, expurgo_previsto=prev.isoformat(), porta=ator.porta)
    return {"investigacao": inv_id, "gatilho": gatilho, "gatilho_em": d.isoformat(), "expurgo_em": prev.isoformat()}


def concluir_analise(ator: Ator, inv_id: int) -> dict:
    with conectar() as cx, cx.transaction():
        i = _inv(cx, inv_id, lock=True)
        if "investigador" not in _vinculo(cx, ator, i):
            raise sem_acesso()
        _terminada(i)
        g = _linha(cx, inv_id)
        if g["analise_concluida_em"]:
            raise Negado("estado", "A análise já está concluída", 409)
        cx.execute("UPDATE guarda SET analise_concluida_em=now(), analise_concluida_por=%s WHERE investigacao_id=%s",
                   (ator.sub, inv_id))
        trilha(cx, ator.sub, "concluir_analise", inv_id, porta=ator.porta)
    return {"investigacao": inv_id, "analise_concluida": True}


def retencao(ator: Ator, inv_id: int, ativar: bool, motivo: str) -> dict:
    if not motivo or len(motivo.strip()) < 10:
        raise Negado("motivo", "Motivo obrigatório (mínimo de 10 caracteres)", 422)
    with conectar() as cx, cx.transaction():
        i = _inv(cx, inv_id, lock=True)
        _terminada(i)
        if ativar:
            if not (_vinculo(cx, ator, i) or ator.tem("aprovador")):
                raise sem_acesso()
        else:
            ator.exigir("aprovador")
            ator.exigir_recente()
            if not _sem_vinculo(cx, ator, inv_id):
                raise Negado("segregacao", "Quatro olhos: quem investiga ou solicitou não levanta a retenção legal")
            if not _aprovador_que_decide(cx, ator, i):
                raise sem_acesso()
        g = _linha(cx, inv_id)
        if g["retencao"] == ativar:
            raise Negado("estado", "A investigação já está em retenção legal" if ativar else
                         "A investigação não está em retenção legal", 409)
        if ativar:
            cx.execute("UPDATE guarda SET retencao=true, retencao_desde=now(), retencao_por=%s WHERE "
                       "investigacao_id=%s", (ator.sub, inv_id))
            # pedido de expurgo aberto deixa de valer
            cx.execute("UPDATE pedido SET status='cancelado', decidido_por=%s, decidido_em=now() WHERE "
                       "investigacao_id=%s AND tipo = ANY(%s) AND status='aguardando'",
                       (ator.sub, inv_id, list(TIPOS_PEDIDO)))
        else:   # o aviso de 30 dias recomeça
            cx.execute("UPDATE guarda SET retencao=false, retencao_levantada_em=now(), aviso_em=NULL WHERE "
                       "investigacao_id=%s", (inv_id,))
        cx.execute("UPDATE investigacao SET retencao_legal=%s, atualizado_em=now() WHERE id=%s", (ativar, inv_id))
        trilha(cx, ator.sub, "ativar_retencao_legal" if ativar else "levantar_retencao_legal", inv_id,
               motivo=motivo.strip(), porta=ator.porta)
        gestao.notificar(cx, [s for s in gestao.designados(cx, inv_id, "solicitante", "investigador", "aprovador")
                              if s != ator.sub], "retencao_legal",
                         f"Investigação nº {inv_id} {'em retenção legal: expurgo suspenso' if ativar else 'saiu da retenção legal'}",
                         inv_id)
    return {"investigacao": inv_id, "retencao_legal": ativar}


def pedir_antecipado(ator: Ator, inv_id: int, motivo: str) -> dict:
    if not motivo or len(motivo.strip()) < 10:
        raise Negado("motivo", "Motivo obrigatório (mínimo de 10 caracteres)", 422)
    ator.exigir_recente()
    with conectar() as cx, cx.transaction():
        i = _inv(cx, inv_id, lock=True)
        if not _vinculo(cx, ator, i):
            raise sem_acesso()
        _terminada(i)
        g = _linha(cx, inv_id)
        if g["retencao"]:
            raise Negado("retencao_legal", "Investigação em retenção legal: o expurgo está suspenso", 409)
        if cx.execute("SELECT 1 FROM pedido WHERE investigacao_id=%s AND tipo = ANY(%s) AND status='aguardando'",
                      (inv_id, list(TIPOS_PEDIDO))).fetchone():
            raise Negado("em_andamento", "Já há um pedido de expurgo aguardando decisão", 409)
        p = cx.execute("INSERT INTO pedido (investigacao_id, tipo, solicitante_sub) VALUES (%s,'expurgo_antecipado',%s) "
                       "RETURNING id", (inv_id, ator.sub)).fetchone()["id"]
        trilha(cx, ator.sub, "pedir_expurgo_antecipado", inv_id, pedido=p, motivo=motivo.strip(), porta=ator.porta)
        _avisar_aprovadores(cx, inv_id, p, "Pedido nº {p} de expurgo antecipado (investigação nº {inv})", ator.sub)
    return {"pedido": p, "status": "aguardando"}


def _avisar_aprovadores(cx, inv_id: int, pedido: int, texto: str, exceto: str | None = None):
    vinc = set(gestao.designados(cx, inv_id, "solicitante", "investigador"))
    sigilosa = cx.execute("SELECT sigilosa FROM investigacao WHERE id=%s", (inv_id,)).fetchone()["sigilosa"]
    para = gestao.coordenadores(cx) if sigilosa else gestao.com_papel(cx, "aprovador", exceto=(exceto,) if exceto else ())
    gestao.notificar(cx, [s for s in para if s not in vinc and s != exceto], "pedido_expurgo",
                     texto.format(p=pedido, inv=inv_id), inv_id)


def decidir(ator: Ator, pedido_id: int, aprovar_: bool, motivo: str) -> dict:
    ator.exigir("aprovador")
    ator.exigir_recente()
    if not motivo or len(motivo.strip()) < 5:
        raise Negado("motivo", "Motivo obrigatório (mínimo de 5 caracteres)", 422)
    with conectar() as cx, cx.transaction():
        p = cx.execute("SELECT * FROM pedido WHERE id=%s AND tipo = ANY(%s) FOR UPDATE",
                       (pedido_id, list(TIPOS_PEDIDO))).fetchone()
        if not p:
            raise Negado("inexistente", "Pedido inexistente", 404)
        if p["solicitante_sub"] == ator.sub or not _sem_vinculo(cx, ator, p["investigacao_id"]):
            raise Negado("segregacao", "Quatro olhos: quem pediu, investiga ou solicitou não decide o expurgo")
        if not _aprovador_que_decide(cx, ator, _inv(cx, p["investigacao_id"])):
            raise sem_acesso()
        if p["status"] != "aguardando":
            raise Negado("estado", f"Pedido está '{p['status']}'", 409)
        inv = p["investigacao_id"]
        g = _linha(cx, inv)
        if aprovar_ and g["retencao"]:
            raise Negado("retencao_legal", "Investigação em retenção legal: o expurgo está suspenso", 409)
        st = "aprovado" if aprovar_ else "recusado"
        cx.execute("UPDATE pedido SET status=%s, decidido_por=%s, decidido_em=now() WHERE id=%s", (st, ator.sub, pedido_id))
        trilha(cx, ator.sub, f"{'aprovar' if aprovar_ else 'recusar'}_{p['tipo']}", inv, pedido=pedido_id,
               motivo=motivo.strip(), porta=ator.porta)
        if aprovar_:
            cx.execute("UPDATE guarda SET expurgo_pedido_id=%s WHERE investigacao_id=%s", (pedido_id, inv))
            cx.execute("INSERT INTO job (tipo, investigacao_id, parametros) VALUES ('expurgar', %s, %s)",
                       (inv, Jsonb({"pedido": pedido_id})))
        elif p["tipo"] == "expurgo":   # recusa do programado: novo aviso de 30 dias antes de pedir de novo
            cx.execute("UPDATE guarda SET aviso_em=NULL WHERE investigacao_id=%s", (inv,))
        if p["solicitante_sub"] != "sistema":
            gestao.notificar(cx, [p["solicitante_sub"]], "decisao_expurgo", f"Pedido nº {pedido_id} de expurgo {st}", inv)
    return {"pedido": pedido_id, "status": st}


# ------------------------------------------------------------------ prazos (laço do worker)
def vencer(cx, agora: datetime | None = None, investigacoes: list[int] | None = None) -> dict:
    """`investigacoes`: só estas (teste com o relógio adiantado, sem tocar nas outras)."""
    agora = _agora(agora)
    feito = {"analise": [], "terceiros": [], "avisos": [], "pedidos": []}
    so = "AND (%(so)s::int[] IS NULL OR i.id = ANY(%(so)s::int[]))"
    a = {"t": list(TERMINADAS), "so": investigacoes}
    cx.execute("INSERT INTO guarda (investigacao_id) SELECT i.id FROM investigacao i WHERE i.status = ANY(%(t)s) AND "
               f"NOT i.lacrada {so} ON CONFLICT DO NOTHING", a)
    linhas = cx.execute("SELECT g.*, i.concluido_em, i.atualizado_em, i.status FROM guarda g JOIN investigacao i ON "
                        f"i.id=g.investigacao_id WHERE i.status = ANY(%(t)s) AND NOT i.lacrada {so} ORDER BY 1",
                        a).fetchall()
    for g in linhas:
        inv = g["investigacao_id"]
        try:
            marco = (g["concluido_em"] or g["atualizado_em"]) + ANALISE_AUTOMATICA
            if not g["analise_concluida_em"] and agora >= marco:   # a data é a do marco, não a do laço
                with cx.transaction():
                    cx.execute("UPDATE guarda SET analise_concluida_em=%s, analise_concluida_por='sistema' WHERE "
                               "investigacao_id=%s", (marco, inv))
                    trilha(cx, "sistema", "concluir_analise", inv, automatica=True)
                g = {**g, "analise_concluida_em": marco}
                feito["analise"].append(inv)
            if g["retencao"]:
                continue
            inicio = max(x for x in (g["analise_concluida_em"], g["retencao_levantada_em"]) if x) \
                if g["analise_concluida_em"] else None
            if inicio and not g["terceiros_descartados_em"] and agora >= inicio + PRAZO_TERCEIROS:
                descartar_terceiros(cx, inv, agora)
                feito["terceiros"].append(inv)
            if not g["expurgo_em"]:
                continue
            previsto = datetime.combine(g["expurgo_em"], datetime.min.time(), timezone.utc)
            if not g["aviso_em"] and agora >= previsto - AVISO:
                data = max(previsto, agora + AVISO)
                with cx.transaction():
                    cx.execute("UPDATE guarda SET aviso_em=%s WHERE investigacao_id=%s", (agora, inv))
                    trilha(cx, "sistema", "avisar_expurgo", inv, expurgo_previsto=data.date().isoformat())
                    gestao.notificar(cx, gestao.designados(cx, inv, "solicitante", "investigador", "aprovador"),
                                     "aviso_expurgo", f"A investigação nº {inv} será expurgada a partir de "
                                     f"{data:%d/%m/%Y}. Se houver processo em curso ou ordem judicial, peça a "
                                     f"retenção legal.", inv)
                feito["avisos"].append(inv)
                continue
            if g["aviso_em"] and agora >= max(previsto, g["aviso_em"] + AVISO) and not cx.execute(
                    "SELECT 1 FROM pedido WHERE investigacao_id=%s AND tipo = ANY(%s) AND status IN "
                    "('aguardando','aprovado') AND criado_em >= %s", (inv, list(TIPOS_PEDIDO), g["aviso_em"])).fetchone():
                with cx.transaction():
                    p = cx.execute("INSERT INTO pedido (investigacao_id, tipo, solicitante_sub) VALUES "
                                   "(%s,'expurgo','sistema') RETURNING id", (inv,)).fetchone()["id"]
                    trilha(cx, "sistema", "pedir_expurgo", inv, pedido=p)
                    _avisar_aprovadores(cx, inv, p, "Pedido nº {p} de expurgo programado (investigação nº {inv})")
                feito["pedidos"].append(inv)
        except Exception as e:  # noqa: BLE001  (uma investigação com problema não para as outras)
            from .redigir import erro
            print(f"guarda {inv}: {erro(f'{type(e).__name__}: {e}')}", flush=True)
    return feito


# ------------------------------------------------------------------ dados de terceiros (DEK_t)
def descartar_terceiros(cx, inv_id: int, agora: datetime | None = None) -> dict:
    """Apaga o conteúdo de terceiros (varredura) e das contas excluídas; destrói a DEK_t. Não precisa de chave."""
    from . import analise, chaves
    agora = _agora(agora)
    with cx.transaction():
        contas = cx.execute("SELECT id, via, incluida FROM conta WHERE investigacao_id=%s AND (via='varredura' OR "
                            "NOT incluida)", (inv_id,)).fetchall()
        ids = [c["id"] for c in contas]
        mudou = [c["id"] for c in contas if c["incluida"]]
        for cid in mudou:   # terceiros saem das contas incluídas (o pacote declara a fatia como excluída)
            cx.execute("INSERT INTO conta_decisao (investigacao_id, conta_id, incluida, motivo_cifrado, por) VALUES "
                       "(%s,%s,false,NULL,'sistema')", (inv_id, cid))
        if mudou:
            cx.execute("UPDATE conta SET incluida=false WHERE id = ANY(%s)", (mudou,))
        n_ev = cx.execute("UPDATE evento SET cifrado=NULL, bruto=NULL, details=NULL, ip=NULL, user_id=NULL, "
                          "session_id=NULL WHERE investigacao_id=%s AND conta_id = ANY(%s) AND (cifrado IS NOT NULL "
                          "OR bruto IS NOT NULL)", (inv_id, ids)).rowcount
        cx.execute("UPDATE evento_divergente SET cifrado=NULL WHERE investigacao_id=%s AND conta_id = ANY(%s)",
                   (inv_id, ids))
        cx.execute("UPDATE conta SET cifrado=NULL, username=NULL, email=NULL, user_id=NULL WHERE id = ANY(%s)", (ids,))
        n_x = cx.execute("DELETE FROM conta_extra WHERE investigacao_id=%s AND conta_id = ANY(%s)", (inv_id, ids)).rowcount
        n_rq = cx.execute("UPDATE requisicao SET corpo_cifrado=NULL, cifrado=CASE WHEN conta_id = ANY(%s) THEN NULL "
                          "ELSE cifrado END WHERE investigacao_id=%s AND (corpo_tipo='linhas' OR conta_id = ANY(%s)) "
                          "AND (corpo_cifrado IS NOT NULL OR cifrado IS NOT NULL)",
                          (ids, inv_id, ids)).rowcount
        cx.execute("UPDATE chave_investigacao SET envelope=''::bytea, destruida_em=%s WHERE investigacao_id=%s AND "
                   "classe='terceiros' AND destruida_em IS NULL", (agora, inv_id))
        _linha(cx, inv_id)
        cx.execute("UPDATE guarda SET terceiros_descartados_em=%s WHERE investigacao_id=%s", (agora, inv_id))
        if mudou:
            analise.pedir_recalculo(cx, inv_id, "descarte dos dados de terceiros (§5.7)")
        out = {"contas": len(ids), "eventos": n_ev, "dados_de_conta": n_x, "requisicoes": n_rq}
        trilha(cx, "sistema", "descartar_terceiros", inv_id, **out,
               efetivo_em=(agora + RETENCAO_BACKUP).date().isoformat())
        gestao.notificar(cx, gestao.designados(cx, inv_id, "investigador"), "terceiros_descartados",
                         f"Os dados de terceiros e de contas excluídas da investigação nº {inv_id} foram descartados "
                         "(prazo de contestação)", inv_id)
    chaves.esquecer(inv_id)
    return out


def descartados(cx, inv_id: int) -> datetime | None:
    r = cx.execute("SELECT terceiros_descartados_em FROM guarda WHERE investigacao_id=%s", (inv_id,)).fetchone()
    return r and r["terceiros_descartados_em"]


# ------------------------------------------------------------------ prova que fica
def prova_do_pacote(zp: Path) -> dict:
    """Hash e assinatura do manifesto, raízes Merkle, chave pública (identificação) e carimbos do tempo."""
    import hashlib
    with zipfile.ZipFile(zp) as z:
        corpo = z.read("manifesto.json")
        m = json.loads(corpo)
        nomes = set(z.namelist())
        tsr = z.read("manifesto.tsr") if "manifesto.tsr" in nomes else None
        ancoras = {n: base64.b64encode(z.read(n)).decode() for n in sorted(nomes)
                   if n.startswith("ancoras/") and n.endswith(".tsr")}
        sig = z.read("manifesto.sig")
    return {"manifesto_sha256": hashlib.sha256(corpo).hexdigest(),
            "assinatura": base64.b64encode(sig).decode(),
            "chave": m.get("assinatura"),
            "raizes": {"custodia": (m.get("custodia") or {}).get("raiz_merkle"),
                       "requisicoes": (m.get("requisicoes") or {}).get("raiz"),
                       "trilha": (m.get("trilha") or {}).get("cabeca")},
            "carimbo": {"manifesto": base64.b64encode(tsr).decode() if tsr else None, "ancoras": ancoras}}


# ------------------------------------------------------------------ expurgo (worker de pacotes)
def expurgar(inv_id: int, pedido_id: int | None = None, agora: datetime | None = None) -> dict:
    from . import chaves
    from .casos import PASTA_PACOTES
    agora = _agora(agora)
    with conectar() as cx:
        i = cx.execute("SELECT * FROM investigacao WHERE id=%s", (inv_id,)).fetchone()
        if i["status"] == "expurgada":
            return {"investigacao": inv_id, "ja_expurgada": True}
        g = _linha(cx, inv_id)
        if g["retencao"] or i["retencao_legal"]:
            trilha(cx, "sistema", "expurgo_bloqueado", inv_id, pedido=pedido_id, causa="retencao_legal")
            return {"investigacao": inv_id, "bloqueado": "retencao_legal"}
        # 1. prova dos pacotes entregues, antes de apagar os arquivos
        provas = 0
        for p in cx.execute("SELECT * FROM pacote WHERE investigacao_id=%s ORDER BY id", (inv_id,)).fetchall():
            prova = p["prova"]
            if prova is None and p["arquivo"] and Path(p["arquivo"]).exists():
                prova = prova_do_pacote(Path(p["arquivo"]))
            provas += prova is not None
            cx.execute("UPDATE pacote SET prova=%s, arquivo=NULL, status=CASE WHEN status IN ('pronto','expirado') "
                       "THEN 'expurgado' ELSE status END WHERE id=%s", (Jsonb(prova) if prova else None, p["id"]))
            shutil.rmtree(PASTA_PACOTES / str(p["id"]), ignore_errors=True)
            if p["arquivo"]:
                Path(p["arquivo"]).unlink(missing_ok=True)
        # 2. estatística institucional (sem investigação, sem alvo)
        unidade = (cx.execute("SELECT unidade FROM usuario WHERE sub=%s", (i["solicitante_sub"],)).fetchone()
                   or {}).get("unidade") or "—"
        n = cx.execute("SELECT (SELECT count(*) FROM evento WHERE investigacao_id=%(i)s) ev, (SELECT count(*) FROM "
                       "conta WHERE investigacao_id=%(i)s AND incluida AND via<>'varredura') ct", {"i": inv_id}).fetchone()
        mes = (i["concluido_em"] or i["criado_em"]).astimezone(timezone.utc).date().replace(day=1)
        with cx.transaction():
            cx.execute("""INSERT INTO estatistica_institucional (mes, unidade, tipo_processo, investigacoes, eventos, contas)
                VALUES (%s,%s,%s,1,%s,%s) ON CONFLICT (mes, unidade, tipo_processo) DO UPDATE SET
                investigacoes=estatistica_institucional.investigacoes+1,
                eventos=estatistica_institucional.eventos+EXCLUDED.eventos,
                contas=estatistica_institucional.contas+EXCLUDED.contas""",
                       (mes, unidade, i["tipo_processo"] or "—", n["ev"], n["ct"]))
            # 3. historico_identidade: só se for a última investigação do alvo
            hist = 0
            if i["alvo_hmac"] and not cx.execute("SELECT 1 FROM investigacao WHERE alvo_hmac=%s AND id<>%s AND status "
                                                 "NOT IN ('expurgada','descartada')", (i["alvo_hmac"], inv_id)).fetchone():
                hist = cx.execute("DELETE FROM historico_identidade WHERE alvo_hmac=%s", (i["alvo_hmac"],)).rowcount
            # 4. dados (a destruição das DEKs já basta; apagar tira até o cifrado do banco vivo)
            par = (inv_id,)
            cx.execute("DELETE FROM revelacao WHERE investigacao_id=%s", par)
            cx.execute("DELETE FROM sessao_analise WHERE investigacao_id=%s", par)
            for t in ("destaque", "agregado_hora", "agregado_ip", "analise", "pseudonimo", "conta_extra",
                      "conta_decisao", "evento_divergente", "evento", "cobertura", "requisicao", "documento"):
                cx.execute(f"DELETE FROM {t} WHERE investigacao_id=%s", par)
            cx.execute("DELETE FROM comparacao WHERE investigacao_id=%s OR anterior_id=%s", (inv_id, inv_id))
            cx.execute("DELETE FROM link_download WHERE pacote_id IN (SELECT id FROM pacote WHERE investigacao_id=%s)",
                       par)
            cx.execute("DELETE FROM verificacao WHERE resultado->'resumo'->>'investigacao' = %s", (str(inv_id),))
            cx.execute("UPDATE conta SET cifrado=NULL, username=NULL, email=NULL, user_id=NULL WHERE investigacao_id=%s",
                       par)
            cx.execute("UPDATE tarefa SET erro_cifrado=NULL WHERE investigacao_id=%s", par)
            cx.execute("UPDATE job SET parametros = parametros - 'contas_cifradas' WHERE investigacao_id=%s", par)
            cx.execute("UPDATE pedido SET parametros = parametros - 'livres' WHERE investigacao_id=%s", par)
            n_dek = cx.execute("UPDATE chave_investigacao SET envelope=''::bytea, destruida_em=%s WHERE "
                               "investigacao_id=%s AND destruida_em IS NULL", (agora, inv_id)).rowcount
            cx.execute("""UPDATE investigacao SET alvo_cifrado=NULL, alvo_hmac=NULL, alvo_mascarado=NULL,
                justificativa=NULL, justificativa_cifrada=NULL, processo_cifrado=NULL, processo_hmac=NULL,
                contas_cifradas=NULL, origem_cifrada=NULL, trilha_privada_cifrada=NULL, status='expurgada',
                retencao_legal=false, atualizado_em=now() WHERE id=%s""", par)
            efetivo = agora + RETENCAO_BACKUP
            cx.execute("UPDATE guarda SET expurgada_em=%s, expurgo_efetivo_em=%s, terceiros_descartados_em="
                       "coalesce(terceiros_descartados_em, %s) WHERE investigacao_id=%s", (agora, efetivo, agora, inv_id))
            trilha(cx, "sistema", "expurgar", inv_id, pedido=pedido_id, envelopes=n_dek, pacotes_com_prova=provas,
                   historico_identidade=hist, efetivo_em=efetivo.date().isoformat())
            gestao.notificar(cx, gestao.designados(cx, inv_id, "solicitante", "investigador", "aprovador"),
                             "expurgada", f"A investigação nº {inv_id} foi expurgada", inv_id)
    chaves.esquecer(inv_id)
    return {"investigacao": inv_id, "expurgada": True, "pacotes_com_prova": provas, "efetivo_em": efetivo.isoformat()}


# ------------------------------------------------------------------ temporalidade e estatística
def temporalidade(ator: Ator) -> list[dict]:
    ator.exigir("aprovador", "admin_tecnico", "auditor_interno")
    with conectar() as cx:
        return [{"tipo_processo": r["tipo_processo"], "meses": r["meses"], "fundamento": r["fundamento"],
                 "atualizado_em": gestao.iso(r["atualizado_em"])}
                for r in cx.execute("SELECT * FROM temporalidade ORDER BY tipo_processo = '*' DESC, tipo_processo")]


def definir_temporalidade(ator: Ator, tipo_processo: str, meses: int, fundamento: str) -> dict:
    """Cadastro da tabela de temporalidade (coordenação). Não muda o expurgo já previsto: vale para os gatilhos
    informados depois."""
    ator.exigir("aprovador")
    if not ator.coordenador:
        raise Negado("perfil", "Só a coordenação mantém a tabela de temporalidade")
    ator.exigir_recente()
    if not tipo_processo or len(tipo_processo) > 80 or not 1 <= meses <= 1200 or not fundamento or len(fundamento) > 300:
        raise Negado("validacao", "tipo_processo (até 80), meses (1 a 1200) e fundamento (até 300) são obrigatórios", 422)
    with conectar() as cx:
        cx.execute("INSERT INTO temporalidade (tipo_processo, meses, fundamento, atualizado_por) VALUES (%s,%s,%s,%s) "
                   "ON CONFLICT (tipo_processo) DO UPDATE SET meses=EXCLUDED.meses, fundamento=EXCLUDED.fundamento, "
                   "atualizado_por=EXCLUDED.atualizado_por, atualizado_em=now()",
                   (tipo_processo.strip(), meses, fundamento.strip(), ator.sub))
        trilha(cx, ator.sub, "definir_temporalidade", None, tipo_processo=tipo_processo.strip(), meses=meses,
               porta=ator.porta)
    return {"tipo_processo": tipo_processo.strip(), "meses": meses}


def estatistica(ator: Ator) -> list[dict]:
    """Estatística institucional: por mês e unidade, só células com pelo menos 5 investigações (§5.7)."""
    ator.exigir("aprovador", "auditor_interno")
    with conectar() as cx:
        return [{"mes": r["mes"].isoformat()[:7], "unidade": r["unidade"], "investigacoes": r["n"],
                 "eventos": r["ev"], "contas": r["ct"]}
                for r in cx.execute("SELECT mes, unidade, sum(investigacoes) n, sum(eventos) ev, sum(contas) ct FROM "
                                    "estatistica_institucional GROUP BY 1, 2 HAVING sum(investigacoes) >= %s "
                                    "ORDER BY 1, 2", (K_MINIMO,))]
