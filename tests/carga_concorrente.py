"""Carga concorrente da W6 (PROPOSTA_WEB §11): vários analistas ao mesmo tempo numa investigação de 500 mil eventos,
com um pacote sendo gerado e o acompanhamento ao vivo aberto, pela API (papel kc_api, com RLS).

  AUDITOR_DSN=<kc_auditor_app> AUDITOR_DSN_DONO=<dono> AUDITOR_CHAVE=... python tests/carga_concorrente.py \\
      [--eventos 500000] [--usuarios 20] [--minutos 3]

Cada "usuário" repete a navegação de uma pessoa analisando: dashboard, dashboard filtrado, primeira página de eventos,
eventos filtrados, página seguinte e contas, com 0,5 a 2 s de pausa entre as ações. Em paralelo, um pacote mascarado
da mesma investigação é pedido e gerado pelo worker.

Metas: dashboard < 2 s (p95, §7.11) sob concorrência; páginas de eventos < 1 s (p95); nenhum erro 5xx; o pacote
termina e verifica. Os usuários simulados compartilham a sessão de investigador1 (só ele é designado na investigação
sintética); o limite por usuário da API é aumentado para esta medição (AUDITOR_LIMITE_REQ_MIN), porque 20 pessoas
reais seriam 20 usuários diferentes, cada um com o seu limite.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "tests"))
os.environ["AUDITOR_LIMITE_REQ_MIN"] = os.environ.get("AUDITOR_LIMITE_REQ_MIN", "100000")
os.environ["AUDITOR_LIMITE_PACOTES_HORA"] = os.environ.get("AUDITOR_LIMITE_PACOTES_HORA", "100")
import analise as base  # noqa: E402
import carga_analise as carga  # noqa: E402

METAS = {"dashboard": 2.0, "dashboard filtrado": 2.0, "eventos": 1.0, "eventos filtrados": 1.0,
         "eventos página seguinte": 1.0, "contas": 1.0}


def p(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eventos", type=int, default=500_000)
    ap.add_argument("--usuarios", type=int, default=20)
    ap.add_argument("--minutos", type=float, default=3)
    ap.add_argument("--inv", type=int)
    ap.add_argument("--manter", action="store_true")
    a = ap.parse_args()
    inv = a.inv or carga.criar(a.eventos)
    api, wk = base.processos()
    tempos: dict[str, list[float]] = defaultdict(list)
    erros: dict[str, int] = defaultdict(int)
    trava = threading.Lock()
    try:
        # cada analista simulado tem a sua sessão (logins separados de investigador1, o designado)
        sessoes = []
        for k in range(a.usuarios):
            base.entrar("investigador1")
            sessoes.append(base.web["investigador1"])
        cli = sessoes[0]
        P = f"{base.API}/api/investigacoes/{inv}"
        prim = cli.get(f"{P}/eventos", params={"limite": 50}, timeout=60).json()
        apos = prim.get("proximo")
        acoes = [("dashboard", f"{P}/dashboard", None), ("dashboard filtrado", f"{P}/dashboard", {"tecnicos": "1"}),
                 ("dashboard filtrado", f"{P}/dashboard", {"cliente": "app-3"}),
                 ("eventos", f"{P}/eventos", {"limite": 50}),
                 ("eventos filtrados", f"{P}/eventos", {"tipo": "falhas", "limite": 50}),
                 ("eventos filtrados", f"{P}/eventos", {"realm": "realm1", "limite": 50}),
                 ("eventos página seguinte", f"{P}/eventos", {"limite": 50, "apos": apos}),
                 ("contas", f"{P}/contas", None)]
        fim = time.time() + a.minutos * 60
        parar = threading.Event()

        def analista(k: int):
            rnd = random.Random(k)
            cli = sessoes[k]
            while time.time() < fim and not parar.is_set():
                nome, url, params = rnd.choice(acoes)
                t = time.perf_counter()
                try:
                    r = cli.get(url, params=params, timeout=60)
                    dt = time.perf_counter() - t
                    with trava:
                        if r.status_code >= 500 or r.status_code == 429:
                            erros[f"{nome} {r.status_code}"] += 1
                        else:
                            tempos[nome].append(dt)
                except Exception as e:  # noqa: BLE001
                    with trava:
                        erros[f"{nome} {type(e).__name__}"] += 1
                time.sleep(rnd.uniform(0.5, 2.0))

        # pacote mascarado em paralelo (worker de pacotes)
        with base.banco() as cx:   # a sintética não tem DEK: o pacote é de uma investigação real, a maior do investigador
            real = cx.execute("""SELECT e.investigacao_id id, count(*) n FROM evento e JOIN designacao d ON
                d.investigacao_id=e.investigacao_id AND d.funcao='investigador' AND d.sub=(SELECT sub FROM usuario WHERE
                username='investigador1') JOIN investigacao i ON i.id=e.investigacao_id WHERE i.status LIKE 'concluida%%'
                AND NOT i.lacrada AND d.designado_por IS DISTINCT FROM 'carga'
                AND EXISTS (SELECT 1 FROM chave_investigacao k WHERE k.investigacao_id=i.id) GROUP BY 1 ORDER BY 2 DESC LIMIT 1""").fetchone()
        c, pk = base.j("investigador1", "POST", f"/api/investigacoes/{real['id']}/pacotes", json={"sem_mascara": False})
        t_pac = time.time()
        base.checar(c == 202, "pacote mascarado pedido durante a carga", pk)
        ths = [threading.Thread(target=analista, args=(k,), daemon=True) for k in range(a.usuarios)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        total = sum(len(v) for v in tempos.values())
        print(f"\n{a.usuarios} analistas simultâneos por {a.minutos:g} min: {total} requisições "
              f"({total / (a.minutos * 60):.1f}/s), {sum(erros.values())} erros")
        res = {}
        for nome, meta in METAS.items():
            xs = tempos.get(nome, [])
            res[nome] = {"n": len(xs), "p50": round(p(xs, .5), 3), "p95": round(p(xs, .95), 3), "max": round(max(xs), 3)
                         if xs else None}
            base.checar(xs and p(xs, .95) < meta, f"{nome}: p95 < {meta:g} s com {a.usuarios} analistas",
                        f"n={len(xs)} p50={p(xs, .5):.3f} p95={p(xs, .95):.3f} máx={max(xs) if xs else 0:.3f}")
        base.checar(not erros, "nenhum erro 5xx nem limite durante a carga", dict(erros))
        # o pacote termina e verifica
        st = None
        while time.time() - t_pac < 1800:
            c, lista = base.j("investigador1", "GET", f"/api/investigacoes/{real['id']}/pacotes")
            st = next((x for x in lista if x.get("pacote") == pk.get("pacote")), None) if c == 200 else None
            if st and st.get("status") in ("pronto", "falhou"):
                break
            time.sleep(5)
        integro = ((st or {}).get("verificacao") or {}).get("integro")
        base.checar(st and st["status"] == "pronto" and integro, f"pacote da investigação {real['id']} ({real['n']} eventos) gerado durante a carga termina e verifica",
                    f"{(st or {}).get('status')} em {time.time() - t_pac:.0f} s")
        (RAIZ / "logs" / "carga_concorrente.json").write_text(json.dumps(
            {"usuarios": a.usuarios, "minutos": a.minutos, "eventos": a.eventos, "requisicoes": total,
             "erros": dict(erros), "tempos": res, "pacote_s": round(time.time() - t_pac)}, ensure_ascii=False, indent=1))
    finally:
        api.terminate()
        wk.terminate()
        if not a.manter and not a.inv:
            carga.apagar(inv)
    print(f"\n{base.oks[0]} ok, {len(base.falhas)} falha(s)")
    sys.exit(1 if base.falhas else 0)


if __name__ == "__main__":
    main()
