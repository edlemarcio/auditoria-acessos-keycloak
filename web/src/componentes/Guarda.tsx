import { useState, type FormEvent } from 'react'
import { concluirAnalise, informarGatilho, pedirExpurgoAntecipado, retencaoLegal } from '../api/rotas'
import type { AcaoGuarda, Detalhe, Guarda as TGuarda } from '../api/tipos'
import { pareceIdentificador } from '../dominio/documentos'
import { data, dataHora } from '../dominio/formato'
import { Area, Campo, Selecao } from './Campo'
import { Dialogo } from './Dialogo'
import { Icone, Mensagem, textoErro } from './Estado'

const ROTULO: Record<AcaoGuarda, string> = {
  informar_gatilho: 'Informar arquivamento ou trânsito em julgado', concluir_analise: 'Marcar análise concluída',
  ativar_retencao: 'Pôr em retenção legal', levantar_retencao: 'Levantar retenção legal',
  pedir_expurgo_antecipado: 'Pedir expurgo antecipado',
}
const GATILHO = { arquivamento: 'Arquivamento', transito_em_julgado: 'Trânsito em julgado' }

/** Guarda e expurgo (§5.7): datas, retenção legal e as ações permitidas (vindas do servidor). */
export function Guarda({ d, aoMudar }: { d: Detalhe; aoMudar: () => void }) {
  const g = d.guarda
  const [aberta, setAberta] = useState<AcaoGuarda | null>(null)
  const [aviso, setAviso] = useState<string | null>(null)
  if (!g) return null
  const fuso = d.fuso ?? undefined
  return (
    <section className="br-card" aria-labelledby="t-guarda">
      <div className="card-header"><h2 id="t-guarda">Guarda e expurgo</h2></div>
      <div className="card-content">
        <div aria-live="polite">{aviso && <Mensagem tipo="success">{aviso}</Mensagem>}</div>
        {g.retencao_legal && <Mensagem tipo="info" titulo="Em retenção legal.">O expurgo e o descarte dos dados de terceiros estão
          suspensos desde {data(g.retencao_desde, fuso)}. Os prazos voltam a contar quando a retenção for levantada.</Mensagem>}
        {g.aviso_em && !g.expurgada_em && !g.retencao_legal && <Mensagem tipo="warning" titulo="Expurgo próximo.">O aviso foi enviado em
          {' '}{data(g.aviso_em, fuso)}. Se houver processo em curso ou ordem judicial, peça a retenção legal.</Mensagem>}
        <dl className="definicoes">
          <dt>Gatilho</dt>
          <dd>{g.gatilho ? `${GATILHO[g.gatilho]} em ${data(g.gatilho_em)}` : 'Não informado'}</dd>
          <dt>Prazo de guarda</dt>
          <dd>{g.temporalidade.meses} meses <span className="secundario">(tabela de temporalidade: {g.temporalidade.tipo_processo === '*'
            ? 'prazo padrão' : g.temporalidade.tipo_processo})</span></dd>
          <dt>Expurgo previsto</dt>
          <dd>{g.expurgada_em ? `Expurgada em ${data(g.expurgada_em, fuso)}` : g.expurgo_em ? data(g.expurgo_em)
            : 'Depois que o gatilho for informado'}</dd>
          {g.expurgo_efetivo_em && <><dt>Expurgo efetivo</dt><dd>{data(g.expurgo_efetivo_em, fuso)} <span className="secundario">
            (quando expira o último backup com a chave)</span></dd></>}
          <dt>Análise</dt>
          <dd>{g.analise_concluida_em ? `Concluída em ${data(g.analise_concluida_em, fuso)}`
            : `Em andamento; marcada como concluída automaticamente em ${data(g.analise_automatica_em, fuso)}`}</dd>
          <dt>Dados de terceiros e de contas excluídas</dt>
          <dd>{g.terceiros_descartados_em ? `Descartados em ${data(g.terceiros_descartados_em, fuso)}: não podem mais ser revelados`
            : g.retencao_legal ? 'Descarte suspenso pela retenção legal'
            : `Descarte previsto para ${data(g.terceiros_descarte_em, fuso)} (90 dias depois da conclusão da análise)`}</dd>
          {g.pedido && <><dt>Pedido de expurgo</dt><dd>
            <span className="estado tom-ambar"><Icone nome="fa-clock" /> {g.pedido.tipo === 'expurgo' ? 'Programado' : 'Antecipado'},
              aguardando decisão desde {dataHora(g.pedido.desde, fuso)}</span></dd></>}
        </dl>
        {g.acoes.length > 0 && <div className="acoes-botoes" role="group" aria-label="Ações de guarda">
          {g.acoes.map((a) => <button key={a} type="button" className={`br-button ${a === 'pedir_expurgo_antecipado' ? 'secondary perigo' : 'secondary'}`}
            onClick={() => { setAviso(null); setAberta(a) }}>{ROTULO[a]}</button>)}
        </div>}
        {aberta && <DialogoGuarda acao={aberta} id={d.id} g={g} aoFechar={() => setAberta(null)}
          aoConcluir={(msg) => { setAberta(null); setAviso(msg); aoMudar() }} />}
      </div>
    </section>
  )
}

function DialogoGuarda({ acao, id, g, aoFechar, aoConcluir }: { acao: AcaoGuarda; id: number; g: TGuarda; aoFechar: () => void;
  aoConcluir: (msg: string) => void }) {
  const [gatilho, setGatilho] = useState(g.gatilho ?? 'arquivamento')
  const [quando, setQuando] = useState(g.gatilho_em ?? '')
  const [motivo, setMotivo] = useState('')
  const [erros, setErros] = useState<Record<string, string>>({})
  const [erroServidor, setErroServidor] = useState<string | null>(null)
  const [ocupado, setOcupado] = useState(false)
  const comMotivo = acao === 'ativar_retencao' || acao === 'levantar_retencao' || acao === 'pedir_expurgo_antecipado'

  async function confirmar(e: FormEvent) {
    e.preventDefault()
    const er: Record<string, string> = {}
    if (acao === 'informar_gatilho' && !quando) er.data = 'Informe a data.'
    if (acao === 'informar_gatilho' && quando > new Date().toISOString().slice(0, 10)) er.data = 'A data não pode estar no futuro.'
    if (comMotivo && motivo.trim().length < 10) er.motivo = 'Escreva o motivo (pelo menos 10 caracteres).'
    if (comMotivo && pareceIdentificador(motivo)) er.motivo = 'Não escreva CPF ou título no motivo.'
    setErros(er)
    setErroServidor(null)
    if (Object.keys(er).length) return document.getElementById(`guarda-${Object.keys(er)[0]}`)?.focus()
    setOcupado(true)
    try {
      if (acao === 'informar_gatilho') {
        const r = await informarGatilho(id, gatilho, quando)
        aoConcluir(`Gatilho registrado. Expurgo previsto para ${data(r.expurgo_em)}; o aviso sai 30 dias antes.`)
      } else if (acao === 'concluir_analise') {
        await concluirAnalise(id)
        aoConcluir('Análise marcada como concluída. Os dados de terceiros serão descartados em 90 dias.')
      } else if (acao === 'pedir_expurgo_antecipado') {
        await pedirExpurgoAntecipado(id, motivo)
        aoConcluir('Pedido de expurgo antecipado enviado a um aprovador sem vínculo com a investigação.')
      } else {
        await retencaoLegal(id, acao === 'ativar_retencao', motivo)
        aoConcluir(acao === 'ativar_retencao' ? 'Investigação em retenção legal: expurgo suspenso.'
          : 'Retenção legal levantada. Um novo aviso sai 30 dias antes do expurgo.')
      }
    } catch (x) { setErroServidor(textoErro(x)) } finally { setOcupado(false) }
  }

  return (
    <Dialogo aberto titulo={`${ROTULO[acao]} · investigação ${id}`} aoFechar={aoFechar}
      rodape={<>
        <button type="button" className="br-button secondary" onClick={aoFechar}>Voltar</button>
        <button type="submit" form="form-guarda" className={`br-button primary${acao === 'pedir_expurgo_antecipado' ? ' perigo' : ''}`}
          disabled={ocupado}>{ocupado ? 'Enviando…' : 'Confirmar'}</button>
      </>}>
      <form id="form-guarda" onSubmit={confirmar} noValidate>
        {erroServidor && <Mensagem tipo="danger" papel="alert">{erroServidor}</Mensagem>}
        {acao === 'informar_gatilho' && <>
          <p>O expurgo fica previsto para a data informada mais o prazo da tabela de temporalidade ({g.temporalidade.meses} meses).
            Investigador, aprovador e solicitante recebem um aviso 30 dias antes.</p>
          <Selecao id="guarda-gatilho" rotulo="Gatilho" value={gatilho} onChange={(e) => setGatilho(e.target.value as typeof gatilho)}>
            <option value="arquivamento">Arquivamento</option>
            <option value="transito_em_julgado">Trânsito em julgado</option>
          </Selecao>
          <Campo id="guarda-data" type="date" rotulo="Data" obrigatorio value={quando} max={new Date().toISOString().slice(0, 10)}
            onChange={(e) => setQuando(e.target.value)} erro={erros.data} />
        </>}
        {acao === 'concluir_analise' && <p>Os dados de terceiros e das contas excluídas serão descartados 90 dias depois desta data
          (prazo de contestação). Depois disso eles não podem mais ser revelados e uma conta excluída não pode ser reincluída.</p>}
        {acao === 'ativar_retencao' && <p>Use quando houver processo em curso ou ordem judicial. Enquanto durar, nada é expurgado nem
          descartado. Só um aprovador sem vínculo com a investigação levanta a retenção.</p>}
        {acao === 'levantar_retencao' && <p>Os prazos voltam a contar. Se o expurgo já estiver vencido, sai um novo aviso e o
          expurgo só acontece 30 dias depois, com a sua aprovação ou a de outro aprovador.</p>}
        {acao === 'pedir_expurgo_antecipado' && <Mensagem tipo="warning">O expurgo <strong>destrói a chave e os dados</strong> da
          investigação. Ficam só os metadados, o hash e a assinatura dos pacotes entregues. Um aprovador sem vínculo decide.</Mensagem>}
        {comMotivo && <Area id="guarda-motivo" rotulo="Motivo" obrigatorio rows={3} value={motivo} onChange={(e) => setMotivo(e.target.value)}
          erro={erros.motivo} ajuda="Fica registrado na trilha. Não escreva CPF, título ou outros dados pessoais." />}
      </form>
    </Dialogo>
  )
}
