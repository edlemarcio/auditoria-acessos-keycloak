import { expect, type Page } from '@playwright/test'

/**
 * Critérios WCAG 2.1/2.2 AA que o axe não mede sozinho (W6, PROPOSTA_WEB §7.9), conferidos por script:
 *  1.4.10 Reflow       a 320 px de largura não há rolagem horizontal da página (tabelas de dados podem rolar dentro
 *                      do próprio contêiner, exceção prevista no critério);
 *  1.4.12 Espaçamento  com linha 1,5, parágrafo 2×, letras 0,12 em e palavras 0,16 em, nenhum texto fica cortado;
 *  2.4.11 Foco visível e não encoberto (mínimo)  a cada Tab, o elemento focado aparece e não fica todo por baixo do
 *                      cabeçalho fixo nem de outra camada;
 *  2.4.7  Foco visível o elemento focado tem contorno ou sombra de foco;
 *  2.5.8  Tamanho do alvo  feito pelo axe (regra target-size, tag wcag22aa) em semViolacoes.
 */
export async function semRolagemHorizontal(page: Page, rotulo: string) {
  const r = await page.evaluate(() => {
    const doc = document.documentElement
    const largos: string[] = []
    for (const el of Array.from(document.querySelectorAll<HTMLElement>('body *'))) {
      const b = el.getBoundingClientRect()
      if (b.width === 0 || b.right <= doc.clientWidth + 1) continue
      // conteúdo dentro de um contêiner com rolagem própria (tabela de dados, código) é permitido
      let p: HTMLElement | null = el.parentElement
      let rola = false
      while (p && p !== document.body) {
        const o = getComputedStyle(p).overflowX
        if ((o === 'auto' || o === 'scroll') && p.getBoundingClientRect().right <= doc.clientWidth + 1) { rola = true; break }
        p = p.parentElement
      }
      if (!rola && getComputedStyle(el).position !== 'fixed') largos.push(`${el.tagName.toLowerCase()}.${el.className}`.slice(0, 80))
    }
    return { rolagem: doc.scrollWidth > doc.clientWidth + 1, largos: Array.from(new Set(largos)).slice(0, 5) }
  })
  expect(r, `reflow 320 px em ${rotulo}`).toEqual({ rolagem: false, largos: [] })
}

const ESPACAMENTO = `* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }
p { margin-bottom: 2em !important; }`

export async function textoNaoCortado(page: Page, rotulo: string) {
  // folha construída pelo CSSOM: o CSP da aplicação (sem 'unsafe-inline') bloqueia <style> injetado, como deve
  await page.evaluate((css) => {
    const f = new CSSStyleSheet()
    f.replaceSync(css)
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, f]
  }, ESPACAMENTO)
  await page.waitForTimeout(150)
  const cortados = await page.evaluate(() => {
    const out: string[] = []
    for (const el of Array.from(document.querySelectorAll<HTMLElement>('body *'))) {
      if (!el.childNodes.length || !Array.from(el.childNodes).some((n) => n.nodeType === 3 && n.textContent?.trim())) continue
      const s = getComputedStyle(el)
      if (s.visibility === 'hidden' || s.display === 'none' || el.closest('[aria-hidden="true"], .sr-only, .marca-dagua')) continue
      const corta = (s.overflowX === 'hidden' || s.overflowY === 'hidden' || s.overflow === 'hidden' || s.overflow === 'clip')
      const reticencias = s.textOverflow === 'ellipsis'
      if (corta && !reticencias && (el.scrollHeight > el.clientHeight + 2 || el.scrollWidth > el.clientWidth + 2))
        out.push(`${el.tagName.toLowerCase()}.${el.className}: ${el.textContent?.trim().slice(0, 30)}`)
    }
    return out.slice(0, 5)
  })
  expect(cortados, `espaçamento de texto em ${rotulo}`).toEqual([])
}

/** Percorre a página com Tab (até `max` paradas): foco sempre visível e não encoberto. */
export async function focoNaoEncoberto(page: Page, rotulo: string, max = 60) {
  await page.locator('body').click({ position: { x: 1, y: 1 } }).catch(() => {})
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
  const problemas: string[] = []
  const vistos = new Set<string>()
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab')
    const r = await page.evaluate(() => {
      let el = document.activeElement as HTMLElement | null
      if (!el || el === document.body) return null
      // caixa de seleção e opção do gov.br DS: o input fica invisível e o rótulo desenha a caixa e o foco
      const inp = el as HTMLInputElement
      if (el.tagName === 'INPUT' && ['checkbox', 'radio'].includes(inp.type) && getComputedStyle(el).opacity === '0') {
        const lab = (inp.labels && inp.labels[0]) as HTMLElement | undefined
        if (lab) el = lab
      }
      const b = el.getBoundingClientRect()
      const id = `${el.tagName}#${el.id}.${el.className}|${el.textContent?.trim().slice(0, 20)}|${Math.round(b.top + scrollY)}`
      const s = getComputedStyle(el)
      const antes = getComputedStyle(el, '::before')
      const temAnel = (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0) || (s.boxShadow && s.boxShadow !== 'none')
        || (antes.outlineStyle !== 'none' && parseFloat(antes.outlineWidth) > 0) || (antes.boxShadow && antes.boxShadow !== 'none')
      // pontos de amostra no retângulo do elemento: pelo menos um precisa mostrar o próprio elemento (2.4.11)
      const pts = [[0.5, 0.5], [0.1, 0.2], [0.9, 0.2], [0.1, 0.8], [0.9, 0.8]]
        .map(([fx, fy]) => [b.left + b.width * fx, b.top + b.height * fy])
        .filter(([x, y]) => x >= 0 && y >= 0 && x < innerWidth && y < innerHeight)
      const aparece = pts.some(([x, y]) => { const t = document.elementFromPoint(x, y); return !!t && (t === el || el.contains(t) || t.contains(el)) })
      return { id, rotulo: (el.getAttribute('aria-label') || el.textContent || el.tagName).trim().slice(0, 40), aparece, temAnel,
        dentro: b.bottom > 0 && b.top < innerHeight && b.width > 0 }
    })
    if (!r) continue
    if (vistos.has(r.id)) break
    vistos.add(r.id)
    if (!r.dentro || !r.aparece) problemas.push(`encoberto: ${r.rotulo}`)
    else if (!r.temAnel) problemas.push(`sem indicador de foco: ${r.rotulo}`)
  }
  expect(problemas, `foco em ${rotulo}`).toEqual([])
}
