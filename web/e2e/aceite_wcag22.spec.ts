import { expect, test, type Page } from '@playwright/test'
import { semViolacoes } from './ajuda'
import { login } from './login_real'
import { focoNaoEncoberto, semRolagemHorizontal, textoNaoCortado } from './wcag22'

/**
 * WCAG 2.2 AA nas telas de análise, pacotes e verificação (W3 a W5), contra a API integrada em :8000 com dados reais:
 * axe (2.0/2.1/2.2 A e AA, inclusive tamanho do alvo), foco visível e não encoberto (1366 px), reflow a 320 px e
 * espaçamento de texto, nos dois temas. E2E_INV (padrão 14) e E2E_INV_COMPARAR (uma reexecução).
 */
const INV = Number(process.env.E2E_INV ?? 14)
const COMPARAR = process.env.E2E_INV_COMPARAR ? Number(process.env.E2E_INV_COMPARAR) : null
const ROTAS = [`/investigacoes/${INV}/dashboard`, `/investigacoes/${INV}/eventos`, `/investigacoes/${INV}/contas`,
  `/investigacoes/${INV}/cobertura`, `/investigacoes/${INV}/pacotes`, `/investigacoes/${INV}`, '/verificar-pacote',
  ...(COMPARAR ? [`/investigacoes/${COMPARAR}/comparar`] : [])]

async function pronto(p: Page) {
  await expect(p.locator('#titulo-tela')).toBeVisible()
  await expect(p.locator('.esqueleto')).toHaveCount(0, { timeout: 60_000 })
}

for (const tema of ['claro', 'escuro'] as const) {
  test(`WCAG 2.2 nas telas de análise (${tema})`, async ({ browser }) => {
    const p = await login(browser, 'investigador1', ROTAS[0], tema)
    for (const r of ROTAS) {
      await p.setViewportSize({ width: 1366, height: 900 })
      await p.goto(r)
      await pronto(p)
      await semViolacoes(p, `${r} (${tema})`)
      await focoNaoEncoberto(p, `${r} (${tema})`, 80)
      await p.setViewportSize({ width: 320, height: 640 })
      await p.goto(r)
      await pronto(p)
      await semRolagemHorizontal(p, `${r} a 320 px (${tema})`)
      await textoNaoCortado(p, `${r} (${tema})`)
    }
  })
}
