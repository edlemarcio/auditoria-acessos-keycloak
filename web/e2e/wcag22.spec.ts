import { test } from '@playwright/test'
import { abrir, entrar, type Tema } from './ajuda'
import { TELAS } from './telas'
import { focoNaoEncoberto, semRolagemHorizontal, textoNaoCortado } from './wcag22'

/** WCAG 2.2 AA além do axe (W6): reflow a 320 px, espaçamento de texto e foco não encoberto, em todas as telas dos
 *  dublês, nos dois temas. As telas de análise (W3 a W5) passam pelos mesmos testes em aceite_wcag22.spec.ts. */
for (const tema of ['claro', 'escuro'] as Tema[]) {
  test.describe(`WCAG 2.2 · tema ${tema}`, () => {
    for (const t of TELAS.filter((x) => !x.sem_titulo)) {
      test(`${t.nome}: reflow 320 px e espaçamento de texto`, async ({ page }) => {
        await page.setViewportSize({ width: 320, height: 640 })
        await entrar(page, t.perfil, tema)
        await abrir(page, t.rota)
        if (t.preparar) await t.preparar(page)
        await semRolagemHorizontal(page, `${t.nome} (${tema})`)
        await textoNaoCortado(page, `${t.nome} (${tema})`)
      })
      test(`${t.nome}: foco visível e não encoberto`, async ({ page }) => {
        await entrar(page, t.perfil, tema)
        await abrir(page, t.rota)
        if (t.preparar) await t.preparar(page)
        await focoNaoEncoberto(page, `${t.nome} (${tema})`)
      })
    }
  })
}
