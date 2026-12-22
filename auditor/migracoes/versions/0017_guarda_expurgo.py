"""Guarda e expurgo (PROPOSTA_WEB §5.7).

* `temporalidade`: prazo de guarda, em meses, por tipo de processo (tabela de temporalidade do órgão). A linha '*' é o
  prazo de quem não tem tipo cadastrado.
* `guarda`: uma linha por investigação terminada. Gatilho (arquivamento ou trânsito em julgado) e data informados,
  expurgo previsto, retenção legal, aviso de 30 dias, conclusão da análise, descarte dos dados de terceiros e expurgo.
* `investigacao.retencao_legal`: o estado público "Em retenção legal" sem consulta extra; o estado interno continua o
  da coleta (concluída etc.).
* `pacote.prova`: o que fica depois do expurgo para o pacote nos autos continuar verificável (hash e assinatura do
  manifesto, raízes Merkle, identificação da chave pública, carimbos do tempo).
* `requisicao.conta_id`: a conta da fatia que fez a requisição, para o descarte de terceiros achar os corpos das
  contas excluídas.
* `estatistica_institucional`: agregada por mês e unidade, sem `investigacao_id` (dado anonimizado, art. 12). A
  leitura só mostra células com 5 investigações ou mais.
* Os campos do alvo, a justificativa e o motivo das decisões de conta passam a aceitar nulo (apagados no expurgo ou
  no descarte de terceiros).
"""
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
CREATE TABLE IF NOT EXISTS temporalidade (
  tipo_processo text PRIMARY KEY,
  meses integer NOT NULL CHECK (meses > 0),
  fundamento text,
  atualizado_por text,
  atualizado_em timestamptz NOT NULL DEFAULT now()
);
INSERT INTO temporalidade (tipo_processo, meses, fundamento) VALUES
  ('*', 60, 'padrão até a tabela de temporalidade do órgão ser cadastrada')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS guarda (
  investigacao_id integer PRIMARY KEY REFERENCES investigacao(id),
  gatilho text CHECK (gatilho IN ('arquivamento', 'transito_em_julgado')),
  gatilho_em date,
  gatilho_por text,
  gatilho_informado_em timestamptz,
  expurgo_em date,
  aviso_em timestamptz,
  retencao boolean NOT NULL DEFAULT false,
  retencao_desde timestamptz,
  retencao_por text,
  retencao_levantada_em timestamptz,
  analise_concluida_em timestamptz,
  analise_concluida_por text,
  terceiros_descartados_em timestamptz,
  expurgada_em timestamptz,
  expurgo_efetivo_em timestamptz,
  expurgo_pedido_id bigint REFERENCES pedido(id)
);

ALTER TABLE investigacao ADD COLUMN IF NOT EXISTS retencao_legal boolean NOT NULL DEFAULT false;
ALTER TABLE investigacao ALTER COLUMN alvo_cifrado DROP NOT NULL;
ALTER TABLE investigacao ALTER COLUMN alvo_hmac DROP NOT NULL;
ALTER TABLE investigacao ALTER COLUMN alvo_mascarado DROP NOT NULL;
ALTER TABLE investigacao ALTER COLUMN justificativa DROP NOT NULL;
ALTER TABLE conta_decisao ALTER COLUMN motivo_cifrado DROP NOT NULL;
ALTER TABLE pacote ADD COLUMN IF NOT EXISTS prova jsonb;
ALTER TABLE requisicao ADD COLUMN IF NOT EXISTS conta_id integer;

CREATE TABLE IF NOT EXISTS estatistica_institucional (
  mes date NOT NULL,
  unidade text NOT NULL,
  tipo_processo text NOT NULL,
  investigacoes integer NOT NULL DEFAULT 0,
  eventos bigint NOT NULL DEFAULT 0,
  contas integer NOT NULL DEFAULT 0,
  PRIMARY KEY (mes, unidade, tipo_processo)
);
""")


def downgrade():
    raise NotImplementedError
