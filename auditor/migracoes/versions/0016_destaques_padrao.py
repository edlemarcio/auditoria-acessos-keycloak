"""Destaques do filtro padrão calculados junto com a análise (W6, carga concorrente).

`analise.destaques_padrao`: os destaques brutos (rajadas, fora do expediente, IP novo; só pseudônimos) do dashboard
sem filtro, gravados pelo worker no recálculo. A primeira abertura do dashboard depois de um recálculo não refaz a
conta sobre os eventos.
"""
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE analise ADD COLUMN IF NOT EXISTS destaques_padrao jsonb")


def downgrade():
    op.execute("ALTER TABLE analise DROP COLUMN IF EXISTS destaques_padrao")
