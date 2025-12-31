"""Add role and clearance_level to user

Revision ID: 20251231_add_user_role_clearance
Revises: 1a31ce608336
Create Date: 2025-12-31 13:20:00.000000

"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '20251231_add_user_role_clearance'
down_revision = '1a31ce608336'
branch_labels = None
depends_on = None


def upgrade():
    # Add role column with default 'operator' and clearance_level with default 1
    op.add_column('user', sa.Column('role', sa.String(length=50), nullable=False, server_default='operator'))
    op.add_column('user', sa.Column('clearance_level', sa.Integer(), nullable=False, server_default='1'))


def downgrade():
    op.drop_column('user', 'clearance_level')
    op.drop_column('user', 'role')
