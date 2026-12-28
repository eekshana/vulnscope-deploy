from alembic import op
import sqlalchemy as sa
revision="0001_initial"
down_revision=None
branch_labels=None
depends_on=None
def upgrade():
    op.create_table("users",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("email",sa.String(255),unique=True,index=True),sa.Column("name",sa.String(120)),sa.Column("password_hash",sa.String(255)),sa.Column("role",sa.String(30)),sa.Column("created_at",sa.DateTime(timezone=True)))
    op.create_table("applications",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("name",sa.String(120),unique=True,index=True),sa.Column("description",sa.Text()),sa.Column("repository_url",sa.String(500)),sa.Column("owner",sa.String(120)),sa.Column("technology",sa.String(250)),sa.Column("criticality",sa.Integer()),sa.Column("exposure",sa.Integer()),sa.Column("environment",sa.String(30)),sa.Column("created_at",sa.DateTime(timezone=True)))
    op.create_table("findings",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("key",sa.String(80),unique=True,index=True),sa.Column("title",sa.String(300)),sa.Column("description",sa.Text()),sa.Column("application_id",sa.Integer(),sa.ForeignKey("applications.id",ondelete="CASCADE"),index=True),sa.Column("cve",sa.String(40)),sa.Column("package",sa.String(200)),sa.Column("installed_version",sa.String(80)),sa.Column("fixed_version",sa.String(80)),sa.Column("cvss",sa.Float()),sa.Column("exploit_score",sa.Float()),sa.Column("source",sa.String(80)),sa.Column("status",sa.String(30)),sa.Column("assignee",sa.String(120)),sa.Column("discovered_at",sa.DateTime(timezone=True)),sa.Column("due_date",sa.String(20)))
    op.create_table("audit_logs",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("user_email",sa.String(255)),sa.Column("action",sa.String(100),index=True),sa.Column("entity",sa.String(100)),sa.Column("detail",sa.Text()),sa.Column("created_at",sa.DateTime(timezone=True)))
def downgrade():
    op.drop_table("audit_logs"); op.drop_table("findings"); op.drop_table("applications"); op.drop_table("users")
