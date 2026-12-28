from pydantic import BaseModel, EmailStr, Field
class Register(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
class Login(BaseModel):
    username: EmailStr
    password: str
class AppIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    repository_url: str = ""
    owner: str = ""
    technology: str = ""
    criticality: int = Field(default=70, ge=0, le=100)
    exposure: int = Field(default=50, ge=0, le=100)
    environment: str = "Production"
class FindingIn(BaseModel):
    title: str
    description: str = ""
    application_id: int
    cve: str = ""
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    cvss: float = Field(default=0, ge=0, le=10)
    exploit_score: float = Field(default=0, ge=0, le=100)
    source: str = "Manual"
    status: str = "Open"
    assignee: str = ""
    due_date: str = ""
class StatusIn(BaseModel):
    status: str
