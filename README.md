# 🛡️ VulnScope – Application Security Posture Management

**VulnScope** is a web-based Application Security Posture Management (ASPM) platform designed to help organizations manage application vulnerabilities, monitor security risks, and track remediation activities through a centralized dashboard.

🌐 **Live Website:** https://welcoming-grace-production-335057d9.up.railway.app

📂 **GitHub Repository:** https://github.com/eekshana/vulnscope-deploy

## ✨ Features

- **Security Dashboard:** View security posture scores, application counts, open vulnerabilities, and risk metrics.
- **Application Management:** Register and manage applications with technology stack, ownership, criticality, and exposure details.
- **Vulnerability Tracking:** Add, view, and manage security findings.
- **Risk Assessment:** Prioritize vulnerabilities using CVSS scores and contextual risk scores.
- **Remediation Management:** Track findings through different remediation statuses.
- **Security Scanner Imports:** Import Trivy JSON and SARIF 2.1 reports.
- **Reports:** Export vulnerability findings as CSV files.
- **Audit Logs:** Review recorded security activities.
- **Authentication:** Secure user registration and login using JWT authentication and password hashing.
- ## 📸 Application Preview

![VulnScope Dashboard](vulnscope-dashboard.png)

## 🛠️ Tech Stack

| Component | Technology |
|---|---|
| Frontend | React 18, TypeScript |
| Build Tool | Vite |
| UI Charts | Recharts |
| Icons | Lucide React |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| Authentication | JWT, Passlib, bcrypt |
| Deployment | Railway |
| Web Server | Nginx |

## 🏗️ Project Architecture

```text
              User
               |
               v
       React + TypeScript
               |
               v
          Nginx Server
               |
               v
          FastAPI Backend
               |
               v
          PostgreSQL
```

## 📂 Project Structure

```text
vulnscope-deploy/
│
├── backend/
│   ├── app/
│   ├── migrations/
│   ├── requirements.txt
│   └── Dockerfile
│
├── frontend/
│   ├── src/
│   ├── package.json
│   ├── nginx.conf
│   └── Dockerfile
│
├── design-reference/
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## 🚀 Deployment

VulnScope is deployed using Railway.

- Frontend: React application served through Nginx.
- Backend: FastAPI application served using Uvicorn.
- Database: PostgreSQL hosted on Railway.

## 💻 Run Locally

**Backend**

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload
```

**Frontend**

```bash
cd frontend
npm install
npm run dev
```

Configure the required environment variables using the provided `.env.example` file.

## 🔐 Security

- JWT-based authentication.
- Password hashing using bcrypt.
- Role-based account assignment.
- Protected API endpoints.
- Environment-based configuration.
- Audit activity tracking.

## 🎯 Project Objective

The main objective of VulnScope is to simplify application security management by providing a centralized platform to identify, monitor, prioritize, and manage vulnerabilities.

## 👩‍💻 Author

**Eekshana**

B.Tech – Cybersecurity and Digital Forensics

[GitHub Profile](https://github.com/eekshana)

---

⭐ If you find this project interesting, consider giving the repository a star!
