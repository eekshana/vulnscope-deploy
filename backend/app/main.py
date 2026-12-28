from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select, func
from passlib.exc import UnknownHashError
from .database import get_db
from .models import User, Application, Finding, AuditLog
from .schemas import Register, Login, AppIn, FindingIn, StatusIn
from .security import hash_password, verify_password, token_for, current_user, require_roles
import json, csv, io, uuid
app = FastAPI(title="VulnScope API", version="1.0.0", description="Application Security Posture Management API")
origins = [x.strip() for x in __import__("os").getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8080").split(",")]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
def audit(db, user, action, entity="", detail=""):
    db.add(AuditLog(user_email=user.email, action=action, entity=entity, detail=detail)); db.commit()
def sev(cvss): return "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low" if cvss > 0 else "Info"
def risk(f, a): return round(f.cvss*10*.35 + f.exploit_score*.25 + a.criticality*.20 + a.exposure*.20)
def app_out(a): return {k:getattr(a,k) for k in ["id","name","description","repository_url","owner","technology","criticality","exposure","environment","created_at"]}
def finding_out(f):
    a=f.application
    return {k:getattr(f,k) for k in ["id","key","title","description","application_id","cve","package","installed_version","fixed_version","cvss","exploit_score","source","status","assignee","discovered_at","due_date"]} | {"application":a.name if a else "", "severity":sev(f.cvss), "risk_score":risk(f,a) if a else 0}
@app.get("/api/health")
def health(): return {"status":"ok","service":"VulnScope"}
@app.post("/api/auth/register")
def register(body:Register, db:Session=Depends(get_db)):
    if db.scalar(select(User).where(User.email==body.email.lower())): raise HTTPException(409,"Email already registered")
    user=User(name=body.name,email=body.email.lower(),password_hash=hash_password(body.password),role="Administrator" if db.query(User).count()==0 else "Analyst")
    db.add(user); db.commit(); db.refresh(user)
    return {"access_token":token_for(user),"token_type":"bearer","user":{"id":user.id,"name":user.name,"email":user.email,"role":user.role}}
@app.post("/api/auth/login")
def login(body:Login, db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==body.username.lower()))
    if not user or not verify_password(body.password,user.password_hash): raise HTTPException(401,"Incorrect email or password")
    return {"access_token":token_for(user),"token_type":"bearer","user":{"id":user.id,"name":user.name,"email":user.email,"role":user.role}}
@app.get("/api/auth/me")
def me(user:User=Depends(current_user)): return {"id":user.id,"name":user.name,"email":user.email,"role":user.role}
@app.get("/api/dashboard")
def dashboard(db:Session=Depends(get_db), user:User=Depends(current_user)):
    apps=db.scalars(select(Application)).all(); fs=db.scalars(select(Finding)).all()
    openfs=[f for f in fs if f.status not in ["Fixed","Accepted Risk","False Positive"]]
    return {"applications":len(apps),"assets":len(apps),"open_findings":len(openfs),"critical_open":sum(sev(f.cvss)=="Critical" for f in openfs),"high_risk":sum(risk(f,f.application)>=75 for f in openfs),"fixed":sum(f.status=="Fixed" for f in fs),"posture_score":max(0,100-round(sum(risk(f,f.application) for f in openfs)/max(1,len(openfs)))),"severity":{s:sum(sev(f.cvss)==s for f in openfs) for s in ["Critical","High","Medium","Low","Info"]},"status":{s:sum(f.status==s for f in fs) for s in ["Open","Acknowledged","In Progress","Fixed","Accepted Risk","False Positive"]},"top_findings":[finding_out(f) for f in sorted(openfs,key=lambda x:risk(x,x.application),reverse=True)[:8]],"recent_apps":[app_out(a) for a in apps[:5]]}
@app.get("/api/applications")
def list_apps(db:Session=Depends(get_db), user:User=Depends(current_user)): return [app_out(a) for a in db.scalars(select(Application).order_by(Application.id.desc())).all()]
@app.post("/api/applications")
def create_app(body:AppIn, db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator","Analyst"))):
    if db.scalar(select(Application).where(Application.name==body.name)): raise HTTPException(409,"Application name already exists")
    a=Application(**body.model_dump()); db.add(a); db.commit(); db.refresh(a); audit(db,user,"application.created","Application",a.name); return app_out(a)
@app.put("/api/applications/{app_id}")
def update_app(app_id:int, body:AppIn, db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator","Analyst"))):
    a=db.get(Application,app_id)
    if not a: raise HTTPException(404,"Application not found")
    for k,v in body.model_dump().items(): setattr(a,k,v)
    db.commit(); audit(db,user,"application.updated","Application",a.name); return app_out(a)
@app.delete("/api/applications/{app_id}")
def delete_app(app_id:int, db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator"))):
    a=db.get(Application,app_id)
    if not a: raise HTTPException(404,"Application not found")
    name=a.name; db.delete(a); db.commit(); audit(db,user,"application.deleted","Application",name); return {"ok":True}
@app.get("/api/findings")
def list_findings(db:Session=Depends(get_db), user:User=Depends(current_user)):
    return [finding_out(f) for f in db.scalars(select(Finding).order_by(Finding.id.desc())).all()]
@app.post("/api/findings")
def create_finding(body:FindingIn, db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator","Analyst"))):
    if not db.get(Application,body.application_id): raise HTTPException(400,"Unknown application")
    f=Finding(key="VS-"+uuid.uuid4().hex[:8].upper(),**body.model_dump()); db.add(f); db.commit(); db.refresh(f); audit(db,user,"finding.created","Finding",f.key); return finding_out(f)
@app.patch("/api/findings/{finding_id}/status")
def update_status(finding_id:int, body:StatusIn, db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator","Analyst","Developer"))):
    allowed=["Open","Acknowledged","In Progress","Fixed","Accepted Risk","False Positive"]
    if body.status not in allowed: raise HTTPException(400,"Invalid status")
    f=db.get(Finding,finding_id)
    if not f: raise HTTPException(404,"Finding not found")
    f.status=body.status; db.commit(); audit(db,user,"finding.status_changed","Finding",f"{f.key}: {body.status}"); return finding_out(f)
@app.post("/api/import")
async def import_findings(file:UploadFile=File(...), db:Session=Depends(get_db), user:User=Depends(require_roles("Administrator","Analyst"))):
    if file.size and file.size>10*1024*1024: raise HTTPException(413,"File must be under 10 MB")
    try: data=json.loads((await file.read()).decode("utf-8"))
    except Exception: raise HTTPException(400,"Upload valid JSON: supported Trivy-style JSON or SARIF 2.1")
    items=[]
    if isinstance(data,dict) and isinstance(data.get("Results"),list):
        for result in data["Results"]:
            for v in result.get("Vulnerabilities") or []:
                items.append({"title":v.get("Title") or v.get("VulnerabilityID","Imported vulnerability"),"cve":v.get("VulnerabilityID",""),"package":v.get("PkgName",""),"installed_version":v.get("InstalledVersion",""),"fixed_version":v.get("FixedVersion",""),"cvss":float((v.get("CVSS") or {}).get("nvd",{}).get("V3Score",0) or 0),"description":v.get("Description",""),"source":"Trivy"})
    elif isinstance(data,dict) and isinstance(data.get("runs"),list):
        for run in data["runs"]:
            for r in run.get("results",[]):
                rule=r.get("ruleId",""); props=r.get("properties",{}) or {}
                items.append({"title":r.get("message",{}).get("text",rule)[:300] or rule,"cve":rule if rule.startswith("CVE-") else "","package":"","cvss":float(props.get("cvssScore",0) or 0),"description":r.get("message",{}).get("text",""),"source":"SARIF"})
    else: raise HTTPException(400,"Expected Trivy JSON Results or SARIF runs[].results")
    if not items: return {"imported":0,"skipped":0,"message":"No findings recognized in file"}
    apps=db.scalars(select(Application)).all()
    if not apps: raise HTTPException(400,"Create an application before importing findings")
    target=apps[0]; imported=0; skipped=0
    for item in items:
        if item.get("cve") and db.scalar(select(Finding).where(Finding.cve==item["cve"],Finding.application_id==target.id)): skipped+=1; continue
        db.add(Finding(key="VS-"+uuid.uuid4().hex[:8].upper(),title=item["title"],description=item.get("description",""),application_id=target.id,cve=item.get("cve",""),package=item.get("package",""),installed_version=item.get("installed_version",""),fixed_version=item.get("fixed_version",""),cvss=min(10,max(0,item.get("cvss",0))),source=item.get("source","Import"))); imported+=1
    db.commit(); audit(db,user,"findings.imported","Import",f"{file.filename}: {imported} imported, {skipped} skipped")
    return {"imported":imported,"skipped":skipped,"application":target.name,"source":items[0].get("source")}
@app.get("/api/audit")
def audit_logs(db:Session=Depends(get_db), user:User=Depends(current_user)):
    return [{"id":x.id,"user_email":x.user_email,"action":x.action,"entity":x.entity,"detail":x.detail,"created_at":x.created_at} for x in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(250)).all()]
@app.get("/api/reports/findings.csv")
def csv_report(db:Session=Depends(get_db), user:User=Depends(current_user)):
    fs=db.scalars(select(Finding).order_by(Finding.id)).all(); out=io.StringIO(); w=csv.writer(out)
    w.writerow(["Key","Title","CVE","Application","Package","Installed","Fixed","CVSS","Severity","Risk score","Source","Status","Assignee","Discovered"])
    for f in fs: w.writerow([f.key,f.title,f.cve,f.application.name,f.package,f.installed_version,f.fixed_version,f.cvss,sev(f.cvss),risk(f,f.application),f.source,f.status,f.assignee,f.discovered_at])
    return Response(out.getvalue(),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=vulnscope-findings.csv"})
