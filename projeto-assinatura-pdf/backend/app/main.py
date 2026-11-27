from fastapi import FastAPI, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from datetime import datetime, timezone
from .config import settings
from .middlewares.cors_middleware import get_cors_config
from fastapi.middleware.cors import CORSMiddleware
from .middlewares.security_headers import SecurityHeadersMiddleware
from .middlewares.csrf import validate_csrf
from .routes import auth, pdf, verify, sessions, audit, passkeys, totp
from .database import SessionLocal, engine
from .models import Base, Denylist, User, Session as UserSession, AuditLog
from .security.jwt_handler import verify_access_token
import hashlib, time

app = FastAPI(title="Assinatura Digital PDF API", version="1.0")

Base.metadata.create_all(bind=engine)

# CORS RNF + REQ-31..36
cors_cfg = get_cors_config()
app.add_middleware(CORSMiddleware, **cors_cfg)
app.state.allowed_origins = settings.CORS_ALLOWED_ORIGINS

app.add_middleware(SecurityHeadersMiddleware)

@app.middleware("http")
async def security_and_jwt_middleware(request: Request, call_next):
    # REQ-65 proteção CSRF Double Submit Cookie + Origin/Referer
    try:
        validate_csrf(request)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {"code": "SEC_001", "message": str(exc.detail), "timestamp": datetime.now(timezone.utc).isoformat()}
        return JSONResponse(status_code=exc.status_code, content=detail)

    # REQ-22 consulta denylist, REQ-25 iat vs troca senha, REQ-26 ip hash alerta, REQ-27 ua_hash, REQ-28 session_id
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer ") and not request.url.path.endswith("/auth/logout"):
        token = auth_header.replace("Bearer ", "", 1).strip()
        payload = verify_access_token(token)
        if not payload:
            return JSONResponse(status_code=401, content={"code": "AUTH_010", "message": "Token inválido ou expirado", "timestamp": datetime.now(timezone.utc).isoformat()})
        db = SessionLocal()
        try:
            if db.query(Denylist).filter(Denylist.jti == payload.get("jti")).first():
                return JSONResponse(status_code=401, content={"code": "AUTH_011", "message": "Token revogado na denylist", "timestamp": datetime.now(timezone.utc).isoformat()})
            sess_id = payload.get("session_id")
            if sess_id:
                sess = db.query(UserSession).filter(UserSession.id == sess_id).first()
                if sess and sess.revoked:
                    return JSONResponse(status_code=401, content={"code": "AUTH_011", "message": "Sessão encerrada", "timestamp": datetime.now(timezone.utc).isoformat()})
            user = db.query(User).filter(User.id == payload.get("sub")).first()
            if user and user.password_changed_at and payload.get("iat"):
                iat_dt = datetime.fromtimestamp(payload.get("iat"), tz=timezone.utc)
                pwd_dt = user.password_changed_at if user.password_changed_at.tzinfo else user.password_changed_at.replace(tzinfo=timezone.utc)
                if iat_dt < pwd_dt:
                    return JSONResponse(status_code=401, content={"code": "AUTH_013", "message": "Token emitido antes da última troca de senha", "timestamp": datetime.now(timezone.utc).isoformat()})
            ua = request.headers.get("user-agent", "")
            current_ua_hash = hashlib.sha256(ua.encode()).hexdigest()[:16]
            if payload.get("ua_hash") and current_ua_hash != payload.get("ua_hash"):
                return JSONResponse(status_code=401, content={"code": "AUTH_014", "message": "User-Agent divergente do token", "timestamp": datetime.now(timezone.utc).isoformat()})
            ip = request.client.host if request.client else "0.0.0.0"
            current_ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
            if user and payload.get("ip") and current_ip_hash != payload.get("ip"):
                # REQ-26 / REQ-58: registra alerta de novo IP mas não rejeita a requisição
                db.add(AuditLog(user_id=user.id, ip=ip, user_agent=ua, action="novo_ip", result="alerta"))
                db.commit()
        finally:
            db.close()

    response = await call_next(request)
    return response

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    # RNF-12/13/15 objeto de erro padronizado {code, message, timestamp}
    if isinstance(exc.detail, dict) and "code" in exc.detail and "message" in exc.detail:
        content = {
            "code": exc.detail["code"],
            "message": exc.detail["message"],
            "timestamp": str(exc.detail.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        }
    else:
        content = {
            "code": f"AUTH_{exc.status_code}",
            "message": str(exc.detail),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    return JSONResponse(status_code=exc.status_code, content=content)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    # RNF-14 erros de validação listam os campos inválidos sem expor detalhes internos
    fields = [f"{'.'.join(str(x) for x in err.get('loc', []))}: {err.get('msg', 'inválido')}" for err in exc.errors()]
    return JSONResponse(
        status_code=400,
        content={
            "code": "VAL_001",
            "message": "Falha de validação nos campos: " + "; ".join(fields),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )

@app.exception_handler(Exception)
async def standardized_error(request: Request, exc: Exception):
    # RNF-12/13/14/15
    if isinstance(exc, ValueError):
        msg = str(exc)
        code = msg.split(":", 1)[0].strip() if ":" in msg and "_" in msg.split(":", 1)[0] else getattr(exc, "code", "VAL_001")
        return JSONResponse(status_code=400, content={"code": code, "message": msg, "timestamp": datetime.now(timezone.utc).isoformat()})
    return JSONResponse(status_code=500, content={"code": "SYS_001", "message": "Erro interno do servidor", "timestamp": datetime.now(timezone.utc).isoformat()})

app.include_router(auth.router, prefix="/api/v1/auth", tags=["auth"])
app.include_router(passkeys.router, prefix="/api/v1/passkeys", tags=["passkeys"])
app.include_router(totp.router, prefix="/api/v1/totp", tags=["totp"])
app.include_router(pdf.router, prefix="/api/v1/documents", tags=["documents"])
app.include_router(verify.router, prefix="/api/v1/verify", tags=["verify"])
app.include_router(sessions.router, prefix="/api/v1/sessions", tags=["sessions"])
app.include_router(audit.router, prefix="/api/v1/audit", tags=["audit"])

@app.get("/health")
def health():
    return {"status":"ok"}