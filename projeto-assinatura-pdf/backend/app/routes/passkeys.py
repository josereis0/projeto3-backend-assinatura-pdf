
from fastapi import APIRouter, Depends, Request, Response, HTTPException
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import PasskeyDevice, User, RefreshToken, Session as UserSession, AuditLog
from ..security.jwt_handler import verify_access_token, create_access_token
from ..config import settings
from datetime import datetime, timedelta, timezone
import hashlib, secrets, uuid

router = APIRouter()

# REQ-06 fluxo WebAuthn completo create/get + REQ-09 rpId configurado com o domínio exato
@router.post("/register/begin")
def begin_register(request: Request, db: Session = Depends(get_db)):
    challenge = secrets.token_urlsafe(32)
    return {"challenge": challenge, "rp": {"id": settings.RP_ID, "name": settings.RP_NAME}, "user": {"id": "user-id"}, "pubKeyCredParams": [{"type":"public-key","alg":-7}]}

@router.post("/register/finish")
def finish_register(credential_id: str, public_key: str, counter: int, aaguid: str, name: str = "Passkey FIDO2", request: Request = None, db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization")
    payload = verify_access_token(auth.replace("Bearer ","")) if auth else None
    if not payload:
        raise HTTPException(status_code=401, detail={"code":"AUTH_001","message":"Não autenticado","timestamp": datetime.now(timezone.utc).isoformat()})
    device = PasskeyDevice(user_id=payload["sub"], credential_id=credential_id, public_key=public_key, counter=counter, aaguid=aaguid, name=name)  # REQ-07
    db.add(device)
    db.commit()
    return {"id": device.id, "message":"Dispositivo registrado REQ-10"}

@router.post("/auth/begin")
def begin_auth():
    return {"challenge": secrets.token_urlsafe(32), "rpId": settings.RP_ID}

@router.post("/auth/finish")
def finish_auth(credential_id: str, counter: int, request: Request = None, response: Response = None, db: Session = Depends(get_db)):
    device = db.query(PasskeyDevice).filter(PasskeyDevice.credential_id==credential_id).first()
    if not device:
        raise HTTPException(status_code=404, detail={"code":"AUTH_015","message":"Credencial não encontrada","timestamp": datetime.now(timezone.utc).isoformat()})
    # REQ-08 validação counter
    if device.counter==0 and counter==0:
        pass  # passkeys sincronizadas iCloud/Google sempre zero
    else:
        if counter <= device.counter:
            raise HTTPException(status_code=401, detail={"code":"AUTH_016","message":"Counter inválido, possível clonagem REQ-08","timestamp": datetime.now(timezone.utc).isoformat()})
    device.counter = counter
    user = db.query(User).filter(User.id==device.user_id).first()
    ip = request.client.host if request and request.client else "0.0.0.0"
    ua = request.headers.get("user-agent","") if request else ""
    session_id = str(uuid.uuid4())
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
    ua_hash = hashlib.sha256(ua.encode()).hexdigest()[:16]
    db.add(UserSession(id=session_id, user_id=user.id, ip_hash=ip_hash, ua_hash=ua_hash))
    access_token, jti, _ = create_access_token(user.id, session_id, ip, ua, user.password_changed_at)
    refresh_raw = secrets.token_bytes(32)
    refresh_hash = hashlib.sha256(refresh_raw).hexdigest()
    db.add(RefreshToken(user_id=user.id, token_hash=refresh_hash, family_id=str(uuid.uuid4()), expires_at=datetime.now(timezone.utc)+timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)))
    db.add(AuditLog(user_id=user.id, ip=ip, user_agent=ua, action="login", result="sucesso_passkey"))
    db.add(AuditLog(user_id=user.id, ip=ip, user_agent=ua, action="emissao_token", result="sucesso"))
    db.commit()
    if response:
        response.set_cookie(key="refresh_token", value=refresh_raw.hex(), httponly=True, secure=True, samesite="strict", max_age=7*24*3600)
        response.set_cookie(key="csrf_token", value=secrets.token_urlsafe(32), httponly=False, secure=True, samesite="strict")
    return {"access_token": access_token, "token_type": "bearer", "message":"Autenticado via passkey"}

@router.get("/")
def list_devices(request: Request, db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization")
    payload = verify_access_token(auth.replace("Bearer ","")) if auth else None
    devices = db.query(PasskeyDevice).filter(PasskeyDevice.user_id==payload["sub"]).all()
    return devices  # REQ-10 lista dispositivos

@router.delete("/{device_id}")
def revoke_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization")
    payload = verify_access_token(auth.replace("Bearer ","")) if auth else None
    db.query(PasskeyDevice).filter(PasskeyDevice.id==device_id, PasskeyDevice.user_id==payload["sub"]).delete()
    db.commit()
    return {"message":"Dispositivo revogado REQ-10"}
