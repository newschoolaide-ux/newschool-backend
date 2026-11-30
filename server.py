from fastapi import FastAPI, HTTPException, Depends, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timezone, timedelta
from typing import Optional, List
from bson import ObjectId
import os
import secrets
import logging
import httpx
import random
import resend
import string
import asyncio
import base64
import io
import re
import html as html_lib
from zoneinfo import ZoneInfo

# Resend configuration
resend.api_key = os.getenv("RESEND_API_KEY")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="New School API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def header_lang(request) -> Optional[str]:
    """« en » ou « fr » d'après l'en-tête Accept-Language envoyé par l'app (None si absent ou autre)."""
    raw = ((request.headers.get("accept-language") if request is not None else None) or "").strip().lower()[:2]
    return raw if raw in ("fr", "en") else None

# Messages d'erreur dans la langue de l'app (en-tête Accept-Language) : l'app les affiche tels quels
ERRORS_FR = {
    "Event not found": "School introuvable",
    "User not found": "Utilisateur introuvable",
    "Invalid token": "Session expirée, reconnecte-toi",
    "Email already registered": "Cet e-mail a déjà un compte",
    "Account banned": "Ce compte a été suspendu",
    "Invalid Apple token": "Connexion Apple impossible, réessaie",
    "This event is for women only": "Cette School est réservée aux femmes",
    "This event is for men only": "Cette School est réservée aux hommes",
    "Please set your gender in your profile to join this event": "Indique ton genre dans ton profil pour rejoindre cette School",
    "Only the creator can edit this event": "Seul le créateur peut modifier cette School",
    "Not authorized": "Action non autorisée",
    "Not a participant": "Rejoins la School pour accéder au chat",
    "Invalid credentials": "E-mail ou mot de passe incorrect",
    "Invalid code": "Code incorrect",
    "Invalid email or code": "E-mail ou code incorrect",
    "Code expired": "Code expiré, demande-en un nouveau",
    "Event is full": "Cette School est complète",
    "Creator cannot leave": "Le créateur ne peut pas quitter sa School",
    "Already joined": "Tu es déjà dans cette School",
    "Email required": "E-mail requis",
    "Email, code and new_password required": "E-mail, code et nouveau mot de passe requis",
    "Invalid referral code": "Code de parrainage invalide",
}
ERRORS_EN = {
    "Clé invalide": "Invalid key",
    "Tu ne peux pas te suivre toi-même": "You can't follow yourself",
    "Rejoins la School pour inviter du monde": "Join the School to invite people",
    "Recherche indisponible": "Search unavailable",
    "Pas de photo": "No photo",
    "Email et code requis": "Email and code required",
    "Email deja inscrit": "Email already registered",
    "Code de parrainage invalide": "Invalid referral code",
    "Cette School est terminée": "This School has ended",
}

@app.exception_handler(StarletteHTTPException)
async def translated_http_exception(request: Request, exc: StarletteHTTPException):
    detail = exc.detail
    if isinstance(detail, str):
        lang = header_lang(request)
        if lang == "en":
            detail = ERRORS_EN.get(detail, detail)
        elif lang == "fr":
            detail = ERRORS_FR.get(detail, detail)
    return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))

security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 30

MONGO_URL = os.getenv("MONGO_URL", "mongodb://localhost:27017")
client = AsyncIOMotorClient(MONGO_URL)
db = client.newschool

# ============ PHOTOS : compression ============
# Les photos arrivent de l'app en base64, à la taille d'origine du téléphone (souvent plus de 1 Mo).
# On les réduit avant de les enregistrer : c'est ce qui remplissait la base de données.
try:
    from PIL import Image, ImageOps
except ImportError:  # Pillow absent : on garde les photos telles quelles
    Image = None

PHOTO_VERSION = 2
EVENT_PHOTO_SIDE = 1280
AVATAR_SIDE = 512

def compress_photo(data, max_side=EVENT_PHOTO_SIDE, quality=72):
    """Réduit une photo base64 (data URI ou base64 brut) en JPEG de max_side pixels au plus.
    Renvoie un data URI. En cas d'échec, renvoie la photo d'origine."""
    if not data or Image is None or not isinstance(data, str):
        return data
    try:
        raw = data.split(",", 1)[1] if data.startswith("data:") else data
        img = Image.open(io.BytesIO(base64.b64decode(raw)))
        img = ImageOps.exif_transpose(img)
        if img.mode in ("RGBA", "LA", "P"):
            img = img.convert("RGBA")
            bg = Image.new("RGB", img.size, (12, 10, 18))
            bg.paste(img, mask=img.split()[-1])
            img = bg
        elif img.mode != "RGB":
            img = img.convert("RGB")
        img.thumbnail((max_side, max_side))
        out = io.BytesIO()
        img.save(out, "JPEG", quality=quality, optimize=True, progressive=True)
        new = "data:image/jpeg;base64," + base64.b64encode(out.getvalue()).decode()
        return new if len(new) < len(data) else data
    except Exception as e:
        logger.warning(f"Photo non compressée : {e}")
        return data

async def compress_photo_async(data, max_side=EVENT_PHOTO_SIDE):
    return await asyncio.to_thread(compress_photo, data, max_side)


import unicodedata
LANG_CANON = {"francais": "Français", "english": "English", "anglais": "English", "espanol": "Español", "espagnol": "Español",
              "deutsch": "Deutsch", "allemand": "Deutsch", "italiano": "Italiano", "italien": "Italiano",
              "portugues": "Português", "portugais": "Português"}
def _lang_key(x: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", (x or "").strip().lower()) if unicodedata.category(c) != "Mn")
def normalize_languages(langs) -> list:
    """« Francais » et « Français » ne font qu'une langue (deux écrans de l'app n'avaient pas la même liste)."""
    out, seen = [], set()
    for l in langs or []:
        if not isinstance(l, str) or not l.strip():
            continue
        k = _lang_key(l)
        if k in seen:
            continue
        seen.add(k); out.append(LANG_CANON.get(k, l.strip()))
    return out

async def clean_languages():
    n = 0
    try:
        async for u in db.users.find({"languages.1": {"$exists": True}}, {"languages": 1}):
            clean = normalize_languages(u.get("languages"))
            if clean != u.get("languages"):
                await db.users.update_one({"_id": u["_id"]}, {"$set": {"languages": clean}}); n += 1
        if n: logger.info(f"Langues nettoyées sur {n} profils")
    except Exception as e:
        logger.error(f"clean_languages: {e}")

async def compact_existing_photos():
    """Compresse une fois les photos déjà enregistrées (Schools et profils). Sans effet au redémarrage suivant."""
    saved = 0
    try:
        for coll, field, side in ((db.events, "photo_base64", EVENT_PHOTO_SIDE), (db.users, "photo", AVATAR_SIDE)):
            ids = [d["_id"] async for d in coll.find({field: {"$type": "string"}, "photo_v": {"$ne": PHOTO_VERSION}}, {"_id": 1})]
            for _id in ids:
                doc = await coll.find_one({"_id": _id}, {field: 1})
                old = (doc or {}).get(field)
                if not old:
                    continue
                new = await compress_photo_async(old, side)
                saved += len(old) - len(new)
                await coll.update_one({"_id": _id}, {"$set": {field: new, "photo_v": PHOTO_VERSION}})
            logger.info(f"Photos compressées dans {coll.name} : {len(ids)}")
        logger.info(f"Compression des photos terminée : {saved / 1_000_000:.1f} Mo économisés")
    except Exception as e:
        logger.error(f"Compression des photos interrompue : {e}")

# ---------- Position des membres (pour « Nouvelle School près de vous ») ----------
# L'app n'envoyait jamais la position des membres : last_location était vide pour tout le monde,
# donc la notif « Nouvelle School près de vous » ne partait vers personne.
# On garde maintenant la dernière position connue (envoyée par l'app, ou lieu de la dernière
# School créée ou rejointe) et on rattrape au démarrage ceux qui ont déjà participé.

async def remember_user_location(user_id, location: Optional[dict]):
    """Enregistre un point GeoJSON comme dernière position connue du membre."""
    if not location or location.get("type") != "Point":
        return
    await db.users.update_one(
        {"_id": user_id},
        {"$set": {"last_location": {"type": "Point", "coordinates": location["coordinates"]},
                  "location_updated_at": datetime.utcnow()}},
    )

async def setup_user_locations():
    try:
        await db.users.create_index([("last_location", "2dsphere")])
    except Exception as e:
        logger.error(f"Index géographique des membres impossible : {e}")
        return
    try:
        fixed = 0
        async for u in db.users.find({"last_location": {"$exists": False}}, {"_id": 1}):
            ev = await db.events.find_one({"participants": u["_id"], "location.type": "Point"},
                                          {"location": 1}, sort=[("created_at", -1)])
            if ev:
                await remember_user_location(u["_id"], ev["location"])
                fixed += 1
        logger.info(f"Positions rattrapées depuis les Schools : {fixed}")
    except Exception as e:
        logger.error(f"Rattrapage des positions interrompu : {e}")

@app.on_event("startup")
async def start_photo_compaction():
    asyncio.create_task(setup_user_locations())
    asyncio.create_task(compact_existing_photos())
    asyncio.create_task(reminder_loop())
    asyncio.create_task(clean_languages())


# ---------- Rappel 1 h avant une School programmée ----------
async def send_due_reminders(now: Optional[datetime] = None):
    """Notifie les participants des Schools qui commencent dans ~1 h (une seule fois par School).
    Les Schools créées moins de 75 min avant leur début (spontanées) sont ignorées."""
    now = now or datetime.utcnow()
    sent = 0
    cursor = db.events.find({
        "start_time": {"$gte": now + timedelta(minutes=45), "$lte": now + timedelta(minutes=65)},
        "reminder_1h": {"$exists": False},
    })
    async for ev in cursor:
        if ev.get("created_at") and ev["start_time"] - ev["created_at"] < timedelta(minutes=75):
            continue
        # verrou : un seul envoi même si deux passages se chevauchent
        res = await db.events.update_one({"_id": ev["_id"], "reminder_1h": {"$exists": False}}, {"$set": {"reminder_1h": now}})
        if res.modified_count != 1:
            continue
        heure = ev["start_time"].replace(tzinfo=timezone.utc).astimezone(ZoneInfo("Europe/Paris")).strftime("%Hh%M")
        lieu = (ev.get("address") or "").split(",")[0].strip()
        loc = ev["start_time"].replace(tzinfo=timezone.utc).astimezone(ZoneInfo("Europe/Paris"))
        body_fr = f"Rendez-vous à {heure}{' · ' + lieu if lieu else ''}. Un empêchement ? Préviens le groupe dans le chat 🙏"
        body_en = f"Meet at {loc.hour}:{loc.minute:02d}{' · ' + lieu if lieu else ''}. Can't make it? Let the group know in the chat 🙏"
        for uid in ev.get("participants", []):
            u = await db.users.find_one({"_id": uid}, {"push_token": 1, "lang": 1})
            if u and u.get("push_token"):
                await send_push_notification(u["push_token"],
                                             T(u, f"⏰ Dans 1 h : {ev.get('name', 'ta School')}", f"⏰ In 1 hour: {ev.get('name', 'your School')}"),
                                             T(u, body_fr, body_en), {"type": "join", "event_id": ev["_id"]})
                sent += 1
    return sent

async def reminder_loop():
    await asyncio.sleep(30)
    while True:
        try:
            n = await send_due_reminders()
            if n:
                logger.info(f"Rappels 1 h envoyés : {n}")
        except Exception as e:
            logger.error(f"Rappels 1 h : {e}")
        await asyncio.sleep(300)

ADMIN_EMAIL = "newschool@ab-digital1.com"
# Boîte qui reçoit les alertes « Nouvelle inscription » (l'ancienne adresse ab-digital1 n'existe plus)
NOTIF_EMAIL = os.getenv("NOTIF_EMAIL", "newschoolaide@gmail.com")

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    first_name: str
    last_name: Optional[str] = ""
    phone: Optional[str] = None
    gender: Optional[str] = None
    birth_year: Optional[int] = None

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class EventCreate(BaseModel):
    name: str
    description: str
    latitude: float
    longitude: float
    location_name: Optional[str] = ""
    address: Optional[str] = ""
    max_participants: Optional[int] = 50
    duration_hours: Optional[int] = 2
    duration_days: Optional[int] = 1
    theme: Optional[str] = None
    gender_filter: Optional[str] = "all"
    age_ranges: Optional[List[str]] = []
    desired_nationalities: Optional[List[str]] = []
    photo: Optional[str] = None
    photo_base64: Optional[str] = None
    start_time: Optional[str] = None   # School programmée (ISO 8601) ; vide = maintenant

class MessageCreate(BaseModel):
    content: str

class SubscriptionUpgrade(BaseModel):
    tier: str

class AppleAuthRequest(BaseModel):
    identity_token: str
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    user_identifier: str
class ProfileUpdate(BaseModel):
    first_name: Optional[str] = None
    bio: Optional[str] = None
    phone: Optional[str] = None
    photo: Optional[str] = None
    languages: Optional[List[str]] = []
    gender: Optional[str] = None
    birth_year: Optional[int] = None
    campus: Optional[str] = None

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def is_en(u: Optional[dict]) -> bool:
    return (u or {}).get("lang") == "en"

def T(u: Optional[dict], fr: str, en: str) -> str:
    """Texte dans la langue de l'utilisateur (français par défaut)."""
    return en if is_en(u) else fr

async def get_current_user(request: Request, credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = await db.users.find_one({"_id": user_id})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    # langue de l'app : sert aux notifications qu'on lui enverra
    lang = header_lang(request)
    if lang and user.get("lang") != lang:
        await db.users.update_one({"_id": user_id}, {"$set": {"lang": lang}})
        user["lang"] = lang
    return user

async def require_admin(current_user: dict = Depends(get_current_user)):
    """Réservé au compte administrateur."""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return current_user

@app.delete("/api/admin/cleanup-expired-events")
async def cleanup_expired_events(admin: dict = Depends(require_admin)):
    """Delete all expired events to free up disk space"""
    now = datetime.now(timezone.utc)
    
    # Find expired events
    expired_events = await db.events.find({}).to_list(1000)
    
    deleted_count = 0
    for event in expired_events:
        end_time = event.get("end_time")
        if not end_time:
            continue
        
        if isinstance(end_time, str):
            end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
        if end_time.tzinfo is None:
            end_time = end_time.replace(tzinfo=timezone.utc)
        
        if end_time < now:
            await db.events.delete_one({"_id": event["_id"]})
            deleted_count += 1
    
    return {"message": f"Deleted {deleted_count} expired events", "deleted_count": deleted_count}


@app.get("/api/debug/all-events")
async def debug_all_events(admin: dict = Depends(require_admin)):
    """List all events for debugging"""
    now = datetime.now(timezone.utc)
    events = await db.events.find({}).to_list(100)
    result = []
    for e in events:
        end_time = e.get("end_time")
        if isinstance(end_time, str):
            end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
        elif end_time and end_time.tzinfo is None:
            end_time = end_time.replace(tzinfo=timezone.utc)
        
        is_expired = end_time < now if end_time else True
        
        result.append({
            "id": e.get("_id"),
            "name": e.get("name"),
            "end_time": str(e.get("end_time")),
            "is_expired": is_expired,
            "has_location": e.get("location") is not None
        })
    return {"server_time_utc": str(now), "total_events": len(result), "events": result}

@app.get("/api/debug/nearby-test")
async def debug_nearby_test(admin: dict = Depends(require_admin)):
    """Test nearby query with Paris coordinates"""
    # Paris coordinates (where the Google event is)
    latitude = 48.858247
    longitude = 2.346296
    radius_km = 50
    
    now = datetime.now(timezone.utc)
    
    # Same query as the real endpoint
    events = await db.events.find({
        "location": {
            "$nearSphere": {
                "$geometry": {"type": "Point", "coordinates": [longitude, latitude]}, 
                "$maxDistance": radius_km * 1000
            }
        }
    }).to_list(100)
    
    result = []
    for e in events:
        end_time = e.get("end_time")
        if isinstance(end_time, str):
            end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
        elif end_time and end_time.tzinfo is None:
            end_time = end_time.replace(tzinfo=timezone.utc)
        
        is_expired = end_time < now if end_time else True
        
        result.append({
            "id": e.get("_id"),
            "name": e.get("name"),
            "end_time": str(e.get("end_time")),
            "is_expired": is_expired,
            "would_be_filtered": is_expired or not e.get("end_time")
        })
    
    return {"total_from_geo_query": len(events), "events": result}


async def send_push_notification(push_token: str, title: str, body: str, data: dict = None):
    """Send push notification via Expo"""
    try:
        message = {
            "to": push_token,
            "sound": "default",
            "title": title,
            "body": body,
        }
        if data:
            message["data"] = data
        
        async with httpx.AsyncClient() as client:
            await client.post(
                "https://exp.host/--/api/v2/push/send",
                json=message,
                headers={"Content-Type": "application/json"}
            )
    except Exception as e:
        logger.error(f"Email error: {e}")

def generate_event_id():
    return f"event_{secrets.token_hex(6)}"
def can_email(email: Optional[str]) -> bool:
    """Faux : adresses inventées par le serveur quand Apple ne donne pas l'e-mail (apple_xxx@private.appleid.com)."""
    return bool(email) and not email.lower().endswith("@private.appleid.com")

async def send_welcome_email(to_email: str, first_name: str):
    if not can_email(to_email):
        return
    """Send welcome email via Resend API"""
    # Apple ne donne pas toujours le prénom : pas de « Bienvenue Utilisateur »
    first_name = "" if (first_name or "").strip() in ("", "Utilisateur") else f" {first_name.strip()}"
    resend_api_key = os.getenv("RESEND_API_KEY")
    
    if not resend_api_key:
        logger.error("RESEND_API_KEY not configured!")
        return
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {resend_api_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "from": "New School <noreply@ab-digital1.com>",
                    "to": [to_email],
                    "subject": "Bienvenue sur New School ! 🎉",
                    "html": f"""
                    <html>
                    <body style="font-family: Arial, sans-serif; background-color: #0A0A0A; color: #FFFFFF; padding: 40px;">
                        <div style="max-width: 600px; margin: 0 auto; background-color: #1A1A1A; border-radius: 16px; padding: 40px;">
                            <h1 style="color: #D946EF;">🎉 Bienvenue{first_name} !</h1>
                            <p style="color: #CCCCCC; font-size: 16px;">Nous sommes ravis de t'accueillir dans la communauté <strong style="color: #D946EF;">New School</strong> !</p>
                            
                            <h2 style="color: #FFFFFF;">✨ Ce que tu peux faire :</h2>
                            <ul style="color: #CCCCCC; font-size: 15px; line-height: 2;">
                                <li>🗺️ <strong>Explorer</strong> les événements près de toi</li>
                                <li>🎯 <strong>Créer</strong> tes propres événements</li>
                                <li>💬 <strong>Discuter</strong> avec les participants</li>
                                <li>👥 <strong>Rencontrer</strong> de nouvelles personnes</li>
                            </ul>
                            
                            <p style="color: #888888; font-size: 14px; margin-top: 40px; border-top: 1px solid #333; padding-top: 20px;">
                                💜 L'équipe New School<br>
                                📧 newschoolaide@gmail.com
                            </p>
                        </div>
                    </body>
                    </html>
                    """
                }
            )
            if response.status_code == 200:
                logger.info(f"Welcome email sent to {to_email}")
            else:
                logger.error(f"Resend error: {response.text}")
    except Exception as e:
        logger.error(f"Email error: {e}")




async def send_admin_notification(user_email: str, first_name: str):
    """Send admin notification via Resend API"""
    resend_api_key = os.getenv("RESEND_API_KEY")
    
    if not resend_api_key:
        return
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {resend_api_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "from": "New School <noreply@ab-digital1.com>",
                    "to": [NOTIF_EMAIL],
                    "subject": f"🆕 Nouvelle inscription : {first_name}",
                    "html": f"""
                    <html>
                    <body style="font-family: Arial, sans-serif; padding: 20px;">
                        <h2>🎉 Nouvelle inscription sur New School !</h2>
                        <p><strong>Prénom :</strong> {first_name}</p>
                        <p><strong>Email :</strong> {user_email}</p>
                    </body>
                    </html>
                    """
                }
            )
            if response.status_code == 200:
                logger.info(f"Admin notification sent for {user_email}")
            else:
                logger.error(f"Admin notification error: {response.text}")
    except Exception as e:
        logger.error(f"Admin notification error: {e}")
 
# ============ REFERRAL LANDING PAGE ============

from fastapi.responses import HTMLResponse, Response, RedirectResponse
from fastapi import Request

# ============ PARTAGE D'UNE SCHOOL ============
PUBLIC_URL = os.getenv("PUBLIC_URL", "https://newschool-backend-production.up.railway.app").rstrip("/")
APP_STORE_URL = "https://apps.apple.com/us/app/new-school-app/id6760179312"
PLAY_STORE_URL = "https://play.google.com/store/apps/details?id=com.newschoolaide.app"
def iso(d):
    """Date envoyée à l'app : toujours avec le fuseau UTC, pour que le téléphone l'affiche à l'heure locale."""
    if d is None:
        return None
    if isinstance(d, str):
        return d
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.isoformat().replace("+00:00", "Z")

PARIS = ZoneInfo("Europe/Paris")
JOURS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
MOIS = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."]

def _as_utc(d):
    if isinstance(d, str):
        d = datetime.fromisoformat(d.replace("Z", "+00:00"))
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d

def _heure(d):
    return f"{d.hour}h{d.minute:02d}" if d.minute else f"{d.hour}h"

DAYS_EN = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
MONTHS_EN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def school_when(event, lang: str = "fr"):
    now = datetime.now(timezone.utc)
    start = _as_utc(event.get("start_time", now))
    end = _as_utc(event.get("end_time", start + timedelta(hours=2)))
    en = lang == "en"
    if end < now:
        return ("This School has ended" if en else "Cette School est terminée"), False
    s, e = start.astimezone(PARIS), end.astimezone(PARIS)
    if en:
        if start <= now:
            return f"Happening now · until {e.hour}:{e.minute:02d}", True
        return f"{DAYS_EN[s.weekday()]} {s.day} {MONTHS_EN[s.month - 1]} at {s.hour}:{s.minute:02d}", True
    if start <= now:
        return f"En ce moment · jusqu'à {_heure(e)}", True
    return f"{JOURS[s.weekday()].capitalize()} {s.day} {MOIS[s.month - 1]} à {_heure(s)}", True

@app.get("/s/{event_id}/image.jpg")
async def share_image(event_id: str):
    event = await db.events.find_one({"_id": event_id}, {"photo_base64": 1})
    data = (event or {}).get("photo_base64")
    if not data:
        raise HTTPException(status_code=404, detail="Pas de photo")
    raw = data.split(",", 1)[1] if data.startswith("data:") else data
    return Response(content=base64.b64decode(raw), media_type="image/jpeg", headers={"Cache-Control": "public, max-age=3600"})

@app.get("/s/{event_id}", response_class=HTMLResponse)
async def share_page(event_id: str):
    """Page web d'une School partagée : aperçu WhatsApp/Instagram, puis ouverture de l'app ou téléchargement."""
    event = await db.events.find_one({"_id": event_id}, {"photo_base64": 0})
    esc = html_lib.escape
    if not event:
        name, when, place, count, theme, active, has_photo = "School introuvable", "Ce lien n'est plus valable", "", "", "", False, False
    else:
        when, active = school_when(event)
        name = event.get("name", "School")
        place = event.get("address", "")
        n, mx = len(event.get("participants", [])), event.get("max_participants", 50)
        count = f"{n}/{mx} participants"
        theme = event.get("theme") or ""
        has_photo = bool(await db.events.count_documents({"_id": event_id, "photo_base64": {"$type": "string"}}))
    desc = " · ".join(x for x in (when, place, count) if x) + " · Rejoins-la sur New School, l'app gratuite des sorties spontanées."
    url = f"{PUBLIC_URL}/s/{event_id}"
    og_image = f'<meta property="og:image" content="{PUBLIC_URL}/s/{esc(event_id)}/image.jpg">' if has_photo else ""
    hero = f'<img class="photo" src="/s/{esc(event_id)}/image.jpg" alt="">' if has_photo else '<div class="photo empty"></div>'
    open_btn = f'<a class="btn primary" href="newschool://event/{esc(event_id)}">Ouvrir dans New School</a>' if active else ""
    page = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(name)} · New School</title>
<meta property="og:type" content="website"><meta property="og:site_name" content="New School">
<meta property="og:title" content="{esc(name)}"><meta property="og:description" content="{esc(desc)}"><meta property="og:url" content="{esc(url)}">
{og_image}<meta name="twitter:card" content="summary_large_image"><meta name="description" content="{esc(desc)}">
<meta name="apple-itunes-app" content="app-id=6760179312, app-argument=newschool://event/{esc(event_id)}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,800&family=Plus+Jakarta+Sans:wght@500;700&display=swap" rel="stylesheet">
<style>
:root{{--bg:#0C0A12;--surface:#16131F;--line:rgba(255,255,255,.1);--text:#F5F3FA;--muted:#A39DB3;--accent:#D946EF;--on:#1A0820;--live:#4ADE80}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font-family:"Plus Jakarta Sans",system-ui,sans-serif;min-height:100vh;display:flex;justify-content:center;padding:24px max(16px,env(safe-area-inset-right)) 32px max(16px,env(safe-area-inset-left))}}
main{{width:100%;max-width:420px;display:flex;flex-direction:column;gap:18px}}
.brand{{font-family:"Bricolage Grotesque",system-ui,sans-serif;font-weight:800;font-size:20px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:24px;overflow:hidden}}
.photo{{display:block;width:100%;height:220px;object-fit:cover;background:#2A1A2F}}.photo.empty{{background:linear-gradient(135deg,#3A1B44,#16131F)}}
.body{{padding:18px 18px 20px;display:flex;flex-direction:column;gap:8px}}
.tag{{align-self:flex-start;background:var(--accent);color:var(--on);border-radius:999px;padding:5px 11px;font-size:13px;font-weight:700}}
h1{{font-family:"Bricolage Grotesque",system-ui,sans-serif;font-weight:800;font-size:28px;line-height:1.1;margin:4px 0 0;text-wrap:balance}}
.when{{color:var(--live);font-weight:700;font-size:15px}}.meta{{color:var(--muted);font-size:15px}}
.btn{{display:block;text-align:center;text-decoration:none;font-weight:700;font-size:16px;border-radius:999px;padding:16px;border:1.5px solid var(--line);color:var(--text)}}
.btn.primary{{background:var(--accent);border-color:var(--accent);color:var(--on)}}
.stores{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
p.note{{color:var(--muted);font-size:13px;text-align:center;margin:0}}
</style></head><body><main>
<div class="brand">New School</div>
<div class="card">{hero}<div class="body">{f'<span class="tag">{esc(theme)}</span>' if theme else ''}<h1>{esc(name)}</h1><div class="when">{esc(when)}</div>
{f'<div class="meta">{esc(place)}</div>' if place else ''}{f'<div class="meta">{esc(count)}</div>' if count else ''}</div></div>
{open_btn}
<div class="stores"><a class="btn" href="{APP_STORE_URL}">App Store</a><a class="btn" href="{PLAY_STORE_URL}">Google Play</a></div>
<p class="note">Pas encore l'app ? Télécharge-la gratuitement, puis rouvre ce lien pour rejoindre la School.</p>
</main></body></html>"""
    return HTMLResponse(content=page)

# ---------- Campagnes mail aux inscrits (avec désinscription) ----------
import hmac, hashlib
CAMPAIGN_KEY = os.getenv("CAMPAIGN_KEY")   # clé à mettre dans Railway ; sans elle, les campagnes sont désactivées

def _unsub_token(uid: str) -> str:
    return hmac.new(SECRET_KEY.encode(), f"unsub:{uid}".encode(), hashlib.sha256).hexdigest()[:24]

def _unsub_link(uid: str) -> str:
    return f"{PUBLIC_URL}/desabonnement/{uid}/{_unsub_token(uid)}"

@app.get("/desabonnement/{uid}/{tok}", response_class=HTMLResponse)
async def unsubscribe(uid: str, tok: str):
    ok = hmac.compare_digest(tok, _unsub_token(uid))
    if ok:
        await db.users.update_one({"_id": uid}, {"$set": {"marketing_opt_out": True}})
    msg = "C'est fait : tu ne recevras plus nos mails d'actualité." if ok else "Lien invalide."
    return HTMLResponse(f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>New School</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0C0A12;color:#F5F3FA;font-family:-apple-system,system-ui,sans-serif">
<main style="max-width:420px;padding:32px 20px;text-align:center"><h1 style="font-size:28px">New School</h1><p style="color:#A39DB3;line-height:1.5">{msg}</p></main></body></html>""")

HALLOWEEN_EVENTS = [
    ("La Commune", "DJ set années 90-2000", "3 rue Pré-Gaudry, Lyon 7e", "21h", "Gratuit"),
    ("Le Lavoir Public", "Soirée Halloween", "4 impasse Flesselles, Lyon 1er", "19h", "dès 6 €"),
    ("Mama Shelter", "Murder on the Dancefloor", "13 rue Domer, Lyon 7e", "dès 19h, DJ 21h30", ""),
    ("Game In Lyon", "Soirée horreur « Hallo One Year »", "14 quai André Lassagne, Lyon 1er", "19h-23h", "29 €"),
    ("Musée Cinéma & Miniature", "Museum Horror Night", "60 rue Saint-Jean, Lyon 5e", "19h30-23h", "29,90 €"),
]

def halloween_html(first_name: str, uid: str) -> str:
    esc = html_lib.escape
    hello = f"Salut {esc(first_name)} 👋" if first_name else "Salut 👋"
    return f"""<!doctype html><html><body style="margin:0;background:#0C0A12;font-family:-apple-system,Segoe UI,Arial,sans-serif">
<div style="max-width:560px;margin:0 auto;padding:28px 22px;color:#F5F3FA">
<div style="font-size:13px;letter-spacing:1px;color:#FDBA74;font-weight:700">NEW SCHOOL · HALLOWEEN</div>
<h1 style="font-size:28px;line-height:1.15;margin:12px 0 14px">🎃 Halloween, c'est demain.<br>Tu as un plan ?</h1>
<p style="color:#D6D2E0;font-size:16px;line-height:1.55;margin:0 0 12px">{hello}</p>
<p style="color:#D6D2E0;font-size:16px;line-height:1.55;margin:0 0 20px">Pas envie de passer la soirée seul, ou personne de dispo pour sortir ? Sur New School, des gens autour de toi cherchent exactement la même chose.</p>
<div style="background:#16131F;border:1px solid #FB923C;border-radius:18px;padding:18px;margin:0 0 14px">
<div style="font-size:13px;color:#FDBA74;font-weight:700">DÉJÀ SUR L'APP</div>
<div style="font-weight:700;font-size:18px;margin-top:6px">🎃 Halloween à La Commune</div>
<div style="color:#A39DB3;font-size:14px;margin-top:4px">Samedi 31 · 21h · Lyon 7e · entrée gratuite</div>
<div style="color:#D6D2E0;font-size:15px;line-height:1.5;margin-top:8px">Rejoins-la en un clic, on y va à plusieurs.</div>
</div>
<div style="background:#16131F;border:1px solid #D946EF;border-radius:18px;padding:18px;margin:0 0 24px">
<div style="font-weight:700;font-size:17px">Ou crée ta propre School</div>
<div style="color:#D6D2E0;font-size:15px;line-height:1.5;margin-top:6px">Une soirée, un bar, une sortie déguisée… Propose-la en 30 secondes : les gens autour de toi la voient sur la carte et peuvent te rejoindre. C'est le moyen le plus simple de rencontrer du monde.</div>
</div>
<div style="text-align:center;margin:26px 0"><a href="{PUBLIC_URL}/app" style="display:inline-block;background:#D946EF;color:#1A0820;font-weight:800;font-size:16px;text-decoration:none;padding:15px 28px;border-radius:999px">Ouvrir New School</a></div>
<p style="color:#8E889E;font-size:13px;line-height:1.5">Rappel : New School est 100 % gratuite, et tu peux choisir ton campus pour voir les sorties des étudiants de ton école.</p>
<p style="color:#8E889E;font-size:12px;line-height:1.5;margin-top:26px;border-top:1px solid #2A2535;padding-top:14px">Tu reçois ce mail car tu as un compte New School. Une question : réponds simplement à ce mail.<br>
<a href="{_unsub_link(uid)}" style="color:#8E889E">Ne plus recevoir nos mails d'actualité</a></p>
</div></body></html>"""

async def _send_halloween(users):
    sent, failed = 0, 0
    for u in users:
        try:
            resend.Emails.send({
                "from": "New School <noreply@ab-digital1.com>",
                "reply_to": "newschoolaide@gmail.com",
                "to": u["email"],
                "subject": "🎃 Halloween demain : tu as un plan ?",
                "html": halloween_html(u.get("first_name") or "", u["_id"]),
                "headers": {"List-Unsubscribe": f"<{_unsub_link(u['_id'])}>"},
            })
            await db.users.update_one({"_id": u["_id"]}, {"$set": {"campaign_halloween_2026": datetime.utcnow()}})
            sent += 1
        except Exception as e:
            failed += 1
            logging.error(f"Campagne Halloween : échec pour {u.get('_id')} : {e}")
        await asyncio.sleep(0.6)   # limite d'envoi Resend
    logging.info(f"Campagne Halloween terminée : {sent} envoyés, {failed} échecs")

@app.post("/api/admin/campagne/halloween")
async def campaign_halloween(key: str, test: Optional[str] = None, envoyer: bool = False, apple: bool = False):
    """Sans « envoyer » : compte seulement. Avec « test » : un seul mail à cette adresse. Avec « envoyer=true » : tous les inscrits."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    if test:
        resend.Emails.send({"from": "New School <noreply@ab-digital1.com>", "reply_to": "newschoolaide@gmail.com", "to": test,
                            "subject": "[TEST] 🎃 Halloween demain : tu as un plan ?", "html": halloween_html("Ambroise", "test")})
        return {"test": test, "envoye": True}
    query = {"email": {"$exists": True, "$nin": [None, ""]}, "marketing_opt_out": {"$ne": True}, "campaign_halloween_2026": {"$exists": False}}
    users = await db.users.find(query, {"email": 1, "first_name": 1}).to_list(5000)
    users = [u for u in users if can_email(u["email"])]   # jamais les adresses inventées
    relais = [u for u in users if u["email"].lower().endswith("@privaterelay.appleid.com")]
    # apple=true : on écrit aussi aux vrais relais Apple (domaine déclaré chez Apple)
    cibles = users if apple else [u for u in users if u not in relais]
    if not envoyer:
        return {"destinataires": len(cibles), "relais_apple_ignores": 0 if apple else len(relais)}
    asyncio.create_task(_send_halloween(cibles))
    return {"envoi_lance": len(cibles), "duree_estimee_secondes": int(len(cibles) * 0.6)}

@app.post("/api/admin/campagne/notif-halloween")
async def campaign_push_halloween(key: str, test: Optional[str] = None, envoyer: bool = False):
    """Notification Halloween. Sans « envoyer » : compte. Avec « test=e-mail du compte » : un seul téléphone. « envoyer=true » : tout le monde."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    # la School Halloween ouverte (celle de La Commune), pour l'ouvrir au toucher
    school = await db.events.find_one({"name": {"$regex": "halloween", "$options": "i"}, "end_time": {"$gt": datetime.utcnow()}}, {"_id": 1, "name": 1}, sort=[("created_at", -1)])
    data = {"type": "join", "event_id": school["_id"]} if school else None
    title = "🎃 Halloween, c'est demain !"
    body = "Envie de rencontrer du monde ? Des Schools sont ouvertes près de toi, viens voir 👀"
    base = {"push_token": {"$exists": True, "$nin": [None, ""]}}
    if test:
        u = await db.users.find_one({**base, "email": test})
        if not u:
            return {"test": test, "envoye": False, "raison": "pas de compte avec ce mail, ou notifications désactivées"}
        await send_push_notification(u["push_token"], title, body, data)
        return {"test": test, "envoye": True, "school": school["name"] if school else None}
    users = await db.users.find({**base, "notif_halloween_2026": {"$exists": False}}, {"push_token": 1}).to_list(5000)
    if not envoyer:
        return {"telephones": len(users), "school": school["name"] if school else None}
    async def go():
        for u in users:
            await send_push_notification(u["push_token"], title, body, data)
            await db.users.update_one({"_id": u["_id"]}, {"$set": {"notif_halloween_2026": datetime.utcnow()}})
            await asyncio.sleep(0.1)
        logging.info(f"Notification Halloween envoyée à {len(users)} téléphones")
    asyncio.create_task(go())
    return {"envoi_lance": len(users), "school": school["name"] if school else None}

def welcome_push_text(first_name=None, lang: str = "fr"):
    prenom = (first_name or "").strip()
    has_name = prenom and prenom.lower() not in NO_NAME
    if lang == "en":
        return (f"Welcome {prenom} 👋" if has_name else "Welcome to New School 👋",
                "I'm Ambroise, the founder. Join a School near you or start your own: that's how you meet people 🙌")
    salut = f"Bienvenue {prenom} 👋" if has_name else "Bienvenue sur New School 👋"
    return salut, "Moi c'est Ambroise, le fondateur. Rejoins une School près de toi ou lance la tienne : c'est comme ça qu'on rencontre du monde 🙌"

@app.post("/api/admin/campagne/bienvenue-push")
async def campaign_welcome_push(key: str, depuis: str = "2026-10-28", test: Optional[str] = None, envoyer: bool = False):
    """Notif de bienvenue aux inscrits récents sans e-mail utilisable (comptes Apple). Sans « envoyer » : liste."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    base = {"push_token": {"$exists": True, "$nin": [None, ""]}}
    if test:
        u = await db.users.find_one({**base, "email": test})
        if not u:
            return {"test": test, "envoye": False, "raison": "pas de compte avec ce mail, ou notifications désactivées"}
        await send_push_notification(u["push_token"], *welcome_push_text(u.get("first_name")))
        return {"test": test, "envoye": True}
    d = datetime.fromisoformat(depuis)
    recents = await db.users.find({"created_at": {"$gte": d}}, {"email": 1, "first_name": 1, "push_token": 1, "welcome_push_at": 1, "created_at": 1}).to_list(1000)
    cibles = [u for u in recents if not can_email(u.get("email")) and u.get("push_token") and not u.get("welcome_push_at")]
    if not envoyer:
        return {"inscrits_depuis": len(recents),
                "sans_email_avec_notifs": [{"prenom": u.get("first_name"), "inscrit": iso(u.get("created_at"))} for u in cibles],
                "sans_email_sans_notifs": sum(1 for u in recents if not can_email(u.get("email")) and not u.get("push_token"))}
    for u in cibles:
        await send_push_notification(u["push_token"], *welcome_push_text(u.get("first_name")))
        await db.users.update_one({"_id": u["_id"]}, {"$set": {"welcome_push_at": datetime.utcnow()}})
        await asyncio.sleep(0.1)
    return {"envoye": len(cibles)}

NO_NAME = {"", "utilisateur", "user", "none", "null"}

def has_no_name(u: dict) -> bool:
    return (u.get("first_name") or "").strip().lower() in NO_NAME

PRENOM_PUSH = ("👋 Comment tu t'appelles ?",
               "Ajoute ton prénom dans Profil → Modifier : pour l'instant les autres te voient comme « Utilisateur » 😅")

@app.post("/api/admin/campagne/prenom-push")
async def campaign_name_push(key: str, test: Optional[str] = None, envoyer: bool = False):
    """Notif « Ajoute ton prénom » UNIQUEMENT aux comptes sans prénom (ou « Utilisateur »). Sans « envoyer » : liste."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    if test:
        u = await db.users.find_one({"email": test, "push_token": {"$exists": True, "$nin": [None, ""]}})
        if not u:
            return {"test": test, "envoye": False, "raison": "pas de compte avec ce mail, ou notifications désactivées"}
        await send_push_notification(u["push_token"], *PRENOM_PUSH, {"type": "profile"})
        return {"test": test, "envoye": True}
    users = await db.users.find({"is_banned": {"$ne": True}},
                                {"first_name": 1, "push_token": 1, "prenom_push_at": 1, "created_at": 1}).to_list(5000)
    sans_prenom = [u for u in users if has_no_name(u)]
    cibles = [u for u in sans_prenom if u.get("push_token") and not u.get("prenom_push_at")]
    if not envoyer:
        return {"comptes_total": len(users),
                "sans_prenom": len(sans_prenom),
                "a_notifier": [{"prenom_actuel": u.get("first_name") or "(vide)", "inscrit": iso(u.get("created_at")) if u.get("created_at") else None} for u in cibles],
                "sans_prenom_sans_notifs": sum(1 for u in sans_prenom if not u.get("push_token")),
                "deja_notifies": sum(1 for u in sans_prenom if u.get("prenom_push_at"))}
    n = 0
    for u in cibles:
        await send_push_notification(u["push_token"], *PRENOM_PUSH, {"type": "profile"})
        await db.users.update_one({"_id": u["_id"]}, {"$set": {"prenom_push_at": datetime.utcnow()}})
        n += 1
        await asyncio.sleep(0.1)
    return {"envoye": n}

def weekend_push_text(u):
    prenom = (u.get("first_name") or "").strip()
    has = prenom and not has_no_name(u)
    if is_en(u):
        return ("The weekend is here 🎉",
                f"{prenom + ', n' if has else 'N'}obody around this weekend? Start a School: drinks, a movie, the Christmas market… people nearby will join you.")
    return ("Le week-end arrive 🎉",
            f"{prenom + ', p' if has else 'P'}ersonne de dispo ce week-end ? Lance une School : un verre, un ciné, le marché de Noël… les gens du coin te rejoignent.")

@app.post("/api/admin/campagne/weekend-push")
async def campaign_weekend_push(key: str, test: Optional[str] = None, envoyer: bool = False):
    """Notif « Le week-end arrive » à tous les comptes avec notifs, sauf ceux déjà inscrits à une School dans les 3 jours.
    Une seule fois par semaine (marqueur weekend_push_wk). Sans « envoyer » : aperçu des chiffres."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    if test:
        u = await db.users.find_one({"email": test, "push_token": {"$exists": True, "$nin": [None, ""]}})
        if not u:
            return {"test": test, "envoye": False, "raison": "pas de compte avec ce mail, ou notifications désactivées"}
        t, b = weekend_push_text(u)
        await send_push_notification(u["push_token"], t, b, {"type": "create"})
        return {"test": test, "envoye": True, "titre": t, "texte": b}
    now = datetime.utcnow()
    wk = now.strftime("%G-W%V")
    busy = set()
    async for e in db.events.find({"start_time": {"$gte": now - timedelta(hours=3), "$lte": now + timedelta(days=3)}}, {"participants": 1}):
        busy.update(e.get("participants", []))
    users = await db.users.find({"is_banned": {"$ne": True}, "push_token": {"$exists": True, "$nin": [None, ""]}},
                                {"first_name": 1, "push_token": 1, "lang": 1, "weekend_push_wk": 1}).to_list(5000)
    cibles = [u for u in users if u["_id"] not in busy and u.get("weekend_push_wk") != wk]
    if not envoyer:
        return {"avec_notifs": len(users), "deja_dans_une_school": sum(1 for u in users if u["_id"] in busy),
                "deja_envoye_cette_semaine": sum(1 for u in users if u.get("weekend_push_wk") == wk),
                "a_notifier": len(cibles), "dont_anglais": sum(1 for u in cibles if is_en(u)),
                "exemple_fr": weekend_push_text({"first_name": "Léa"}), "exemple_en": weekend_push_text({"first_name": "Sam", "lang": "en"})}
    n = 0
    for u in cibles:
        await send_push_notification(u["push_token"], *weekend_push_text(u), {"type": "create"})
        await db.users.update_one({"_id": u["_id"]}, {"$set": {"weekend_push_wk": wk}})
        n += 1
        await asyncio.sleep(0.1)
    return {"envoye": n}

@app.get("/api/admin/liens")
async def link_stats(key: str):
    """Clics sur le lien de téléchargement, par source (qr, bio…) et par téléphone."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    rows = await db.link_stats.find({}).to_list(5000)
    total = {}
    for r in rows:
        t = total.setdefault(r["src"], {"iphone": 0, "android": 0, "ordi": 0, "total": 0})
        t[r["plat"]] += r["n"]; t["total"] += r["n"]
    return {"par_source": total, "par_jour": sorted([{"jour": r["day"], "source": r["src"], "tel": r["plat"], "clics": r["n"]} for r in rows], key=lambda x: x["jour"], reverse=True)[:60]}

@app.get("/api/admin/funnel")
async def funnel_stats(key: str, weeks: int = 8):
    """Entonnoir d'activation, lecture seule : inscrits → notifs/position → rejoint/créé une School.
    Même clé que les campagnes (CAMPAIGN_KEY). Aucune donnée personnelle, seulement des comptes."""
    if not CAMPAIGN_KEY or not hmac.compare_digest(key, CAMPAIGN_KEY):
        raise HTTPException(status_code=403, detail="Clé invalide")
    weeks = max(1, min(weeks, 26))
    now = datetime.utcnow()
    users = await db.users.find({}, {"created_at": 1, "push_token": 1, "last_location": 1,
                                     "gender": 1, "birth_year": 1}).to_list(20000)
    events = await db.events.find({}, {"creator_id": 1, "participants": 1, "created_at": 1}).to_list(20000)

    joined_at, created_at = {}, {}   # 1re participation à la School d'un autre / 1re création
    for e in events:
        t = e.get("created_at") or now
        c = e.get("creator_id")
        if c is not None:
            created_at[c] = min(created_at.get(c, t), t)
        for uid in e.get("participants", []):
            if uid != c:
                joined_at[uid] = min(joined_at.get(uid, t), t)

    def pct(n, d):
        return round(100 * n / d, 1) if d else 0.0

    def summary(us):
        ids = [u["_id"] for u in us]
        n = len(ids)
        joined = sum(1 for i in ids if i in joined_at)
        created = sum(1 for i in ids if i in created_at)
        active = sum(1 for i in ids if i in joined_at or i in created_at)
        return {
            "inscrits": n,
            "notifs_activees_pct": pct(sum(1 for u in us if u.get("push_token")), n),
            "position_partagee_pct": pct(sum(1 for u in us if u.get("last_location")), n),
            "profil_complet_pct": pct(sum(1 for u in us if u.get("gender") and u.get("birth_year")), n),
            "a_rejoint_une_school_pct": pct(joined, n),
            "a_cree_une_school_pct": pct(created, n),
            "actifs_pct": pct(active, n),
            "jamais_actifs": n - active,
        }

    par_semaine = []
    for w in range(weeks):
        start = now - timedelta(days=7 * (w + 1))
        end = now - timedelta(days=7 * w)
        cohort = [u for u in users if u.get("created_at") and start <= u["created_at"] < end]
        week_events = [e for e in events if e.get("created_at") and start <= e["created_at"] < end]
        avec_invites = [e for e in week_events if len([p for p in e.get("participants", []) if p != e.get("creator_id")]) > 0]
        ligne = {"semaine_du": start.strftime("%Y-%m-%d"), **summary(cohort),
                 "schools_creees": len(week_events),
                 "schools_avec_au_moins_1_participant_pct": pct(len(avec_invites), len(week_events)),
                 "participants_moyens_par_school": round(sum(len(e.get("participants", [])) for e in week_events) / len(week_events), 1) if week_events else 0}
        # Activation à 7 jours : la cohorte a-t-elle rejoint ou créé une School dans sa 1re semaine ?
        act7 = sum(1 for u in cohort if any(d.get(u["_id"]) and d[u["_id"]] - u["created_at"] <= timedelta(days=7)
                                           for d in (joined_at, created_at)))
        ligne["actifs_sous_7_jours_pct"] = pct(act7, len(cohort))
        par_semaine.append(ligne)

    return {
        "genere_le": now.isoformat() + "Z",
        "global": {**summary(users), "schools_total": len(events)},
        "par_semaine": par_semaine,
        "lecture": "a_rejoint = participant d'une School créée par quelqu'un d'autre ; actifs = a rejoint OU créé.",
    }

SUPPORT_TEXT = {
    "fr": {
        "title": "New School · Aide et contact",
        "h1": "Aide et contact",
        "intro": "Une question, un bug, un comportement à signaler ? Écris-nous, on répond en général dans la journée.",
        "mail": "Écrire à l'équipe",
        "faq": [
            ("Comment créer une School ?", "Appuie sur le bouton « + » en bas de l'écran, choisis un nom, un lieu et une heure, puis publie. Les gens autour de toi sont prévenus."),
            ("Comment rejoindre une School ?", "Ouvre une School sur la carte ou dans Explorer, puis appuie sur « Rejoindre ». Le chat de groupe s'ouvre pour vous organiser."),
            ("L'app est-elle payante ?", "Non, New School est 100 % gratuite, sans abonnement ni limite."),
            ("Comment signaler quelqu'un ?", "Écris-nous à newschoolaide@gmail.com avec le prénom de la personne et la School concernée. On traite chaque signalement."),
            ("Comment supprimer mon compte ?", "Dans l'app : Profil → Confidentialité → Supprimer mon compte. Toutes tes données sont effacées définitivement."),
        ],
        "foot": "New School · AB DIGITAL, Écully (France)",
    },
    "en": {
        "title": "New School · Help & contact",
        "h1": "Help & contact",
        "intro": "A question, a bug, someone to report? Write to us, we usually reply within a day.",
        "mail": "Email the team",
        "faq": [
            ("How do I create a School?", "Tap the \"+\" button at the bottom of the screen, pick a name, a place and a time, then publish. People nearby get notified."),
            ("How do I join a School?", "Open a School on the map or in Explore, then tap \"Join\". A group chat opens so you can get organised."),
            ("Is the app free?", "Yes, New School is 100% free, no subscription, no limits."),
            ("How do I report someone?", "Email us at newschoolaide@gmail.com with the person's first name and the School. We review every report."),
            ("How do I delete my account?", "In the app: Profile → Privacy → Delete my account. All your data is permanently deleted."),
        ],
        "foot": "New School · AB DIGITAL, Écully (France)",
    },
}

@app.get("/support", response_class=HTMLResponse)
@app.get("/aide", response_class=HTMLResponse)
async def support_page(request: Request):
    """Page d'assistance publique (URL d'assistance App Store / Google Play). ?lang=en pour l'anglais."""
    q = (request.query_params.get("lang") or "").lower()[:2]
    lang = q if q in ("fr", "en") else ("fr" if request.url.path == "/aide" else (header_lang(request) or "en"))
    t = SUPPORT_TEXT[lang]
    esc = lambda x: x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    faq = "".join(f"<details><summary>{esc(qq)}</summary><p>{esc(a)}</p></details>" for qq, a in t["faq"])
    other = '<a class="l" href="/support?lang=fr">Français</a>' if lang == "en" else '<a class="l" href="/support?lang=en">English</a>'
    page = f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(t["title"])}</title><style>body{{margin:0;background:#0C0A12;color:#F5F3FA;font-family:-apple-system,system-ui,sans-serif}}
main{{max-width:640px;margin:0 auto;padding:40px 20px}}h1{{font-size:32px;margin:0 0 12px}}p{{color:#A39DB3;line-height:1.55}}
a.b{{display:inline-block;padding:14px 22px;border-radius:999px;background:#D946EF;color:#1A0820;font-weight:700;text-decoration:none;margin:8px 0 28px}}
details{{border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:14px 16px;margin:10px 0;background:#16131F}}summary{{cursor:pointer;font-weight:700}}
details p{{margin:10px 0 0}}a.l{{color:#E879F9}}footer{{margin-top:32px;color:#6E6880;font-size:13px}}</style></head><body><main>
<h1>{esc(t["h1"])}</h1><p>{esc(t["intro"])}</p><a class="b" href="mailto:newschoolaide@gmail.com">{esc(t["mail"])} · newschoolaide@gmail.com</a>
{faq}<footer>{esc(t["foot"])} · {other}</footer></main></body></html>"""
    return HTMLResponse(content=page)

@app.get("/app", response_class=HTMLResponse)
@app.get("/telecharger", response_class=HTMLResponse)
async def download_link(request: Request):
    """Lien unique pour la bio TikTok/Instagram : iPhone -> App Store, Android -> Google Play, ordinateur -> page avec les deux."""
    ua = (request.headers.get("user-agent") or "").lower()
    # compteur : d'où viennent les clics (?src=qr, bio, tiktok…) et sur quel téléphone
    src = re.sub(r"[^a-z0-9_-]", "", (request.query_params.get("src") or "bio").lower())[:30] or "bio"
    plat = "android" if "android" in ua else "iphone" if any(k in ua for k in ("iphone", "ipad", "ipod")) else "ordi"
    try:
        await db.link_stats.update_one({"_id": f"{src}|{plat}|{datetime.utcnow():%Y-%m-%d}"},
                                       {"$inc": {"n": 1}, "$set": {"src": src, "plat": plat, "day": f"{datetime.utcnow():%Y-%m-%d}"}}, upsert=True)
    except Exception:
        pass
    if "android" in ua:
        return RedirectResponse(PLAY_STORE_URL, status_code=302)
    if any(k in ua for k in ("iphone", "ipad", "ipod")):
        return RedirectResponse(APP_STORE_URL, status_code=302)
    page = f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>New School · Télécharger l'app</title><meta property="og:title" content="New School · Sors. Rencontre du monde. En vrai.">
<meta property="og:description" content="Des sorties spontanées autour de toi. 100 % gratuit, sur iPhone et Android.">
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0C0A12;color:#F5F3FA;font-family:-apple-system,system-ui,sans-serif}}
main{{max-width:420px;padding:32px 20px;text-align:center}}h1{{font-size:34px;margin:0 0 10px}}p{{color:#A39DB3;margin:0 0 28px;line-height:1.5}}
a{{display:block;padding:16px;border-radius:999px;margin:10px 0;font-weight:700;text-decoration:none;border:1.5px solid rgba(255,255,255,.22);color:#F5F3FA}}
a.p{{background:#D946EF;border-color:#D946EF;color:#1A0820}}</style></head><body><main>
<h1>New School</h1><p>Sors de chez toi. Rencontre du monde. En vrai.<br>100 % gratuit.</p>
<a class="p" href="{APP_STORE_URL}">Télécharger sur l'App Store</a><a href="{PLAY_STORE_URL}">Télécharger sur Google Play</a>
</main></body></html>"""
    return HTMLResponse(content=page)

@app.get("/api/admin/storage")
async def admin_storage(admin: dict = Depends(require_admin)):
    """Place occupée par la base de données, pour surveiller la limite de l'hébergeur."""
    stats = await db.command("dbStats")
    return {k: stats.get(k) for k in ("collections", "objects", "dataSize", "storageSize", "indexSize")}

@app.get("/invite/{referral_code}", response_class=HTMLResponse)
async def referral_landing_page(referral_code: str):
    """Serve the referral landing page"""
    referrer = await db.users.find_one({"referral_code": referral_code})
    referrer_name = referrer.get("first_name", "Un ami") if referrer else "Un ami"
    
    html_content = f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Rejoins New School !</title>
        <style>
            * {{ margin: 0; padding: 0; box-sizing: border-box; }}
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }}
            .container {{ background: rgba(255,255,255,0.05); backdrop-filter: blur(10px); border-radius: 24px; padding: 40px; max-width: 400px; width: 100%; text-align: center; border: 1px solid rgba(255,255,255,0.1); }}
            h1 {{ color: #D946EF; font-size: 28px; margin-bottom: 10px; }}
            .subtitle {{ color: #fff; font-size: 18px; margin-bottom: 30px; opacity: 0.9; }}
            .gift {{ font-size: 60px; margin-bottom: 20px; }}
            input {{ width: 100%; padding: 16px; border-radius: 12px; border: 2px solid rgba(217, 70, 239, 0.3); background: rgba(255,255,255,0.1); color: #fff; font-size: 16px; outline: none; margin-bottom: 20px; }}
            input:focus {{ border-color: #D946EF; }}
            input::placeholder {{ color: rgba(255,255,255,0.5); }}
            button {{ width: 100%; padding: 16px; border-radius: 12px; border: none; background: linear-gradient(135deg, #D946EF, #8B5CF6); color: #fff; font-size: 18px; font-weight: bold; cursor: pointer; }}
            button:disabled {{ opacity: 0.5; }}
            .success {{ color: #4ade80; margin-top: 20px; display: none; }}
            .error {{ color: #f87171; margin-top: 10px; font-size: 14px; display: none; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="gift">🎁</div>
            <h1>{referrer_name} t'invite !</h1>
            <p class="subtitle">Rejoins New School et decouvre des evenements pres de chez toi</p>
            <input type="email" id="email" placeholder="Ton adresse email" required>
            <p class="error" id="error"></p>
            <button onclick="submitEmail()" id="submitBtn">Telecharger l'app</button>
            <p class="success" id="success">Parrainage active ! Redirection...</p>
        </div>
        <script>
            async function submitEmail() {{
                const email = document.getElementById('email').value.trim().toLowerCase();
                const btn = document.getElementById('submitBtn');
                const error = document.getElementById('error');
                const success = document.getElementById('success');
                error.style.display = 'none';
                if (!email || !email.includes('@')) {{ error.textContent = 'Entre une adresse email valide'; error.style.display = 'block'; return; }}
                btn.disabled = true; btn.textContent = 'Chargement...';
                try {{
                    const response = await fetch('/api/referral/register-pending', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify({{ email: email, referral_code: '{referral_code}' }}) }});
                    if (response.ok) {{ success.style.display = 'block'; setTimeout(() => {{ window.location.href = 'https://apps.apple.com/us/app/new-school-app/id6760179312'; }}, 1500); }}
                    else {{ const data = await response.json(); error.textContent = data.detail || 'Erreur'; error.style.display = 'block'; btn.disabled = false; btn.textContent = 'Telecharger l\\'app'; }}
                }} catch (e) {{ error.textContent = 'Erreur de connexion'; error.style.display = 'block'; btn.disabled = false; btn.textContent = 'Telecharger l\\'app'; }}
            }}
            document.getElementById('email').addEventListener('keypress', (e) => {{ if (e.key === 'Enter') submitEmail(); }});
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

@app.post("/api/referral/register-pending")
async def register_pending_referral(data: dict):
    email = data.get("email", "").lower().strip()
    referral_code = data.get("referral_code", "")
    if not email or not referral_code:
        raise HTTPException(status_code=400, detail="Email et code requis")
    referrer = await db.users.find_one({"referral_code": referral_code})
    if not referrer:
        raise HTTPException(status_code=400, detail="Code de parrainage invalide")
    existing_user = await db.users.find_one({"email": email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email deja inscrit")
    await db.pending_referrals.update_one(
        {"email": email},
        {"$set": {"email": email, "referral_code": referral_code, "referrer_id": referrer["_id"], "created_at": datetime.utcnow()}},
        upsert=True
    )
    return {"message": "Parrainage enregistre", "success": True}

# ============ END REFERRAL LANDING PAGE ============



@app.post("/api/auth/register")
async def register(user: UserCreate):
    existing = await db.users.find_one({"email": user.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    user_id = f"user_{secrets.token_hex(8)}"
    role = "admin" if user.email == ADMIN_EMAIL else "user"
    user_doc = {
        "_id": user_id,
        "email": user.email,
        "password_hash": get_password_hash(user.password),
        "first_name": user.first_name,
        "last_name": user.last_name,
        "phone": (user.phone or "").strip() or None,
        "gender": user.gender,
        "birth_year": user.birth_year,
        "role": role,
        "subscription_tier": "free",
        "create_credit": 1,
        "join_credit": 3,
        "is_banned": False,
        "created_at": datetime.utcnow()
    }
    await db.users.insert_one(user_doc)
    # Check for pending referral
    pending = await db.pending_referrals.find_one({"email": user.email.lower()})
    if pending:
        referrer_id = pending.get("referrer_id")
        if referrer_id:
            await db.users.update_one({"_id": user_id}, {"$set": {"referred_by": referrer_id}})
            await db.users.update_one({"_id": referrer_id}, {"$inc": {"referral_count": 1}})
            referrer = await db.users.find_one({"_id": referrer_id})
            if referrer and referrer.get("referral_count", 0) >= 5:
                await db.users.update_one({"_id": referrer_id}, {"$set": {"subscription_tier": "standard", "subscription_expires": datetime.utcnow() + timedelta(days=180)}})
            await db.pending_referrals.delete_one({"email": user.email.lower()})
    await send_welcome_email(user.email, user.first_name)
    await send_admin_notification(user.email, user.first_name)
    token = create_access_token({"sub": user_id})
    return {
        "access_token": token,
        "token": token,
        "token_type": "bearer",
        "user": {
            "user_id": user_id,
            "id": user_id,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "role": role,
            "subscription_tier": "free"
        }
    }

@app.post("/api/auth/login")
async def login(user: UserLogin):
    db_user = await db.users.find_one({"email": user.email})
    if not db_user or not verify_password(user.password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if db_user.get("is_banned"):
        raise HTTPException(status_code=403, detail="Account banned")
    token = create_access_token({"sub": db_user["_id"]})
    return {
        "access_token": token,
        "token": token,
        "token_type": "bearer",
        "user": {
            "user_id": db_user["_id"],
            "id": db_user["_id"],
            "email": db_user["email"],
            "first_name": db_user.get("first_name", ""),
            "last_name": db_user.get("last_name", ""),
            "role": db_user.get("role", "user"),
            "subscription_tier": db_user.get("subscription_tier", "free")
        }
    }
@app.post("/api/auth/forgot-password")
async def forgot_password(data: dict):
    """Request password reset - sends 6-digit code via Resend"""
    email = data.get("email")
    print(f"=== FORGOT PASSWORD FOR: {email} ===")
    
    if not email:
        raise HTTPException(status_code=400, detail="Email required")
    
    user = await db.users.find_one({"email": email})
    if not user:
        print(f"USER NOT FOUND: {email}")
        return {"message": "Si cet email existe, un code a été envoyé"}
    
    print(f"USER FOUND: {user['_id']}")
    
    # Generate 6-digit code
    reset_code = ''.join([str(random.randint(0, 9)) for _ in range(6)])
    expires = datetime.utcnow() + timedelta(minutes=15)
    
    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"reset_token": reset_code, "reset_token_expires": expires}}
    )
    print(f"CODE GENERATED: {reset_code}")
    
    # Send email via Resend
    resend_api_key = os.getenv("RESEND_API_KEY")
    print(f"API KEY EXISTS: {bool(resend_api_key)}")
    print(f"API KEY VALUE: {resend_api_key[:10] if resend_api_key else 'NONE'}...")
    
    if resend_api_key:
        try:
            async with httpx.AsyncClient() as client:
                print("SENDING EMAIL...")
                response = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {resend_api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "from": "New School <noreply@ab-digital1.com>",
                        "to": [email],
                        "subject": "Code de reinitialisation New School",
                        "html": f"""
                        <div style="font-family: Arial; max-width: 500px; margin: 0 auto; background: #1A1A1A; padding: 40px; border-radius: 16px;">
                            <h2 style="color: #D946EF;">Reinitialisation de mot de passe</h2>
                            <p style="color: #CCC;">Ton code :</p>
                            <div style="background: #2A2A2A; padding: 20px; border-radius: 10px; text-align: center;">
                                <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #D946EF;">{reset_code}</span>
                            </div>
                            <p style="color: #888;">Ce code expire dans 15 minutes.</p>
                        </div>
                        """
                    }
                )
                print(f"RESEND STATUS: {response.status_code}")
                print(f"RESEND RESPONSE: {response.text}")
        except Exception as e:
            print(f"RESEND ERROR: {e}")
    else:
        print("NO API KEY - EMAIL NOT SENT")
    
    return {"message": "Si cet email existe, un code a été envoyé"}


@app.post("/api/auth/reset-password")
async def reset_password(data: dict):
    """Reset password with 6-digit code"""
    email = data.get("email", "").lower().strip()
    code = data.get("code")
    new_password = data.get("new_password")
    
    if not all([email, code, new_password]):
        raise HTTPException(status_code=400, detail="Email, code and new_password required")
    
    user = await db.users.find_one({"email": email})
    if not user:
        raise HTTPException(status_code=400, detail="Invalid email or code")
    
    # Verify code
    if user.get("reset_token") != code:
        raise HTTPException(status_code=400, detail="Invalid code")
    
    # Check expiry
    expires = user.get("reset_token_expires")
    if not expires or expires < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Code expired")
    
    # Update password
    hashed = get_password_hash(new_password)
    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"password_hash": hashed}, "$unset": {"reset_token": "", "reset_token_expires": ""}}
    )
    
    return {"message": "Password reset successfully"}


APPLE_ISSUER = "https://appleid.apple.com"
APPLE_AUDIENCES = [a.strip() for a in os.getenv("APPLE_BUNDLE_IDS", "com.newschoolaide.app").split(",") if a.strip()]
_apple_keys = {"keys": [], "at": 0.0}

async def _apple_jwks(force: bool = False):
    import time
    if force or not _apple_keys["keys"] or time.time() - _apple_keys["at"] > 6 * 3600:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(f"{APPLE_ISSUER}/auth/keys")
            r.raise_for_status()
            _apple_keys["keys"] = r.json().get("keys", [])
            _apple_keys["at"] = time.time()
    return _apple_keys["keys"]

async def verify_apple_token(identity_token: str) -> dict:
    """Vérifie la signature du jeton Apple et renvoie ses infos (sub, email…). Lève 401 si invalide."""
    try:
        kid = jwt.get_unverified_header(identity_token).get("kid")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid Apple token")
    keys = await _apple_jwks()
    key = next((k for k in keys if k.get("kid") == kid), None)
    if key is None:  # Apple a peut-être changé de clé
        keys = await _apple_jwks(force=True)
        key = next((k for k in keys if k.get("kid") == kid), None)
    if key is None:
        raise HTTPException(status_code=401, detail="Invalid Apple token")
    last = None
    for aud in APPLE_AUDIENCES:
        try:
            return jwt.decode(identity_token, key, algorithms=["RS256"], audience=aud, issuer=APPLE_ISSUER)
        except JWTError as e:
            last = e
    logging.warning(f"Apple token refusé : {last}")
    raise HTTPException(status_code=401, detail="Invalid Apple token")


@app.post("/api/auth/apple")
async def apple_auth(data: AppleAuthRequest):
    """Authenticate with Apple Sign In"""
    # On ne fait confiance qu'au jeton signé par Apple (avant : n'importe qui pouvait envoyer un identifiant ou un e-mail)
    claims = await verify_apple_token(data.identity_token)
    data.user_identifier = claims["sub"]
    token_email = (claims.get("email") or "").strip().lower() or None
    email_ok = str(claims.get("email_verified", "true")).lower() == "true" or str(claims.get("is_private_email", "")).lower() == "true"
    data.email = token_email if (token_email and email_ok) else None

    # Check if user exists by Apple user identifier
    existing_user = await db.users.find_one({"apple_user_id": data.user_identifier})

    if existing_user:
        # User exists, log them in
        if existing_user.get("is_banned"):
            raise HTTPException(status_code=403, detail="Account banned")
        # Adresse inventée à l'inscription : on la remplace par la vraie (ou le relais Apple) donnée par le jeton
        if data.email and not can_email(existing_user.get("email")) \
                and not await db.users.find_one({"email": data.email, "_id": {"$ne": existing_user["_id"]}}):
            await db.users.update_one({"_id": existing_user["_id"]}, {"$set": {"email": data.email, "email_recovered_at": datetime.utcnow()}})
            existing_user["email"] = data.email
        token = create_access_token({"sub": existing_user["_id"]})
        return {
            "access_token": token,
            "token": token,
            "token_type": "bearer",
            "user": {
                "user_id": existing_user["_id"],
                "id": existing_user["_id"],
                "email": existing_user.get("email", ""),
                "first_name": existing_user.get("first_name", ""),
                "last_name": existing_user.get("last_name", ""),
                "role": existing_user.get("role", "user"),
                "subscription_tier": existing_user.get("subscription_tier", "free")
            }
        }
    
    # New user - create account
    email = data.email or f"apple_{data.user_identifier[:8]}@private.appleid.com"
    first_name = data.first_name or "Utilisateur"
    last_name = data.last_name or ""
    
    # Check if email already exists
    if data.email:
        email_exists = await db.users.find_one({"email": data.email})
        if email_exists:
            # Link Apple ID to existing account
            await db.users.update_one(
                {"_id": email_exists["_id"]},
                {"$set": {"apple_user_id": data.user_identifier}}
            )
            token = create_access_token({"sub": email_exists["_id"]})
            return {
                "access_token": token,
                "token": token,
                "token_type": "bearer",
                "user": {
                    "user_id": email_exists["_id"],
                    "id": email_exists["_id"],
                    "email": email_exists.get("email", ""),
                    "first_name": email_exists.get("first_name", ""),
                    "last_name": email_exists.get("last_name", ""),
                    "role": email_exists.get("role", "user"),
                    "subscription_tier": email_exists.get("subscription_tier", "free")
                }
            }
    
    # Create new user
    user_id = f"user_{secrets.token_hex(8)}"
    role = "admin" if email == ADMIN_EMAIL else "user"
    
    user_doc = {
        "_id": user_id,
        "email": email,
        "apple_user_id": data.user_identifier,
        "password_hash": None,
        "first_name": first_name,
        "last_name": last_name,
        "role": role,
        "subscription_tier": "free",
        "create_credit": 1,
        "join_credit": 3,
        "is_banned": False,
        "created_at": datetime.utcnow()
    }
    
    await db.users.insert_one(user_doc)
    token = create_access_token({"sub": user_id})
    # Comme pour les inscriptions par e-mail : alerte à Ambroise + mail de bienvenue (si l'adresse est utilisable)
    await send_admin_notification(email if can_email(email) else "connexion Apple (adresse masquée)", f"{first_name} (Apple)")
    await send_welcome_email(email, first_name)

    return {
        "access_token": token,
        "token": token,
        "token_type": "bearer",
        "user": {
            "user_id": user_id,
            "id": user_id,
            "email": email,
            "first_name": first_name,
            "last_name": last_name,
            "role": role,
            "subscription_tier": "free"
        }
    }

@app.get("/api/auth/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    return {
        "user_id": current_user["_id"],
        "id": current_user["_id"],
        "email": current_user["email"],
        "first_name": current_user.get("first_name", ""),
        "last_name": current_user.get("last_name", ""),
        "role": current_user.get("role", "user"),
        "subscription_tier": current_user.get("subscription_tier", "free"),
        "gender": current_user.get("gender"),
        "birth_year": current_user.get("birth_year"),
        "languages": normalize_languages(current_user.get("languages", [])),
        "bio": current_user.get("bio", ""),
        "photo": current_user.get("photo"),
        "campus": current_user.get("campus") or None,
        "create_credit": 999,  # New School est gratuit : créations illimitées
        "join_credit": 999,  # participations illimitées
        "created_at": iso(current_user.get("created_at")) if current_user.get("created_at") else None
    
    }
@app.get("/api/users/{user_id}")
async def get_user_profile(user_id: str, current_user: dict = Depends(get_current_user)):
    """Get another user's public profile"""
    user = await db.users.find_one({"_id": user_id})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "user_id": user["_id"],
        "first_name": user.get("first_name", ""),
        "photo": user.get("photo"),
        "bio": user.get("bio", ""),
        "languages": normalize_languages(user.get("languages", [])),
        "campus": user.get("campus") or None,
        "created_at": iso(user.get("created_at")) if user.get("created_at") else None,
        "is_me": user["_id"] == current_user["_id"],
        "is_following": user["_id"] in (current_user.get("following") or []),
        "follows_me": current_user["_id"] in (user.get("following") or []),
        "followers_count": await db.users.count_documents({"following": user["_id"]}),
        "schools_count": await db.events.count_documents({"participants": user["_id"]}),
        "schools_together": await db.events.count_documents({"participants": {"$all": [user["_id"], current_user["_id"]]}}),
        "upcoming": [event_brief(e, current_user.get("lang") or "fr") for e in await db.events.find(
            {"participants": user["_id"], "end_time": {"$gt": datetime.utcnow()}}).sort("start_time", 1).to_list(5)],
    }
class PushTokenRequest(BaseModel):
    push_token: str

@app.post("/api/users/push-token")
async def save_push_token(data: PushTokenRequest, current_user: dict = Depends(get_current_user)):
    """Save user's push notification token"""
    print(f"DEBUG: current_user keys = {current_user.keys()}")
    print(f"DEBUG: current_user _id = {current_user.get('_id')}")
    print(f"DEBUG: push_token = {data.push_token}")
    
    result = await db.users.update_one(
        {"_id": current_user["_id"]},
        {"$set": {"push_token": data.push_token}}
    )
    print(f"DEBUG: matched_count = {result.matched_count}, modified_count = {result.modified_count}")

    # Nouvel inscrit sans e-mail utilisable (Apple) : bienvenue par notification, 10 min après
    created = current_user.get("created_at")
    if (not current_user.get("welcome_push_at") and not can_email(current_user.get("email"))
            and isinstance(created, datetime) and datetime.utcnow() - created.replace(tzinfo=None) < timedelta(days=2)):
        await db.users.update_one({"_id": current_user["_id"]}, {"$set": {"welcome_push_at": datetime.utcnow()}})
        async def later(tok=data.push_token, name=current_user.get("first_name"), lang=current_user.get("lang") or "fr"):
            await asyncio.sleep(600)
            await send_push_notification(tok, *welcome_push_text(name, lang))
        asyncio.create_task(later())

    return {"message": "Push token saved"}

@app.delete("/api/users/push-token")
async def delete_push_token(current_user: dict = Depends(get_current_user)):
    """Remove user's push notification token"""
    await db.users.update_one(
        {"_id": current_user["_id"]},
        {"$unset": {"push_token": ""}}
    )
    return {"message": "Push token removed"}
@app.post("/api/users/location")
async def update_user_location(location: dict, current_user: dict = Depends(get_current_user)):
    """Update user's last known location"""
    latitude = location.get("latitude")
    longitude = location.get("longitude")
    
    if latitude is None or longitude is None:
        raise HTTPException(status_code=400, detail="latitude and longitude required")
    
    await db.users.update_one(
        {"_id": current_user["_id"]},
        {"$set": {
            "last_location": {
                "type": "Point",
                "coordinates": [longitude, latitude]
            },
            "location_updated_at": datetime.utcnow()
        }}
    )
    return {"message": "Location updated"}

@app.put("/api/users/profile")
async def update_profile(data: ProfileUpdate, current_user: dict = Depends(get_current_user)):
    """Update user profile"""
    update_data = {}
    
    if data.first_name is not None and data.first_name.strip():
        update_data["first_name"] = data.first_name.strip()[:30]
    if data.bio is not None:
        update_data["bio"] = data.bio
    if data.phone is not None:
        update_data["phone"] = data.phone
    if data.photo is not None:
        update_data["photo"] = await compress_photo_async(data.photo, AVATAR_SIDE)
        update_data["photo_v"] = PHOTO_VERSION
    if data.campus is not None:
        update_data["campus"] = data.campus.strip()[:60]
    sent = getattr(data, "model_fields_set", None) or getattr(data, "__fields_set__", set())
    # languages vaut [] par défaut : on ne l'écrit que si l'app l'a vraiment envoyé
    if data.languages is not None and "languages" in sent:
        update_data["languages"] = normalize_languages(data.languages)
    if data.gender is not None:
        update_data["gender"] = data.gender
    if data.birth_year is not None:
        update_data["birth_year"] = data.birth_year
    if update_data:
        await db.users.update_one(
            {"_id": current_user["_id"]},
            {"$set": update_data}
        )
    
    return {"message": "Profile updated successfully"}

# ---------- Limite des notifs « nouvelle School près de toi » ----------
# Sans limite, quand beaucoup de Schools sont créées, les mêmes personnes reçoivent
# des dizaines de notifs et finissent par les couper. On en garde 3 par jour et par personne,
# et on prévient jusqu'à 100 personnes par School (parmi les 300 plus proches).
NEARBY_PUSH_MAX_PER_DAY = 3
NEARBY_PUSH_MAX_RECIPIENTS = 100
NEARBY_PUSH_CANDIDATES = 300

async def take_nearby_push_slot(user_id) -> bool:
    """Réserve une notif « nouvelle School » pour aujourd'hui (heure de Paris). False si la limite est atteinte."""
    today = datetime.now(ZoneInfo("Europe/Paris")).strftime("%Y-%m-%d")
    res = await db.users.update_one(
        {"_id": user_id, "nearby_push_day": {"$ne": today}},
        {"$set": {"nearby_push_day": today, "nearby_push_count": 1}},
    )
    if res.modified_count == 1:
        return True
    res = await db.users.update_one(
        {"_id": user_id, "nearby_push_day": today, "nearby_push_count": {"$lt": NEARBY_PUSH_MAX_PER_DAY}},
        {"$inc": {"nearby_push_count": 1}},
    )
    return res.modified_count == 1

@app.post("/api/events")
async def create_event(event: EventCreate, current_user: dict = Depends(get_current_user)):
    event_id = generate_event_id()
    start_time = datetime.utcnow()
    if event.start_time:
        # School programmée : on garde la date si elle est dans le futur (au plus 90 jours)
        try:
            wanted = datetime.fromisoformat(event.start_time.replace("Z", "+00:00"))
            if wanted.tzinfo is not None:
                wanted = wanted.astimezone(timezone.utc).replace(tzinfo=None)
            if start_time < wanted <= start_time + timedelta(days=90):
                start_time = wanted
        except ValueError:
            pass
    if event.duration_days and event.duration_days > 0:
        end_time = start_time + timedelta(days=event.duration_days)
    else:
        end_time = start_time + timedelta(hours=event.duration_hours or 2)
    address = event.location_name or event.address or ""
    photo_data = await compress_photo_async(event.photo or event.photo_base64)
    event_doc = {
        "_id": event_id,
        "name": event.name,
        "description": event.description,
        "location": {"type": "Point", "coordinates": [event.longitude, event.latitude]},
        "address": address,
        "start_time": start_time,
        "end_time": end_time,
        "creator_id": current_user["_id"],
        "creator_name": current_user.get("first_name", ""),
        "participants": [current_user["_id"]],
        "max_participants": event.max_participants or 50,
        "theme": event.theme,
        "gender_filter": event.gender_filter or "all",
        "age_ranges": event.age_ranges or [],
        "desired_nationalities": event.desired_nationalities or [],
        "photo_base64": photo_data,
        "photo_v": PHOTO_VERSION,
        "campus": current_user.get("campus") or None,
        "created_at": datetime.utcnow()
    }
    await db.events.insert_one(event_doc)
    await remember_user_location(current_user["_id"], event_doc["location"])
    
    # 🔔 Ceux qui suivent le créateur, puis les gens autour (sans doublon)
    already = await notify_followers(current_user, event_doc, joined=False)
    try:
        nearby_users = await db.users.find({
            "last_location": {
                "$near": {
                    "$geometry": {"type": "Point", "coordinates": [event.longitude, event.latitude]},
                    "$maxDistance": 20000  # 20km en mètres
                }
            },
            "push_token": {"$exists": True, "$ne": None},
            "_id": {"$nin": [current_user["_id"], *already]}  # Pas le créateur ni ses abonnés déjà prévenus
        }).to_list(NEARBY_PUSH_CANDIDATES)
        
        sent_nearby = 0
        for user in nearby_users:
            if sent_nearby >= NEARBY_PUSH_MAX_RECIPIENTS:
                break
            # Pas plus de NEARBY_PUSH_MAX_PER_DAY notifs « nouvelle School » par personne et par jour
            if not await take_nearby_push_slot(user["_id"]):
                continue
            sent_nearby += 1
            await send_push_notification(
                user["push_token"],
                T(user, "Nouvelle New School près de vous ! 📍", "New School near you! 📍"),
                T(user, f"\"{event.name}\" vient d'être créée", f"\"{event.name}\" was just created"),
                {"type": "join", "event_id": event_id}
            )
    except Exception as e:
        logger.error(f"Error notifying nearby users: {e}")
    
    return {
        "event_id": event_id,
        "id": event_id,
        "name": event.name,
        "description": event.description,
        "latitude": event.latitude,
        "longitude": event.longitude,
        "location_name": address,
        "address": address,
        "start_time": iso(start_time),
        "end_time": iso(end_time),
        "duration_hours": event.duration_hours or 2,
        "creator_id": current_user["_id"],
        "creator_name": current_user.get("first_name", ""),
        "creator_photo": current_user.get("photo"),
        "participants": [{"user_id": current_user["_id"], "first_name": current_user.get("first_name", "User"), "photo": current_user.get("photo"), "joined_at": iso(datetime.utcnow())}],
        "current_participants": 1,
        "max_participants": event.max_participants or 50,
        "is_full": False,
        "theme": event.theme,
        "photo": photo_data,
        "desired_nationalities": event.desired_nationalities or [],
        "status": "active",
        "created_at": iso(datetime.utcnow())
    }
@app.get("/api/events")
async def get_events(theme: Optional[str] = None, search: Optional[str] = None, campus: Optional[str] = None,
                     current_user: dict = Depends(get_current_user)):
    # Seulement les Schools pas encore terminées, avec les filtres de l'écran Explorer
    query = {"end_time": {"$gt": datetime.utcnow()}}
    if theme:
        query["theme"] = theme
    if campus:
        query["campus"] = campus
    if search and search.strip():
        rx = {"$regex": re.escape(search.strip()[:60]), "$options": "i"}
        query["$or"] = [{"name": rx}, {"description": rx}, {"address": rx}]
    events = await db.events.find(query).sort("start_time", 1).to_list(100)
    result = []
    for e in events:
        participant_ids = e.get("participants", [])
        participants_data = []
        for pid in participant_ids:
            user = await db.users.find_one({"_id": pid})
            if user:
                participants_data.append({"user_id": pid, "first_name": user.get("first_name", "User"), "photo": user.get("photo"), "joined_at": iso(e.get("created_at", datetime.utcnow()))})
        creator = await db.users.find_one({"_id": e["creator_id"]})
        creator_name = creator.get("first_name", "Organisateur") if creator else "Organisateur"
        creator_photo = creator.get("photo") if creator else None
        start = e.get("start_time", datetime.utcnow())
        end = e.get("end_time", start + timedelta(hours=2))
        duration_hours = max(1, int((end - start).total_seconds() / 3600))
        result.append({
            "event_id": e["_id"],
            "id": e["_id"],
            "name": e["name"],
            "description": e["description"],
            "latitude": e["location"]["coordinates"][1],
            "longitude": e["location"]["coordinates"][0],
            "location_name": e.get("address", ""),
            "address": e.get("address", ""),
            "start_time": iso(e["start_time"]),
            "end_time": iso(e["end_time"]),
            "duration_hours": duration_hours,
            "creator_id": e["creator_id"],
            "creator_name": creator_name,
            "creator_photo": creator_photo,
            "participants": participants_data,
            "current_participants": len(participant_ids),
            "max_participants": e.get("max_participants", 50),
            "is_full": len(participant_ids) >= e.get("max_participants", 50),
            "theme": e.get("theme", "general"),
            "campus": e.get("campus"),
            "photo": e.get("photo_base64"),
            "desired_nationalities": e.get("desired_nationalities", []),
            "status": "active",
            "created_at": iso(e.get("created_at", datetime.utcnow()))
        })
    return result

# ---------- Recherche de lieux (carte et création de School) ----------
PHOTON_URL = os.getenv("PHOTON_URL", "https://photon.komoot.io/api/")
_places_cache: dict = {}

def _place_from_feature(f: dict):
    p = f.get("properties") or {}
    coords = (f.get("geometry") or {}).get("coordinates") or []
    if len(coords) < 2:
        return None
    name = p.get("name") or " ".join(x for x in [p.get("housenumber"), p.get("street")] if x)
    if not name:
        name = p.get("city") or p.get("state") or ""
    if not name:
        return None
    street = " ".join(x for x in [p.get("housenumber"), p.get("street")] if x)
    city = p.get("city") or p.get("town") or p.get("village") or p.get("county") or ""
    sub = ", ".join(x for x in [street if street != name else "", p.get("district") if p.get("district") != city else "", city if city != name else ""] if x)
    kind = p.get("osm_value") or p.get("type") or ""
    is_area = p.get("type") in ("city", "district", "county", "state", "country") or kind in ("city", "town", "village", "suburb")
    return {"name": name, "subtitle": sub or (p.get("country") or ""), "latitude": coords[1], "longitude": coords[0],
            "kind": kind, "zoom": "area" if is_area else "place"}

@app.get("/api/places/search")
async def search_places(q: str, lat: Optional[float] = None, lng: Optional[float] = None, limit: int = 6,
                        current_user: dict = Depends(get_current_user)):
    """Lieux (écoles, bars, adresses, villes) autour de la position de l'utilisateur, via Photon (OpenStreetMap)."""
    q = (q or "").strip()[:80]
    if len(q) < 2:
        return []
    limit = max(1, min(limit, 8))
    key = (q.lower(), round(lat or 0, 1), round(lng or 0, 1), limit)
    hit = _places_cache.get(key)
    if hit and hit[0] > datetime.utcnow():
        return hit[1]
    params = {"q": q, "limit": limit + 4, "lang": "fr"}
    if lat is not None and lng is not None:
        params.update({"lat": lat, "lon": lng, "location_bias_scale": 0.3, "zoom": 12})
    try:
        async with httpx.AsyncClient(timeout=6, headers={"User-Agent": "NewSchool/1.11 (newschoolaide@gmail.com)"}) as c:
            r = await c.get(PHOTON_URL, params=params)
            r.raise_for_status()
            feats = r.json().get("features", [])
    except Exception as e:
        logger.warning(f"Recherche de lieux indisponible : {e}")
        raise HTTPException(status_code=503, detail="Recherche indisponible")
    out, seen = [], set()
    for f in feats:
        pl = _place_from_feature(f)
        if not pl:
            continue
        k = (pl["name"].lower(), round(pl["latitude"], 3), round(pl["longitude"], 3))
        if k in seen:
            continue
        seen.add(k); out.append(pl)
        if len(out) >= limit:
            break
    if len(_places_cache) > 500:
        _places_cache.clear()
    _places_cache[key] = (datetime.utcnow() + timedelta(hours=12), out)
    return out

@app.get("/api/events/nearby")
async def get_nearby_events(latitude: float, longitude: float, radius_km: float = 50, current_user: dict = Depends(get_current_user)):
    
    
    # Get current time with timezone awareness
    now = datetime.now(timezone.utc)
    
    # Query with proper date filtering
    events = await db.events.find({
        "location": {
            "$nearSphere": {
                "$geometry": {"type": "Point", "coordinates": [longitude, latitude]}, 
                "$maxDistance": radius_km * 1000
            }
        }
    }).to_list(100)
    
    result = []
    for e in events:
        # Skip events without end_time
        if not e.get("end_time"):
            continue
            
        # Handle end_time - convert to timezone aware if needed
        end_time = e.get("end_time")
        if isinstance(end_time, str):
            end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
        if end_time.tzinfo is None:
            end_time = end_time.replace(tzinfo=timezone.utc)
        
        # Skip expired events
        if end_time < now:
            continue
        
        participant_ids = e.get("participants", [])
        participants_data = []
        for pid in participant_ids:
            user = await db.users.find_one({"_id": pid})
            if user:
                participants_data.append({"user_id": pid, "first_name": user.get("first_name", "User"), "photo": user.get("photo"), "joined_at": iso(e.get("created_at", datetime.utcnow()))})
        creator = await db.users.find_one({"_id": e["creator_id"]})
        creator_name = creator.get("first_name", "Organisateur") if creator else "Organisateur"
        creator_photo = creator.get("photo") if creator else None
        start = e.get("start_time", datetime.utcnow())
        end = e.get("end_time", start + timedelta(hours=2))
        duration_hours = max(1, int((end - start).total_seconds() / 3600))
        result.append({
            "event_id": e["_id"],
            "id": e["_id"],
            "name": e["name"],
            "description": e["description"],
            "latitude": e["location"]["coordinates"][1],
            "longitude": e["location"]["coordinates"][0],
            "location_name": e.get("address", ""),
            "address": e.get("address", ""),
            "start_time": iso(e["start_time"]),
            "end_time": iso(e["end_time"]),
            "duration_hours": duration_hours,
            "creator_id": e["creator_id"],
            "creator_name": creator_name,
            "creator_photo": creator_photo,
            "participants": participants_data,
            "current_participants": len(participant_ids),
            "max_participants": e.get("max_participants", 50),
            "is_full": len(participant_ids) >= e.get("max_participants", 50),
            "theme": e.get("theme", "general"),
            "campus": e.get("campus"),
            "photo": e.get("photo_base64"),
            "desired_nationalities": e.get("desired_nationalities", []),
            "status": "active",
            "created_at": iso(e.get("created_at", datetime.utcnow()))
        })
    logger.info(f"🗺️ Returning {len(result)} events")
     
    return result



@app.get("/api/events/{event_id}")
async def get_event(event_id: str, current_user: dict = Depends(get_current_user)):
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    participant_ids = event.get("participants", [])
    participants_data = []
    for pid in participant_ids:
        user = await db.users.find_one({"_id": pid})
        if user:
            participants_data.append({"user_id": pid, "first_name": user.get("first_name", "User"), "photo": user.get("photo"), "joined_at": iso(event.get("created_at", datetime.utcnow()))})
    creator = await db.users.find_one({"_id": event["creator_id"]})
    creator_name = creator.get("first_name", "Organisateur") if creator else "Organisateur"
    creator_photo = creator.get("photo") if creator else None
    start = event.get("start_time", datetime.utcnow())
    end = event.get("end_time", start + timedelta(hours=2))
    duration_hours = max(1, int((end - start).total_seconds() / 3600))
    return {
        "event_id": event["_id"],
        "id": event["_id"],
        "name": event["name"],
        "description": event["description"],
        "latitude": event["location"]["coordinates"][1],
        "longitude": event["location"]["coordinates"][0],
        "location_name": event.get("address", ""),
        "address": event.get("address", ""),
        "start_time": iso(event["start_time"]),
        "end_time": iso(event["end_time"]),
        "duration_hours": duration_hours,
        "creator_id": event["creator_id"],
        "creator_name": creator_name,
        "creator_photo": creator_photo,
        "participants": participants_data,
        "current_participants": len(participant_ids),
        "max_participants": event.get("max_participants", 50),
        "is_full": len(participant_ids) >= event.get("max_participants", 50),
        "theme": event.get("theme", "general"),
        "campus": event.get("campus"),
        "photo": event.get("photo_base64"),
        "desired_nationalities": event.get("desired_nationalities", []),
        "status": "active",
        "created_at": iso(event.get("created_at", datetime.utcnow()))
    }

@app.post("/api/events/{event_id}/join")
async def join_event(event_id: str, current_user: dict = Depends(get_current_user)):
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    if current_user["_id"] in event.get("participants", []):
        raise HTTPException(status_code=400, detail="Already joined")
    if len(event.get("participants", [])) >= event.get("max_participants", 50):
        raise HTTPException(status_code=400, detail="Event is full")
    
    # Check gender filter
    gender_filter = event.get("gender_filter", "all")
    user_gender = current_user.get("gender")
    
    if gender_filter != "all":
        if not user_gender:
            raise HTTPException(status_code=403, detail="Please set your gender in your profile to join this event")
        if gender_filter == "women" and user_gender != "female":
            raise HTTPException(status_code=403, detail="This event is for women only")
        if gender_filter == "men" and user_gender != "male":
            raise HTTPException(status_code=403, detail="This event is for men only")
    
    await db.events.update_one({"_id": event_id}, {"$push": {"participants": current_user["_id"]}})
    await remember_user_location(current_user["_id"], event.get("location"))
    
    # Send push notification to event creator
    creator = await db.users.find_one({"_id": event["creator_id"]})
    if creator and creator.get("push_token"):
        await send_push_notification(
            push_token=creator["push_token"],
            title=T(creator, "Nouveau participant ! 🎉", "New participant! 🎉"),
            body=T(creator, f"{current_user.get('first_name', 'Quelqu un')} a rejoint votre événement {event['name']}",
                   f"{current_user.get('first_name') or 'Someone'} joined your School {event['name']}"),
            data={"type": "join", "event_id": event_id}
        )
    # Ceux qui suivent cette personne : « Alban va à … »
    await notify_followers(current_user, event, joined=True)
    
@app.post("/api/events/{event_id}/leave")
async def leave_event(event_id: str, current_user: dict = Depends(get_current_user)):
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    if event["creator_id"] == current_user["_id"]:
        raise HTTPException(status_code=400, detail="Creator cannot leave")
    await db.events.update_one({"_id": event_id}, {"$pull": {"participants": current_user["_id"]}})
    
    # 🔔 Notifier le créateur
    creator = await db.users.find_one({"_id": event["creator_id"]})
    if creator and creator.get("push_token"):
        leaver_name = current_user.get("first_name", "Quelqu'un")
        await send_push_notification(
            creator["push_token"],
            T(creator, "Départ d'un participant 👋", "Someone left 👋"),
            T(creator, f"{leaver_name} a quitté votre New School \"{event['name']}\"", f"{leaver_name} left your School \"{event['name']}\""),
            {"type": "leave", "event_id": event_id}
        )
    
    return {"message": "Left successfully"}
@app.put("/api/events/{event_id}")
async def update_event(event_id: str, event: EventCreate, current_user: dict = Depends(get_current_user)):
    existing_event = await db.events.find_one({"_id": event_id})
    if not existing_event:
        raise HTTPException(status_code=404, detail="Event not found")
    if existing_event["creator_id"] != current_user["_id"]:
        raise HTTPException(status_code=403, detail="Only the creator can edit this event")
    
    address = event.location_name or event.address or existing_event.get("address", "")
    sent = getattr(event, "model_fields_set", None) or getattr(event, "__fields_set__", set())
    new_photo = event.photo or event.photo_base64
    # La photo renvoyée telle quelle par l'app n'est pas recompressée
    photo_data = await compress_photo_async(new_photo) if new_photo and new_photo != existing_event.get("photo_base64") else None
    location = existing_event.get("location")
    if event.latitude is not None and event.longitude is not None:
        location = {"type": "Point", "coordinates": [event.longitude, event.latitude]}
    
    update_data = {
        "name": event.name,
        "description": event.description,
        "location": location,
        "address": address,
        "max_participants": event.max_participants or 50,
        "theme": event.theme,
        "gender_filter": event.gender_filter or "all",
        "age_ranges": event.age_ranges or [],
        "desired_nationalities": event.desired_nationalities or [],
    }
    
    if photo_data:
        update_data["photo_base64"] = photo_data
        update_data["photo_v"] = PHOTO_VERSION
    
    # Durée : seulement si l'app l'a envoyée (avant, le défaut duration_days=1 passait tout à 24 h)
    if "duration_hours" in sent and event.duration_hours and event.duration_hours > 0:
        update_data["end_time"] = existing_event["start_time"] + timedelta(hours=min(event.duration_hours, 24 * 30))
    elif "duration_days" in sent and event.duration_days and event.duration_days > 0:
        update_data["end_time"] = existing_event["start_time"] + timedelta(days=event.duration_days)
    
    await db.events.update_one({"_id": event_id}, {"$set": update_data})
    
    # 🔔 Notifier tous les participants
    for participant_id in existing_event.get("participants", []):
        if participant_id != current_user["_id"]:
            participant = await db.users.find_one({"_id": participant_id})
            if participant and participant.get("push_token"):
                await send_push_notification(
                    participant["push_token"],
                    T(participant, "Événement modifié 📝", "School updated 📝"),
                    T(participant, f"La New School \"{event.name}\" a été mise à jour", f"The School \"{event.name}\" was updated"),
                    {"type": "updated", "event_id": event_id}
                )
    
    # L'app remplace la School affichée par cette réponse : on renvoie la School complète
    # (avant : {"message": ...} → écran de la School vide puis fermeture de l'app)
    return await get_event(event_id, current_user)


@app.delete("/api/events/{event_id}")
async def delete_event(event_id: str, current_user: dict = Depends(get_current_user)):
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    if event["creator_id"] != current_user["_id"]:
        raise HTTPException(status_code=403, detail="Not authorized")
    
    # 🔔 Notifier tous les participants AVANT de supprimer
    for participant_id in event.get("participants", []):
        if participant_id != current_user["_id"]:
            participant = await db.users.find_one({"_id": participant_id})
            if participant and participant.get("push_token"):
                await send_push_notification(
                    participant["push_token"],
                    T(participant, "Événement annulé 😔", "School cancelled 😔"),
                    T(participant, f"La New School \"{event['name']}\" a été annulée par le créateur", f"The School \"{event['name']}\" was cancelled by its creator"),
                    {"type": "cancelled", "event_id": event_id}
                )
    
    await db.events.delete_one({"_id": event_id})
    return {"message": "Event deleted"}

@app.get("/api/events/user/created")
async def get_user_created_events(current_user: dict = Depends(get_current_user)):
    events = await db.events.find({"creator_id": current_user["_id"]}).to_list(50)
    return [{"event_id": e["_id"], "id": e["_id"], "name": e["name"], "start_time": iso(e["start_time"]), "current_participants": len(e.get("participants", [])), "max_participants": e.get("max_participants", 50)} for e in events]

@app.get("/api/events/user/joined")
async def get_user_joined_events(current_user: dict = Depends(get_current_user)):
    events = await db.events.find({"participants": current_user["_id"]}).to_list(50)
    return [{"event_id": e["_id"], "id": e["_id"], "name": e["name"], "start_time": iso(e["start_time"]), "current_participants": len(e.get("participants", [])), "max_participants": e.get("max_participants", 50)} for e in events]


@app.get("/api/events/{event_id}/messages")
async def get_messages(event_id: str, current_user: dict = Depends(get_current_user)):
    messages = (await db.messages.find({"event_id": event_id}).sort("timestamp", -1).to_list(200))[::-1]
    result = []
    for m in messages:
        sender = await db.users.find_one({"_id": m["user_id"]})
        result.append({
            "message_id": str(m["_id"]),
            "event_id": event_id,
            "sender_id": m["user_id"],
            "sender_name": m.get("user_name", ""),
            "sender_photo": sender.get("photo") if sender else None,
            "content": m["content"],
            "message_type": "text",
            "created_at": iso(m["timestamp"]),
            "is_read": True
        })
    return result
@app.post("/api/events/{event_id}/messages")
async def send_message(event_id: str, message: MessageCreate, current_user: dict = Depends(get_current_user)):
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    if current_user["_id"] not in event.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    msg_doc = {
        "event_id": event_id,
        "user_id": current_user["_id"],
        "user_name": current_user.get("first_name", ""),
        "content": message.content,
        "timestamp": datetime.utcnow()
    }
    result = await db.messages.insert_one(msg_doc)
    
    # Send push notification to all participants except sender
    for participant_id in event.get("participants", []):
        if participant_id != current_user["_id"]:
            participant = await db.users.find_one({"_id": participant_id})
            if participant and participant.get("push_token"):
                await send_push_notification(
                    push_token=participant["push_token"],
                    title=T(participant, f"Nouveau message dans {event['name']}", f"New message in {event['name']}"),
                    body=f"{current_user.get('first_name', 'Quelqu un')}: {message.content[:50]}",
                    data={"type": "message", "event_id": event_id}
                )
    
    return {
        "message_id": str(result.inserted_id),
        "event_id": event_id,
        "sender_id": current_user["_id"],
        "sender_name": current_user.get("first_name", ""),
        "sender_photo": current_user.get("photo"),
        "content": message.content,
        "message_type": "text",
        "created_at": iso(datetime.utcnow()),
        "is_read": False
    }

@app.get("/api/chats")
async def get_chats(current_user: dict = Depends(get_current_user)):
    events = await db.events.find({"participants": current_user["_id"]}).to_list(50)
    chats = []
    for event in events:
        last_message = await db.messages.find_one({"event_id": event["_id"]}, sort=[("timestamp", -1)])
        last_message_data = None
        if last_message:
            last_message_data = {
                "content": last_message["content"],
                "sender_name": last_message.get("user_name", ""),
                "created_at": iso(last_message["timestamp"])
            }
        chats.append({
            "event_id": event["_id"],
            "event_name": event["name"],
            "event_theme": event.get("theme", "general"),
            "event_photo": event.get("photo_base64"),
            "last_message": last_message_data,
            "participants_count": len(event.get("participants", [])),
            "unread_count": 0,
            "start_time": iso(event.get("start_time")),
            "end_time": iso(event.get("end_time")),
            "_sort": (last_message or {}).get("timestamp") or event.get("start_time") or event.get("created_at") or datetime.min,
        })
    # Conversations les plus récentes en haut
    chats.sort(key=lambda c: c["_sort"] if isinstance(c["_sort"], datetime) else datetime.min, reverse=True)
    for c in chats:
        c.pop("_sort", None)
    return chats

# ---------- v1.13 : recroiser les gens après une School ----------

def event_brief(e, lang: str = "fr"):
    when, _ = school_when(e, lang)
    return {
        "event_id": e["_id"], "name": e.get("name", ""), "theme": e.get("theme"),
        "address": e.get("address", ""), "start_time": iso(e.get("start_time")), "end_time": iso(e.get("end_time")),
        "when": when, "participants_count": len(e.get("participants", [])),
        "max_participants": e.get("max_participants", 50), "creator_id": e.get("creator_id"),
    }

async def notify_followers(actor: dict, event: dict, joined: bool) -> list:
    """Prévient les abonnés de `actor` qu'il lance (ou rejoint) une School. Renvoie les ids prévenus."""
    sent = []
    try:
        if not event.get("end_time") or _as_utc(event["end_time"]) < datetime.now(timezone.utc):
            return sent
        followers = await db.users.find({"following": actor["_id"], "push_token": {"$exists": True, "$ne": None},
                                         "_id": {"$nin": event.get("participants", [])}}).to_list(300)
        for f in followers:
            when, _ = school_when(event, f.get("lang") or "fr")
            if is_en(f):
                name = actor.get("first_name") or "Someone"
                title = f"{name} is going to \"{event['name']}\"" if joined else f"{name} started a School 🔥"
                body = f"{when}. Join them 👋" if joined else f"\"{event['name']}\" · {when}"
            else:
                name = actor.get("first_name") or "Quelqu'un"
                title = f"{name} va à « {event['name']} »" if joined else f"{name} lance une School 🔥"
                body = f"{when}. Viens avec lui·elle 👋" if joined else f"« {event['name']} » · {when}"
            await send_push_notification(f["push_token"], title, body, {"type": "join", "event_id": event["_id"]})
            sent.append(f["_id"])
    except Exception as e:
        logger.error(f"notify_followers: {e}")
    return sent

async def people_met(uid: str) -> dict:
    """Les gens avec qui `uid` a partagé une School déjà commencée : {id: {count, last_name, last_date}}."""
    now = datetime.utcnow()
    met = {}
    async for e in db.events.find({"participants": uid, "start_time": {"$lte": now}},
                                  {"participants": 1, "name": 1, "start_time": 1}).sort("start_time", -1).limit(300):
        for p in e.get("participants", []):
            if p == uid:
                continue
            m = met.setdefault(p, {"count": 0, "last_name": e.get("name", ""), "last_date": e.get("start_time")})
            m["count"] += 1
    return met

@app.get("/api/me/people")
async def my_people(event_id: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    """« Tes rencontres » : les gens croisés en School + ceux que tu suis. Avec event_id : qui est déjà dedans / invité."""
    uid = current_user["_id"]
    met = await people_met(uid)
    following = set(current_user.get("following") or [])
    ids = list(dict.fromkeys([*met.keys(), *following]))[:300]
    event = await db.events.find_one({"_id": event_id}) if event_id else None
    in_event = set(event.get("participants", [])) if event else set()
    invited = set((event.get("invited") or {}).get(uid, [])) if event else set()
    users = {u["_id"]: u async for u in db.users.find({"_id": {"$in": ids}, "is_banned": {"$ne": True}},
                                                     {"first_name": 1, "photo": 1, "following": 1})}
    out = []
    for i in ids:
        u = users.get(i)
        if not u:
            continue
        m = met.get(i)
        out.append({
            "user_id": i, "first_name": u.get("first_name") or "", "photo": u.get("photo"),
            "schools_together": m["count"] if m else 0,
            "last_school": m["last_name"] if m else None,
            "last_date": iso(m["last_date"]) if m else None,
            "is_following": i in following,
            "follows_me": uid in (u.get("following") or []),
            "in_event": i in in_event, "invited": i in invited,
        })
    out.sort(key=lambda r: r["last_date"] or "", reverse=True)
    return out

@app.post("/api/users/{user_id}/follow")
async def follow_user(user_id: str, current_user: dict = Depends(get_current_user)):
    if user_id == current_user["_id"]:
        raise HTTPException(status_code=400, detail="Tu ne peux pas te suivre toi-même")
    target = await db.users.find_one({"_id": user_id})
    if not target or target.get("is_banned"):
        raise HTTPException(status_code=404, detail="User not found")
    res = await db.users.update_one({"_id": current_user["_id"]}, {"$addToSet": {"following": user_id}})
    if res.modified_count and target.get("push_token"):
        # une seule fois par personne, même si on se désabonne / réabonne
        first = await db.users.update_one({"_id": user_id}, {"$addToSet": {"follow_notified": current_user["_id"]}})
        if first.modified_count:
            await send_push_notification(target["push_token"],
                                         T(target, f"{current_user.get('first_name') or 'Quelqu un'} te suit 👀", f"{current_user.get('first_name') or 'Someone'} follows you 👀"),
                                         T(target, "Tu seras dans ses notifs quand tu lances une School. Suis-le·la en retour ?",
                                           "They'll be notified when you start a School. Follow them back?"),
                                         {"type": "user", "user_id": current_user["_id"]})
    return {"is_following": True}

@app.delete("/api/users/{user_id}/follow")
async def unfollow_user(user_id: str, current_user: dict = Depends(get_current_user)):
    await db.users.update_one({"_id": current_user["_id"]}, {"$pull": {"following": user_id}})
    return {"is_following": False}

class InviteRequest(BaseModel):
    user_ids: List[str]

@app.post("/api/events/{event_id}/invite")
async def invite_to_event(event_id: str, req: InviteRequest, current_user: dict = Depends(get_current_user)):
    """Inviter des gens croisés en School (ou qu'on suit / qui nous suivent) à une School à venir."""
    uid = current_user["_id"]
    event = await db.events.find_one({"_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    if uid not in event.get("participants", []):
        raise HTTPException(status_code=403, detail="Rejoins la School pour inviter du monde")
    if _as_utc(event.get("end_time")) < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Cette School est terminée")
    met = await people_met(uid)
    following = set(current_user.get("following") or [])
    already = set((event.get("invited") or {}).get(uid, [])) | set(event.get("participants", []))
    wanted = [i for i in dict.fromkeys(req.user_ids) if i not in already][:40]
    allowed = []
    for i in wanted:
        if i in met or i in following or await db.users.count_documents({"_id": i, "following": uid}, limit=1):
            allowed.append(i)
    if not allowed:
        return {"sent": 0}
    await db.events.update_one({"_id": event_id}, {"$addToSet": {f"invited.{uid}": {"$each": allowed}}})
    place = f" · {event['address']}" if event.get("address") else ""
    sent = 0
    async for u in db.users.find({"_id": {"$in": allowed}, "push_token": {"$exists": True, "$ne": None}}):
        when, _ = school_when(event, u.get("lang") or "fr")
        if is_en(u):
            title, body = f"{current_user.get('first_name') or 'Someone'} invited you to \"{event['name']}\" 🙌", f"{when}{place}. Up for it?"
        else:
            inviter = current_user.get("first_name") or "Quelqu'un"
            title, body = f"{inviter} t'invite à « {event['name']} » 🙌", f"{when}{place}. On se refait ça ?"
        await send_push_notification(u["push_token"], title, body, {"type": "join", "event_id": event_id})
        sent += 1
    return {"sent": len(allowed), "notified": sent}

@app.get("/api/subscriptions/tiers")
async def get_tiers(current_user: dict = Depends(get_current_user)):
    return [
        {"tier": "free", "price": 0, "monthly_limit": 999, "tagline": "New School est 100 % gratuit", "features": ["Participations illimitées", "Créations illimitées"]}
    ]






@app.post("/api/subscriptions/upgrade")
async def upgrade_subscription(data: SubscriptionUpgrade, current_user: dict = Depends(get_current_user)):
    """Verify subscription with RevenueCat and upgrade"""
    revenuecat_key = os.getenv("REVENUECAT_SECRET_KEY")
    if not revenuecat_key:
        raise HTTPException(status_code=500, detail="RevenueCat not configured")
    
    app_user_id = current_user["_id"]
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"https://api.revenuecat.com/v1/subscribers/{app_user_id}",
                headers={"Authorization": f"Bearer {revenuecat_key}"}
            )
            
            if response.status_code != 200:
                raise HTTPException(status_code=400, detail="Could not verify subscription")
            
            subscriber_data = response.json()
            entitlements = subscriber_data.get("subscriber", {}).get("entitlements", {})
            
            new_tier = "free"
            for ent_name, ent_data in entitlements.items():
                expires = ent_data.get("expires_date")
                if expires:
                    exp_date = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                    if exp_date > datetime.now(timezone.utc):
                        if ent_name == "Prenium" or ent_name == "NEW SCHOOL Pro":
                            product_id = ent_data.get("product_identifier", "")
                            if "ambassador" in product_id.lower():
                                new_tier = "ambassador"
                                break
                            else:
                                new_tier = "standard"
            
            credits = {"free": (1, 3), "standard": (5, 15), "ambassador": (999, 999)}
            create_credit, join_credit = credits.get(new_tier, (1, 3))
            
            await db.users.update_one(
                {"_id": current_user["_id"]},
                {"$set": {"subscription_tier": new_tier, "create_credit": create_credit, "join_credit": join_credit}}
            )
            
            return {"message": "Subscription verified", "tier": new_tier}
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"RevenueCat error: {e}")
        raise HTTPException(status_code=500, detail="Subscription verification failed")

@app.post("/api/subscriptions/sync")
async def sync_subscription(data: SubscriptionUpgrade, current_user: dict = Depends(get_current_user)):
    """Sync subscription status with RevenueCat"""
    return await upgrade_subscription(data, current_user)



@app.get("/api/users/history")
async def get_user_history(current_user: dict = Depends(get_current_user)):
    events = await db.events.find({"participants": current_user["_id"], "end_time": {"$lt": datetime.utcnow()}}).sort("end_time", -1).to_list(50)
    return [{"id": e["_id"], "name": e["name"], "start_time": iso(e["start_time"]), "end_time": iso(e["end_time"]), "theme": e.get("theme", "general")} for e in events]

@app.get("/api/health")
async def health():
    print("=== HEALTH CHECK ===", flush=True)
    email_address = os.getenv("EMAIL_ADDRESS")
    email_password = os.getenv("EMAIL_PASSWORD")
    return {
        "status": "ok",
        "email_configured": bool(email_address),
        "password_configured": bool(email_password)
    }

@app.get("/")
async def root():
    return {"message": "New School API is running"}

# Admin endpoints
@app.get("/api/admin/stats")
async def get_admin_stats(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    users_count = await db.users.count_documents({})
    events_count = await db.events.count_documents({})
    active_events = await db.events.count_documents({"end_time": {"$gte": datetime.utcnow()}})
    messages_count = await db.messages.count_documents({})
    
    # Subscription stats
    free_count = await db.users.count_documents({"subscription_tier": "free"})
    standard_count = await db.users.count_documents({"subscription_tier": "standard"})
    ambassador_count = await db.users.count_documents({"subscription_tier": "ambassador"})
    
    return {
        "users_count": users_count,
        "events_count": events_count,
        "active_events": active_events,
        "messages_count": messages_count,
        "subscriptions": {
            "free": free_count,
            "standard": standard_count,
            "ambassador": ambassador_count
        }
    }

@app.get("/api/admin/users")
async def get_admin_users(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    users = await db.users.find({}).to_list(500)
    return [{
        "user_id": u["_id"],
        "email": u.get("email", ""),
        "first_name": u.get("first_name", ""),
        "subscription_tier": u.get("subscription_tier", "free"),
        "is_banned": u.get("is_banned", False),
        "created_at": iso(u.get("created_at")) if u.get("created_at") else None
    } for u in users]

@app.get("/api/admin/reports")
async def get_admin_reports(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    reports = await db.reports.find({}).sort("created_at", -1).to_list(100)
    return [{
        "report_id": str(r["_id"]),
        "reporter_id": r.get("reporter_id"),
        "reported_user_id": r.get("reported_user_id"),
        "event_id": r.get("event_id"),
        "reason": r.get("reason", ""),
        "status": r.get("status", "pending"),
        "created_at": iso(r.get("created_at")) if r.get("created_at") else None
    } for r in reports]

# ======================= REFERRAL SYSTEM =======================

def generate_referral_code():
    """Generate a unique 8-character referral code"""
    chars = string.ascii_uppercase + string.digits
    return ''.join(secrets.choice(chars) for _ in range(8))

@app.post("/api/referral/generate-codes")
async def generate_referral_codes_for_all_users(admin: dict = Depends(require_admin)):
    """Generate referral codes for all users who don't have one"""
    users_without_code = await db.users.find({"referral_code": {"$exists": False}}).to_list(1000)
    
    for user in users_without_code:
        code = generate_referral_code()
        # Ensure unique code
        while await db.users.find_one({"referral_code": code}):
            code = generate_referral_code()
        
        await db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {"referral_code": code, "referral_count": 0}}
        )
    
    return {"message": f"Generated codes for {len(users_without_code)} users"}

@app.get("/api/referral/my-link")
async def get_my_referral_link(current_user: dict = Depends(get_current_user)):
    """Get current user's referral link"""
    user = await db.users.find_one({"_id": current_user["_id"]})
    
    if not user.get("referral_code"):
        code = generate_referral_code()
        while await db.users.find_one({"referral_code": code}):
            code = generate_referral_code()
        await db.users.update_one(
            {"_id": current_user["_id"]},
            {"$set": {"referral_code": code, "referral_count": 0}}
        )
    else:
        code = user["referral_code"]
    
    return {
        "referral_code": code,
        "referral_link": f"https://newschool-app.com/invite/{code}",
        "referral_count": user.get("referral_count", 0)
    }

@app.post("/api/auth/register-with-referral")
async def register_with_referral(email: str, password: str, first_name: str, referral_code: str = None):
    """Register a new user with optional referral code"""
    # Check if user exists
    existing = await db.users.find_one({"email": email.lower()})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Hash password
    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    
    # Create user
    user_id = f"user_{secrets.token_hex(12)}"
    new_user = {
        "_id": user_id,
        "email": email.lower(),
        "password_hash": password_hash,
        "first_name": first_name,
        "referral_code": generate_referral_code(),
        "referral_count": 0,
        "referred_by": referral_code,
        "subscription_tier": "free",
        "create_credit": 1,
        "join_credit": 3,
        "created_at": datetime.utcnow()
    }
    
    await db.users.insert_one(new_user)
    
    # If referral code provided, increment referrer's count
    if referral_code:
        referrer = await db.users.find_one({"referral_code": referral_code})
        if referrer:
            new_count = referrer.get("referral_count", 0) + 1
            update_data = {"referral_count": new_count}
            
            # If referrer reaches 5 referrals, give them 6 months free standard
            if new_count >= 5 and referrer.get("subscription_tier") == "free":
                update_data["subscription_tier"] = "standard"
                update_data["subscription_reward_until"] = datetime.utcnow() + timedelta(days=180)
                update_data["create_credit"] = 999
                update_data["join_credit"] = 999
            
            await db.users.update_one(
                {"_id": referrer["_id"]},
                {"$set": update_data}
            )
    
    return {"message": "User registered successfully", "user_id": user_id}

@app.post("/api/admin/send-referral-campaign")
async def send_referral_campaign(apple_only: bool = False, admin: dict = Depends(require_admin)):
    """Send referral campaign email to all users"""
    # First, generate codes for all users
    await generate_referral_codes_for_all_users(admin)
    
    # Get all users with email
    if apple_only:
        users = await db.users.find({"email": {"$regex": "@private.appleid.com$"}}).to_list(1000)
    else:
        users = await db.users.find({"email": {"$exists": True}}).to_list(1000)
    
    sent_count = 0
    errors = []
    
    for user in users:
        if not user.get("email"):
            continue
            
        referral_code = user.get("referral_code")
        referral_link = f"https://newschool-backend-production.up.railway.app/invite/{referral_code}"
        first_name = user.get("first_name", "")
        
        try:
            resend.Emails.send({
                "from": "New School <newschool@ab-digital1.com>",
                "to": user["email"],
                "subject": "🎁 Invitez 5 amis = 6 mois d'abonnement GRATUIT !",
                "html": f"""
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                    <h1 style="color: #D946EF;">Bonjour {first_name} ! 👋</h1>
                    
                    <p>Vous faites partie des premiers membres de <strong>New School</strong>, et on voulait vous remercier ! 🎉</p>
                    
                    <p>Pour célébrer notre communauté grandissante, on lance une offre exclusive :</p>
                    
                    <div style="background: linear-gradient(135deg, #D946EF, #8B5CF6); padding: 20px; border-radius: 12px; text-align: center; margin: 20px 0;">
                        <h2 style="color: white; margin: 0;">🎁 INVITEZ 5 AMIS</h2>
                        <h3 style="color: white; margin: 10px 0;">= 6 MOIS D'ABONNEMENT STANDARD GRATUIT</h3>
                    </div>
                    
                    <p><strong>C'est simple :</strong></p>
                    <ol>
                        <li>Partagez votre lien unique ci-dessous</li>
                        <li>Vos amis s'inscrivent via ce lien</li>
                        <li>Dès 5 inscriptions, vous recevez automatiquement 6 mois gratuits !</li>
                    </ol>
                    
                    <div style="background: #1a1a1a; padding: 20px; border-radius: 12px; text-align: center; margin: 20px 0;">
                        <p style="color: #888; margin: 0 0 10px 0;">Votre lien de parrainage :</p>
                        <a href="{referral_link}" style="color: #D946EF; font-size: 18px; font-weight: bold; word-break: break-all;">{referral_link}</a>
                    </div>
                    
                    <p>À très vite sur New School ! 🚀</p>
                    
                    <p style="color: #888;">L'équipe New School</p>
                </div>
                """
            })
            sent_count += 1
        except Exception as e:
            errors.append({"email": user["email"], "error": str(e)})
    
    return {
        "message": f"Campaign sent to {sent_count} users",
        "errors": errors
    }

@app.get("/api/invite/{referral_code}")
async def get_referral_info(referral_code: str):
    """Get info about a referral code (for the invite page)"""
    referrer = await db.users.find_one({"referral_code": referral_code})
    if not referrer:
        raise HTTPException(status_code=404, detail="Invalid referral code")
    
    return {
        "referrer_name": referrer.get("first_name", "Un ami"),
        "referral_code": referral_code
    }



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", 8000)))

@app.delete("/api/admin/events/{event_id}")
async def admin_delete_event(event_id: str, current_user: dict = Depends(get_current_user)):
    """Admin delete any event"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    result = await db.events.delete_one({"_id": event_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Event not found")
    return {"message": "Event deleted"}

@app.post("/api/admin/users/{user_id}/ban")
async def admin_ban_user(user_id: str, current_user: dict = Depends(get_current_user)):
    """Ban a user"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    await db.users.update_one({"_id": user_id}, {"$set": {"is_banned": True}})
    return {"message": "User banned"}
