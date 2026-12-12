import os
import datetime
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
import jwt
from dotenv import load_dotenv

# .env file se setting load karein
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY", "fallback_secret_key")
ALGORITHM = "HS256"

app = FastAPI(title="Coffee Browser API")

# Frontend (HTML/JS) ko Backend se baat karne ki permission dein
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

#password hashing ke liye Bcrypt
pwd_context = CryptContext(schemes=["bcrypt"], deprecated = "auto")

#connect to database function
def get_db():
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    try:
        yield conn
    finally:
        conn.close()

# Server start hote hi automatic 'users' table banayein
@app.on_event("startup")
def create_table():
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS users(
    id SERIAL PRIMARY KEY,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    phone VARCHAR(20),
    business VARCHAR(100),
    bio TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)
    conn.commit()
    cur.close()
    conn.close()

#Data check karne ke Models
class UserSignup(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    phone: str = ""
    business: str = ""
    bio: str = ""

class UserLogin(BaseModel):
    email: EmailStr
    password: str


#Token verify karne ka function
security = HTTPBearer()

def get_current_user_id(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload["user_id"]
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired, please login again")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")



# 1. Signup api
@app.post("/signup")
def signup(user: UserSignup, conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = %s", (user.email,))
    if cur.fetchone():
        raise HTTPException(status_code=400, detail="Email already registered!")


    hashed_pw = pwd_context.hash(user.password)
    cur.execute(
        """
        INSERT INTO users(full_name, email, password_hash, phone, business, bio)
        VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
        """,
        (user.full_name, user.email, hashed_pw, user.phone, user.business, user.bio)
    )
    conn.commit()
    cur.close()
    return {"message": "Account created successfully!"}

# 2. Login Api
@app.post("/login")
def login(user: UserLogin, conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT id, password_hash FROM users WHERE email = %s", (user.email,))
    db_user = cur.fetchone()
    cur.close()

    if not db_user or not pwd_context.verify(user.password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = jwt.encode({
        "user_id": db_user["id"],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }, SECRET_KEY, algorithm=ALGORITHM)

    return {"access_token": token, "token_type": "bearer"}

# 3. Profile fetch api
@app.get("/profile")
def get_profile(user_id: int = Depends(get_current_user_id), conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute(
        "SELECT full_name, email, phone, business, bio, created_at FROM users WHERE id = %s",
        (user_id,)
    )
    profile = cur.fetchone()
    cur.close()

    if not profile:
        raise HTTPException(status_code=404, detail="User not found")

    return profile


#profile updated
class ProfileUpdate(BaseModel):
    full_name: str
    phone: str = ""
    business: str = ""
    bio: str = ""

@app.put("/profile")
def update_profile(data: ProfileUpdate, user_id: int = Depends(get_current_user_id), conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE users 
        SET full_name = %s, phone = %s, business = %s, bio = %s 
        WHERE id = %s
        """,
        (data.full_name, data.phone, data.business, data.bio, user_id)
    )
    conn.commit()
    cur.close()
    return {"message": "Profile updated successfully!"}


# 4. Forgot Password API
class ResetPasswordRequest(BaseModel):
    email: EmailStr
    new_password: str

class DeleteAccountRequest(BaseModel):
    password: str


@app.put("/reset-password")
def reset_password(data: ResetPasswordRequest, conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = %s", (data.email,))
    db_user = cur.fetchone()
    
    if not db_user:
        cur.close()
        raise HTTPException(status_code=404, detail="No account found with this email.")
    
    hashed_pw = pwd_context.hash(data.new_password)
    cur.execute(
        "UPDATE users SET password_hash = %s WHERE email = %s",
        (hashed_pw, data.email)
    )
    conn.commit()
    cur.close()
    return {"message": "Password updated successfully!"}


# 5. Delete Account API (JWT Token se secure)
@app.delete("/delete-account")
def delete_account(user_id: int = Depends(get_current_user_id), conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE id = %s", (user_id,))
    db_user = cur.fetchone()
    
    if not db_user:
        cur.close()
        raise HTTPException(status_code=404, detail="User not found.")
    
    cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
    conn.commit()
    cur.close()
    return {"message": "Account permanently deleted."}
