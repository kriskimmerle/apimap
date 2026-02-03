"""Example FastAPI application with various security patterns."""

from fastapi import FastAPI, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel

app = FastAPI()


# Auth dependencies
def get_current_user():
    pass

def get_api_key():
    pass


# Models
class UserCreate(BaseModel):
    name: str
    email: str

class UserResponse(BaseModel):
    id: int
    name: str
    email: str


# Public endpoints
@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/token")
def get_token(username: str, password: str):
    return {"access_token": "..."}


# Protected + validated endpoints (good)
@app.get("/api/users", response_model=list[UserResponse], tags=["users"])
def list_users(user=Depends(get_current_user)):
    return []


@app.post("/api/users", response_model=UserResponse, tags=["users"])
def create_user(user_data: UserCreate, current_user=Depends(get_current_user)):
    return {"id": 1, **user_data.dict()}


@app.get("/api/users/{user_id}", response_model=UserResponse, tags=["users"])
def get_user(user_id: int, user=Depends(get_current_user)):
    return {"id": user_id, "name": "test", "email": "test@example.com"}


# PROBLEM: No auth
@app.get("/api/reports")
def get_reports():
    return {"reports": []}


# PROBLEM: No validation on POST
@app.post("/api/comments")
def create_comment(user=Depends(get_current_user)):
    return {"id": 1}


# PROBLEM: Admin without auth
@app.get("/admin/stats")
def admin_stats():
    return {"stats": {}}


# PROBLEM: No response model, no auth
@app.put("/api/config")
def update_config():
    return {"updated": True}


# Deprecated endpoint
@app.get("/api/v1/items", deprecated=True)
def old_items(user=Depends(get_current_user)):
    return []


# File upload
@app.post("/api/upload")
def upload_file(file: UploadFile = File(...), user=Depends(get_current_user)):
    return {"filename": file.filename}
