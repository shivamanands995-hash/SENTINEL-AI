
from fastapi import FastAPI

app = FastAPI(
    title="SENTINEL AI",
    description="AI-powered security and threat detection platform",
    version="0.1.0",
)


@app.get("/")
async def home():
    return {
        "project": "SENTINEL AI",
        "status": "operational",
        "version": "0.1.0",
        "message": "Welcome to SENTINEL AI"
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy"
    }
