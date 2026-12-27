from fastapi import FastAPI, HTTPException, Query,  Request

from sentinel.events import SecurityEvent

from sentinel.storage import (
    initialize_database,
    save_event,
    get_all_events,
    get_event_by_id,
    save_prediction,
    get_all_predictions,
    save_ip_activity,
    get_all_ip_activity,
)
from sentinel.ml.predictor import predict_threat
from pydantic import BaseModel, Field

app = FastAPI(
    title="SENTINEL AI",
    description="AI-powered security and threat detection platform",
    version="0.1.0",
)
initialize_database()
class ThreatPredictionRequest(BaseModel):
    severity_score: int = Field(ge=1, le=4)
    failed_login_count: int = Field(ge=0)
    unique_ip_count: int = Field(ge=1)
    unusual_hour: int = Field(ge=0, le=1)

class IPActivityRequest(BaseModel):
    event_type: str = Field(min_length=1, max_length=100)
    failed_login_count: int = Field(ge=0)
    severity: str
    description: str = Field(min_length=1, max_length=1000)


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



@app.post("/api/v1/events", status_code=201)
async def ingest_event(event: SecurityEvent):
    saved_event = save_event(event)

    return {
        "message": "Security event stored successfully",
        "event": saved_event
    }


@app.get("/api/v1/events")
async def retrieve_events(
    severity: str | None = Query(
        default=None,
        pattern="^(low|medium|high|critical)$"
    )
):
    events = get_all_events(severity)

    return {
        "total": len(events),
        "events": events
    }


@app.get("/api/v1/events/{event_id}")
async def retrieve_event(event_id: str):
    event = get_event_by_id(event_id)

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Security event not found"
        )

    return event

    

@app.post("/api/v1/predict")
async def predict_security_threat(
    request: ThreatPredictionRequest
):
    try:
        result = predict_threat(
            severity_score=request.severity_score,
            failed_login_count=request.failed_login_count,
            unique_ip_count=request.unique_ip_count,
            unusual_hour=request.unusual_hour,
        )

        saved_prediction = save_prediction(
            severity_score=request.severity_score,
            failed_login_count=request.failed_login_count,
            unique_ip_count=request.unique_ip_count,
            unusual_hour=request.unusual_hour,
            prediction=result["prediction"],
            confidence=result["confidence"],
        )

        return {
            "message": "Threat prediction completed and saved",
            "result": saved_prediction
        }

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail=str(error)
        )

@app.get("/api/v1/predictions")
async def retrieve_predictions():
    predictions = get_all_predictions()

    return {
        "total": len(predictions),
        "predictions": predictions
    }

@app.post("/api/v1/ip-activity")
def create_ip_activity(
    activity: IPActivityRequest,
    request: Request
):
    client_ip = request.client.host if request.client else "unknown"

    if activity.severity not in ["low", "medium", "high", "critical"]:
        raise HTTPException(
            status_code=422,
            detail="Invalid severity level"
        )

    saved_activity = save_ip_activity(
        source_ip=client_ip,
        event_type=activity.event_type,
        failed_login_count=activity.failed_login_count,
        severity=activity.severity,
        description=activity.description,
    )

    return {
        "message": "IP activity recorded successfully",
        "activity": saved_activity
    }


@app.get("/api/v1/ip-activity")
def get_ip_activity():
    activities = get_all_ip_activity()

    return {
        "total": len(activities),
        "activities": activities
    }
