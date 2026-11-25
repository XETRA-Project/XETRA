"""
사건 API 단독 실행용 (C의 FastAPI 앱이 생기기 전까지)

  uvicorn api.main:app --reload --port 8000
  → http://localhost:8000/docs 에서 API 직접 시험 가능
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import incidents

app = FastAPI(title="XETRA API")
app.add_middleware(  # 개발 중 React(5173)에서 호출 허용
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET", "PATCH"],
    allow_headers=["*"],
)
app.include_router(incidents.router)


@app.get("/api/health")
def health():
    return {"ok": True}
