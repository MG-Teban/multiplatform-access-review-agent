"""
Entry point — MultiPlatform Access Review Agent.
Pipeline: Collectors → Normalizer → Analyzer → Risk Engine → Report Engine
"""
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import health_router, reports_router, review_router
from app.utils.config import settings
from app.utils.logger import setup_logging

setup_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    import logging
    logger = logging.getLogger(__name__)
    logger.info(
        "Iniciando %s v%s — entorno: %s — mock: %s",
        settings.app_name, settings.app_version,
        settings.environment, settings.use_mock,
    )
    yield
    logger.info("Apagando %s", settings.app_name)


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="""
## MultiPlatform Access Review Agent

Plataforma de auditoría de accesos multi-cloud con scoring de riesgo automático.

### Pipeline
```
Collectors → Normalizer → Analyzer → Risk Engine → Report Engine
```

### Providers
- **Azure** Entra ID — Microsoft Graph API
- **AWS** IAM — boto3
- **Google** Workspace — Admin SDK

### Risk Scoring
| Score | Nivel |
|---|---|
| 60-100 | HIGH |
| 30-59 | MEDIUM |
| 0-29 | LOW |
    """,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.environment == "development" else [],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(health_router)
app.include_router(review_router)
app.include_router(reports_router)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    import logging
    import uuid
    logger = logging.getLogger(__name__)
    error_id = str(uuid.uuid4())
    logger.error("Excepción no controlada — error_id=%s path=%s error=%s",
                 error_id, request.url.path, str(exc), exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "Error interno", "error_id": error_id},
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=settings.debug)
