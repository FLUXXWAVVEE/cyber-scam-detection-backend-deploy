from fastapi import APIRouter
from app.api.v1 import health, analyses, auth, feedback, users, admin

# Create Version 1 canonical API router
api_v1_router = APIRouter()

# Include endpoint modules under v1 prefix
api_v1_router.include_router(health.router)
api_v1_router.include_router(analyses.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(feedback.router)
api_v1_router.include_router(users.router)
api_v1_router.include_router(admin.router)

# Create compatibility/alias API router
compatibility_router = APIRouter()

# Register the exact same route modules on the compatibility wrapper
compatibility_router.include_router(health.router)
compatibility_router.include_router(analyses.router)
compatibility_router.include_router(auth.router)
compatibility_router.include_router(feedback.router)
compatibility_router.include_router(users.router)
compatibility_router.include_router(admin.router)
