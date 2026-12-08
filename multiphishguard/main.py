"""
main.py — Run MultiPhishGuard API server
"""
import uvicorn
from core.config import get_settings


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "api.app:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=False,
        log_level=settings.log_level.lower(),
    )
