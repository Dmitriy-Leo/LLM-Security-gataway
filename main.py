from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import router
from database import init_db, create_model,create_user
from security import initialize_security_rules
from initial_mask import init_masking_rules, init_masking_settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    initialize_security_rules()
    init_masking_rules()
    init_masking_settings()
    create_model("gpt", "openrouter")
    create_model("llama", "gigachat")
    create_user("veil-demo", "Veil Demo")
    yield


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router.api_router)