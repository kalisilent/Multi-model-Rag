import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    # Groq Reasoning Engine (Llama 3.3)
    GROQ_API_KEY = os.getenv("GROQ_API_KEY")
    GROQ_MODEL = "llama-3.3-70b-versatile"
    GROQ_FALLBACK_API_KEY = os.getenv("GROQ_FALLBACK_API_KEY")
    # config.py
    PORTKEY_CONFIG_SLUG: str = os.getenv("PORTKEY_CONFIG_SLUG")
    JINA_API_KEY: str = os.getenv("JINA_API_KEY")
    # Qdrant Vector DB Settings 
    QDRANT_API_KEY = os.getenv("QDRANT_API_KEY")
    QDRANT_URL = os.getenv("QDRANT_CLUSTER_ENDPOINT")
    QDRANT_COLLECTION = "enterprise_rag"
    GROQ_SLUG: str = os.getenv("GROQ_SLUG")
    PORTKEY_API_KEY = os.getenv("PORTKEY_API_KEY")
    GROQ_SLUG_2: str = os.getenv("GROQ_SLUG_2")
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

settings = Settings()
