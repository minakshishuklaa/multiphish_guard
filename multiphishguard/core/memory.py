"""
core/memory.py — FAISS-based embedding cache (avoid reprocessing similar emails)
"""
import os
import json
import uuid
import numpy as np
from pathlib import Path
from loguru import logger
from sentence_transformers import SentenceTransformer

try:
    import faiss
    FAISS_AVAILABLE = True
except ImportError:
    FAISS_AVAILABLE = False
    logger.warning("faiss-cpu not installed. Memory cache disabled.")

from core.config import get_settings
from core.schemas import PreprocessedEmail, FinalOutput, MemoryEntry


class MemoryStore:
    """FAISS vector store for caching email analysis results."""

    def __init__(self):
        self.settings = get_settings()
        self.model = SentenceTransformer(self.settings.embedding_model)
        self.dimension = 384  # all-MiniLM-L6-v2 output dim
        self.index = None
        self.metadata: list[dict] = []
        self.threshold = self.settings.faiss_similarity_threshold
        self._init_index()

    def _init_index(self):
        if not FAISS_AVAILABLE:
            return
        index_path = self.settings.faiss_index_path
        meta_path = self.settings.faiss_metadata_path

        if os.path.exists(index_path) and os.path.exists(meta_path):
            logger.info("Loading existing FAISS index...")
            self.index = faiss.read_index(index_path)
            with open(meta_path, "r") as f:
                self.metadata = json.load(f)
        else:
            logger.info("Creating new FAISS index...")
            Path(index_path).parent.mkdir(parents=True, exist_ok=True)
            self.index = faiss.IndexFlatIP(self.dimension)  # Inner product (cosine after normalize)

    def embed(self, text: str) -> np.ndarray:
        vec = self.model.encode([text], normalize_embeddings=True)
        return vec.astype("float32")

    def check_cache(self, email: PreprocessedEmail) -> tuple[bool, FinalOutput | None]:
        """Return (hit, cached_result). Embeds email and searches FAISS."""
        if not FAISS_AVAILABLE or self.index is None or self.index.ntotal == 0:
            return False, None

        query_text = email.clean_text + " " + " ".join(email.urls[:5])
        vec = self.embed(query_text)
        email.embedding = vec[0].tolist()

        D, I = self.index.search(vec, k=1)
        similarity = float(D[0][0])
        idx = int(I[0][0])

        if similarity >= self.threshold and 0 <= idx < len(self.metadata):
            logger.info(f"Cache HIT (similarity={similarity:.3f})")
            cached = self.metadata[idx]
            result = FinalOutput(**cached["output"])
            result.from_cache = True
            return True, result

        logger.debug(f"Cache MISS (best similarity={similarity:.3f})")
        # Store embedding for later update
        email.embedding = vec[0].tolist()
        return False, None

    def update(self, email: PreprocessedEmail, output: FinalOutput):
        """Store new result in FAISS index."""
        if not FAISS_AVAILABLE or self.index is None:
            return

        if email.embedding is None:
            query_text = email.clean_text + " " + " ".join(email.urls[:5])
            vec = self.embed(query_text)
            email.embedding = vec[0].tolist()

        vec = np.array([email.embedding], dtype="float32")
        self.index.add(vec)
        self.metadata.append({
            "email_id": output.email_id or str(uuid.uuid4()),
            "output": output.model_dump(),
        })
        self._save()
        logger.debug(f"Memory updated. Total entries: {self.index.ntotal}")

    def _save(self):
        if not FAISS_AVAILABLE:
            return
        faiss.write_index(self.index, self.settings.faiss_index_path)
        with open(self.settings.faiss_metadata_path, "w") as f:
            json.dump(self.metadata, f)
