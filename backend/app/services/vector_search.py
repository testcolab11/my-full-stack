"""
Vector Search Service - pgvector integration for semantic search with clearance filtering.

Implements clearance-aware semantic search over documents.
"""

import json
from typing import Optional
from uuid import UUID

import hashlib
try:
    from pgvector.sqlalchemy import Vector
    PGVECTOR_AVAILABLE = True
except Exception:  # pragma: no cover - allow running without pgvector installed
    import sqlalchemy as sa

    class Vector(sa.types.UserDefinedType):
        def __init__(self, dim: int = 1536):
            self.dim = dim

        def get_col_spec(self) -> str:  # type: ignore[override]
            return "vector"

        def bind_processor(self, dialect):
            def process(value):
                return value

            return process

        def result_processor(self, dialect, coltype):
            def process(value):
                return value

            return process

    PGVECTOR_AVAILABLE = False
from app.core.config import settings
from datetime import datetime, timezone
from typing import Any
from sqlmodel import Column, Field, Session, SQLModel, select


class Document(SQLModel, table=True):
    """Document with vector embeddings and classification."""
    id: UUID = Field(primary_key=True)
    title: str = Field(index=True)
    content: str
    
    # Vector embedding (1536 dimensions for OpenAI embedding)
    # Note: when `pgvector` is available, this field can be mapped to a Vector column.
    # In environments without `pgvector`, store embeddings as JSON/list (fallback).
    # For environments without `pgvector` we store embeddings as JSON string.
    embedding: str | None = Field(default=None)
    
    # Classification & Access Control
    classification: str = Field(default="UNCLASSIFIED", index=True)
    clearance_required: int = Field(
        default=1, ge=1, le=5
    )  # 1-5 clearance level
    owner_id: Optional[UUID] = None
    
    # Metadata
    tags: str = Field(default="[]")  # JSON array
    source: Optional[str] = None
    uploaded_at: str = Field(default_factory=lambda: str(datetime.now(timezone.utc)))
    updated_at: Optional[str] = None
    
    # Classification metadata
    classification_level: int = Field(default=1)  # UNCLASSIFIED
    classification_labels: str = Field(default="[]")  # JSON array


class VectorSearchService:
    """Semantic search with clearance-based filtering."""
    
    def __init__(self, session: Session):
        self.session = session
    
    def index_document(
        self,
        document_id: UUID,
        title: str,
        content: str,
        embedding: list[float],
        classification: str = "UNCLASSIFIED",
        clearance_required: int = 1,
        tags: Optional[list[str]] = None,
        source: Optional[str] = None,
    ) -> Document:
        """
        Index a document with vector embedding.
        
        Args:
            document_id: Unique document ID
            title: Document title
            content: Document content
            embedding: Vector embedding (list of floats)
            classification: Classification level name
            clearance_required: Required clearance level (1-5)
            tags: Optional tags for categorization
            source: Optional source reference
        
        Returns:
            Indexed document
        """
        # If pgvector is not available, store embedding as JSON string
        emb_to_store = None
        if embedding is None:
            emb_to_store = None
        elif PGVECTOR_AVAILABLE:
            emb_to_store = embedding
        else:
            emb_to_store = json.dumps(embedding)

        doc = Document(
            id=document_id,
            title=title,
            content=content,
            embedding=emb_to_store,
            classification=classification,
            clearance_required=clearance_required,
            tags=json.dumps(tags or []),
            source=source,
            classification_level=clearance_required,
        )
        self.session.add(doc)
        self.session.commit()
        self.session.refresh(doc)
        return doc


class DocumentEmbeddingGenerator:
    """Generate embeddings using configured provider.

    This is a placeholder / adapter that centralizes embedding generation.
    For `openai` or `azure` providers you should wire real SDK clients
    and set the corresponding env vars. For `local` provider this returns
    a deterministic hash-based pseudo-embedding for testing.
    """

    def __init__(self, provider: str | None = None):
        self.provider = provider or settings.EMBEDDING_PROVIDER

    def generate_embedding(self, text: str, dim: int = 1536) -> list[float]:
        provider = (self.provider or "local").lower()
        if provider == "openai":
            if not settings.OPENAI_API_KEY:
                raise RuntimeError("OPENAI_API_KEY not configured")
            # Placeholder: integrate OpenAI API client here
            raise NotImplementedError("OpenAI integration not implemented in this build")
        if provider == "azure":
            if not settings.AZURE_API_KEY or not settings.AZURE_ENDPOINT:
                raise RuntimeError("AZURE_API_KEY or AZURE_ENDPOINT not configured")
            # Placeholder: integrate Azure embeddings here
            raise NotImplementedError("Azure integration not implemented in this build")

        # Local deterministic pseudo-embedding (safe for offline testing)
        h = hashlib.sha256(text.encode("utf-8")).digest()
        # Expand/convert digest into float vector of requested dim
        vec: list[float] = []
        i = 0
        while len(vec) < dim:
            # cycle through digest bytes
            val = h[i % len(h)]
            vec.append((val / 255.0) * 2 - 1)  # normalize to [-1,1]
            i += 1
        return vec[:dim]
    
    def search_with_clearance(
        self,
        query_embedding: list[float],
        user_clearance: int,
        limit: int = 10,
        similarity_threshold: float = 0.5,
    ) -> list[Document]:
        """
        Search documents with clearance-based filtering.
        
        CRITICAL RULE:
        - Documents above user clearance MUST NEVER be returned
        - Clearance check happens in query, not in post-processing
        
        Args:
            query_embedding: Query vector embedding
            user_clearance: User's clearance level (1-5)
            limit: Maximum results to return
            similarity_threshold: Minimum similarity score
        
        Returns:
            List of documents user can access, ordered by relevance
        """
        # CRITICAL: Filter by clearance BEFORE returning results
        statement = (
            select(Document)
            .where(Document.clearance_required <= user_clearance)  # Clearance check
            .order_by(Document.embedding.cosine_distance(query_embedding))
            .limit(limit)
        )
        
        results = self.session.exec(statement).all()
        
        # Validate clearance again (defense in depth)
        filtered_results = [
            doc for doc in results
            if doc.clearance_required <= user_clearance
        ]
        
        return filtered_results[:limit]
    
    def search_by_classification(
        self,
        query_embedding: list[float],
        user_clearance: int,
        classifications: Optional[list[str]] = None,
        limit: int = 10,
    ) -> list[Document]:
        """
        Search documents by classification and clearance.
        
        Args:
            query_embedding: Query vector embedding
            user_clearance: User's clearance level
            classifications: Filter by specific classifications
            limit: Maximum results
        
        Returns:
            Filtered and ranked documents
        """
        statement = select(Document).where(
            Document.clearance_required <= user_clearance
        )
        
        if classifications:
            statement = statement.where(Document.classification.in_(classifications))
        
        statement = (
            statement
            .order_by(Document.embedding.cosine_distance(query_embedding))
            .limit(limit)
        )
        
        return self.session.exec(statement).all()
    
    def get_document_by_id(
        self,
        document_id: UUID,
        user_clearance: int,
    ) -> Optional[Document]:
        """
        Retrieve document if user has clearance.
        
        Args:
            document_id: Document ID
            user_clearance: User's clearance level
        
        Returns:
            Document if accessible, None otherwise
        """
        doc = self.session.get(Document, document_id)
        
        if not doc:
            return None
        
        # Clearance check
        if doc.clearance_required > user_clearance:
            return None  # Access denied - don't reveal document exists
        
        return doc
    
    def update_document_classification(
        self,
        document_id: UUID,
        new_classification: str,
        new_clearance_level: int,
    ) -> Optional[Document]:
        """
        Update document classification.
        
        AUDIT: This action should be logged.
        """
        doc = self.session.get(Document, document_id)
        
        if not doc:
            return None
        
        doc.classification = new_classification
        doc.clearance_required = new_clearance_level
        doc.classification_level = new_clearance_level
        doc.updated_at = str(datetime.now(timezone.utc))
        
        self.session.add(doc)
        self.session.commit()
        self.session.refresh(doc)
        
        return doc
    
    def delete_document(self, document_id: UUID) -> bool:
        """Delete a document."""
        doc = self.session.get(Document, document_id)
        if doc:
            self.session.delete(doc)
            self.session.commit()
            return True
        return False
    
    def get_accessible_documents(
        self,
        user_clearance: int,
        limit: int = 100,
    ) -> list[Document]:
        """Get all documents accessible to user."""
        statement = (
            select(Document)
            .where(Document.clearance_required <= user_clearance)
            .limit(limit)
        )
        return self.session.exec(statement).all()


class DocumentEmbeddingGenerator:
    """Generate embeddings for documents (placeholder for actual implementation)."""
    
    @staticmethod
    def generate_embedding(text: str) -> list[float]:
        """
        Generate embedding for text.
        
        In production, integrate with:
        - OpenAI API
        - Azure OpenAI
        - Local embeddings (sentence-transformers)
        - Hugging Face
        
        Returns a list of 1536 floats (OpenAI ada-002 dimension)
        """
        # Placeholder: return dummy embedding
        # In production, replace with actual embedding generation
        import hashlib
        
        # Create deterministic dummy embedding based on text
        hash_value = hashlib.sha256(text.encode()).hexdigest()
        seed = int(hash_value[:8], 16)
        
        import random
        random.seed(seed)
        return [random.random() for _ in range(1536)]


# Helper imports
from datetime import datetime, timezone
