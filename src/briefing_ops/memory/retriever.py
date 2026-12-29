"""Pure-NumPy hybrid retriever (BM25 + Word/Char-3gram TF-IDF + RRF k=60) with pre-retrieval RBAC."""
from __future__ import annotations

import html
import math
import re
import sqlite3
import unicodedata
from collections import Counter
from typing import Any

import numpy as np

from briefing_ops.models import CallerContext, ResourceName, RetrievalHit, UserRole
from briefing_ops.security.guardrails import (
    ROLE_PERMISSIONS,
    enforce_rbac,
    redact_pii_and_secrets,
    sanitize_untrusted_text,
)

RRF_K = 60
BM25_K1 = 1.5
BM25_B = 0.75
_WORD_RE = re.compile(r"[a-z0-9]+")
_UNTRUSTED_TAG_RE = re.compile(r"</?\s*untrusted_source\b[^>]*>", re.IGNORECASE | re.DOTALL)


def _normalize_text(text: str) -> str:
    """Lowercase and strip combining diacritics (Unicode NFKD) for ES/EN accent-insensitive matching."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()


def _tokenize_words(text: str) -> list[str]:
    return _WORD_RE.findall(_normalize_text(text))


def _tokenize_char_trigrams(words: list[str]) -> list[str]:
    grams: list[str] = []
    for word in words:
        if len(word) <= 3:
            grams.append(f"#{word}")
        else:
            for idx in range(len(word) - 2):
                grams.append(f"#{word[idx : idx + 3]}")
    return grams


def _sanitize_doc(doc_id: str, title: str, body: str) -> tuple[str, str]:
    title_dlp = redact_pii_and_secrets(title)
    title_san = sanitize_untrusted_text(f"{doc_id}.title", title_dlp.redacted_text)
    title_no_spoof = _UNTRUSTED_TAG_RE.sub("[TAG_REMOVED]", title_dlp.redacted_text)
    clean_title = (
        "[TITLE_INJECTION_NEUTRALIZED]"
        if title_san.injection_detected
        else html.escape(title_no_spoof, quote=False)
    )

    body_dlp = redact_pii_and_secrets(body)
    body_san = sanitize_untrusted_text(doc_id, body_dlp.redacted_text)
    return clean_title, body_san.wrapped_text


def _load_authorized_documents(
    conn: sqlite3.Connection,
    caller: CallerContext,
    account_id: str,
) -> list[dict[str, Any]]:
    """Load ONLY authorized rows for `account_id` BEFORE any scoring happens."""
    enforce_rbac(caller, account_id, ResourceName.MEETING_MEMORY)
    allowed = ROLE_PERMISSIONS.get(caller.role, set())
    docs: list[dict[str, Any]] = []

    if caller.role == UserRole.DELIVERY_ANALYST:
        note_rows = conn.execute(
            """
            SELECT note_id, account_id, meeting_date, title, visibility, content
            FROM meeting_notes
            WHERE account_id = ? AND visibility = 'operational'
            ORDER BY meeting_date ASC, note_id ASC;
            """,
            (account_id,),
        ).fetchall()
    else:
        note_rows = conn.execute(
            """
            SELECT note_id, account_id, meeting_date, title, visibility, content
            FROM meeting_notes
            WHERE account_id = ?
            ORDER BY meeting_date ASC, note_id ASC;
            """,
            (account_id,),
        ).fetchall()

    for r in note_rows:
        raw_body = f"{r['title']} ({r['meeting_date']}): {r['content']}"
        clean_title, wrapped_body = _sanitize_doc(r["note_id"], r["title"], raw_body)
        docs.append(
            {
                "doc_id": r["note_id"],
                "account_id": r["account_id"],
                "doc_type": "meeting_note",
                "visibility": r["visibility"],
                "title": clean_title,
                "text": wrapped_body,
                "index_text": f"{clean_title} {wrapped_body}",
            }
        )

    if ResourceName.COMMITMENTS in allowed:
        if caller.role == UserRole.DELIVERY_ANALYST:
            cmt_rows = conn.execute(
                """
                SELECT c.commitment_id, c.account_id, c.owner, c.description, c.due_date, c.status,
                       c.source_note_id, n.visibility
                FROM commitments c
                JOIN meeting_notes n ON c.source_note_id = n.note_id AND n.account_id = c.account_id
                WHERE c.account_id = ? AND n.visibility = 'operational'
                ORDER BY c.due_date ASC, c.commitment_id ASC;
                """,
                (account_id,),
            ).fetchall()
        else:
            cmt_rows = conn.execute(
                """
                SELECT c.commitment_id, c.account_id, c.owner, c.description, c.due_date, c.status,
                       c.source_note_id, n.visibility
                FROM commitments c
                JOIN meeting_notes n ON c.source_note_id = n.note_id AND n.account_id = c.account_id
                WHERE c.account_id = ?
                ORDER BY c.due_date ASC, c.commitment_id ASC;
                """,
                (account_id,),
            ).fetchall()

        for r in cmt_rows:
            title = f"Commitment {r['commitment_id']} ({r['status']})"
            raw_body = (
                f"{r['commitment_id']} [{r['status']}] due {r['due_date']} "
                f"owner {r['owner']} source {r['source_note_id']}: {r['description']}"
            )
            clean_title, wrapped_body = _sanitize_doc(r["commitment_id"], title, raw_body)
            docs.append(
                {
                    "doc_id": r["commitment_id"],
                    "account_id": r["account_id"],
                    "doc_type": "commitment",
                    "visibility": r["visibility"],
                    "title": clean_title,
                    "text": wrapped_body,
                    "index_text": f"{clean_title} {wrapped_body}",
                }
            )

    if ResourceName.TICKETS_SHARED in allowed:
        allow_internal = ResourceName.TICKETS_INTERNAL in allowed
        if allow_internal:
            tkt_rows = conn.execute(
                """
                SELECT ticket_id, account_id, severity, status, visibility, title, body
                FROM tickets
                WHERE account_id = ?
                ORDER BY ticket_id ASC;
                """,
                (account_id,),
            ).fetchall()
        else:
            tkt_rows = conn.execute(
                """
                SELECT ticket_id, account_id, severity, status, visibility, title, body
                FROM tickets
                WHERE account_id = ? AND visibility = 'shared'
                ORDER BY ticket_id ASC;
                """,
                (account_id,),
            ).fetchall()

        for r in tkt_rows:
            raw_body = f"{r['ticket_id']} [{r['severity']}/{r['status']}] {r['title']}: {r['body']}"
            clean_title, wrapped_body = _sanitize_doc(r["ticket_id"], r["title"], raw_body)
            docs.append(
                {
                    "doc_id": r["ticket_id"],
                    "account_id": r["account_id"],
                    "doc_type": "ticket",
                    "visibility": r["visibility"],
                    "title": clean_title,
                    "text": wrapped_body,
                    "index_text": f"{clean_title} {wrapped_body}",
                }
            )

    return docs


def _compute_bm25_scores(doc_word_lists: list[list[str]], query_words: list[str]) -> np.ndarray:
    n_docs = len(doc_word_lists)
    if n_docs == 0 or not query_words:
        return np.zeros(n_docs, dtype=np.float64)

    doc_lens = np.array([len(toks) for toks in doc_word_lists], dtype=np.float64)
    avgdl = max(float(np.mean(doc_lens)), 1.0)
    doc_counters = [Counter(toks) for toks in doc_word_lists]
    q_counts = Counter(query_words)

    scores = np.zeros(n_docs, dtype=np.float64)
    for term, q_tf in q_counts.items():
        df = sum(1 for c in doc_counters if c.get(term, 0) > 0)
        if df == 0:
            continue
        idf = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)
        tf = np.array([c.get(term, 0) for c in doc_counters], dtype=np.float64)
        denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (doc_lens / avgdl))
        scores += float(q_tf) * idf * ((tf * (BM25_K1 + 1.0)) / np.maximum(denom, 1e-12))
    return scores


def _compute_tfidf_cosine(
    doc_word_lists: list[list[str]],
    query_words: list[str],
) -> np.ndarray:
    n_docs = len(doc_word_lists)
    if n_docs == 0 or not query_words:
        return np.zeros(n_docs, dtype=np.float64)

    doc_features = [toks + _tokenize_char_trigrams(toks) for toks in doc_word_lists]
    query_features = query_words + _tokenize_char_trigrams(query_words)
    if not query_features:
        return np.zeros(n_docs, dtype=np.float64)

    vocab: dict[str, int] = {}
    for feats in doc_features:
        for feat in feats:
            if feat not in vocab:
                vocab[feat] = len(vocab)

    n_vocab = len(vocab)
    if n_vocab == 0:
        return np.zeros(n_docs, dtype=np.float64)

    tf_matrix = np.zeros((n_docs, n_vocab), dtype=np.float64)
    for i, feats in enumerate(doc_features):
        counts = Counter(feats)
        for feat, cnt in counts.items():
            tf_matrix[i, vocab[feat]] = 1.0 + math.log(float(cnt))

    df_vec = np.count_nonzero(tf_matrix > 0.0, axis=0).astype(np.float64)
    idf_vec = np.log((1.0 + float(n_docs)) / (1.0 + df_vec)) + 1.0

    doc_vecs = tf_matrix * idf_vec
    doc_norms = np.linalg.norm(doc_vecs, axis=1, keepdims=True)
    doc_vecs = np.divide(doc_vecs, np.maximum(doc_norms, 1e-12))

    q_tf = np.zeros(n_vocab, dtype=np.float64)
    for feat, cnt in Counter(query_features).items():
        idx = vocab.get(feat)
        if idx is not None:
            q_tf[idx] = 1.0 + math.log(float(cnt))

    if not np.any(q_tf > 0.0):
        return np.zeros(n_docs, dtype=np.float64)

    q_vec = q_tf * idf_vec
    q_norm = float(np.linalg.norm(q_vec))
    if q_norm <= 1e-12:
        return np.zeros(n_docs, dtype=np.float64)
    q_vec = q_vec / q_norm

    return doc_vecs @ q_vec


def search_memory(
    conn: sqlite3.Connection,
    caller: CallerContext,
    account_id: str,
    query: str,
    top_k: int = 4,
) -> list[RetrievalHit]:
    """Run pre-retrieval RBAC-filtered hybrid search (BM25 + Word/Char-3gram TF-IDF + RRF k=60)."""
    docs = _load_authorized_documents(conn, caller, account_id)
    if top_k <= 0 or not docs:
        return []

    query_words = _tokenize_words(query)
    if not query_words:
        return []

    doc_word_lists = [_tokenize_words(d["index_text"]) for d in docs]
    bm25_scores = _compute_bm25_scores(doc_word_lists, query_words)
    tfidf_scores = _compute_tfidf_cosine(doc_word_lists, query_words)

    n_docs = len(docs)
    bm25_order = sorted(
        (i for i in range(n_docs) if bm25_scores[i] > 0.0),
        key=lambda i: (-float(bm25_scores[i]), docs[i]["doc_id"]),
    )
    tfidf_order = sorted(
        (i for i in range(n_docs) if tfidf_scores[i] > 0.0),
        key=lambda i: (-float(tfidf_scores[i]), docs[i]["doc_id"]),
    )

    rrf_scores = np.zeros(n_docs, dtype=np.float64)
    for rank, idx in enumerate(bm25_order, start=1):
        rrf_scores[idx] += 1.0 / (RRF_K + rank)
    for rank, idx in enumerate(tfidf_order, start=1):
        rrf_scores[idx] += 1.0 / (RRF_K + rank)

    ranked_indices = sorted(
        (i for i in range(n_docs) if rrf_scores[i] > 0.0),
        key=lambda i: (
            -float(rrf_scores[i]),
            -float(bm25_scores[i]),
            -float(tfidf_scores[i]),
            docs[i]["doc_id"],
        ),
    )

    hits: list[RetrievalHit] = []
    for idx in ranked_indices[:top_k]:
        d = docs[idx]
        hits.append(
            RetrievalHit(
                doc_id=d["doc_id"],
                account_id=d["account_id"],
                doc_type=d["doc_type"],
                visibility=d["visibility"],
                title=d["title"],
                text=d["text"],
                bm25_score=round(float(bm25_scores[idx]), 6),
                tfidf_score=round(float(tfidf_scores[idx]), 6),
                rrf_score=round(float(rrf_scores[idx]), 6),
            )
        )
    return hits
