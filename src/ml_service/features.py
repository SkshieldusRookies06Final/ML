"""Leak-free HTTP request feature extractor for WAF attack classification."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import unquote_plus

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import MaxAbsScaler

SQLI_PATTERN = re.compile(
    r"(?i)\b(select|union|insert|update|delete|drop|sleep|benchmark|waitfor|extractvalue|updatexml|information_schema|concat)\b|--|/\*|\*/"
)
XSS_PATTERN = re.compile(
    r"(?i)(<script|</script|onerror\s*=|onload\s*=|javascript:|alert\s*\(|<svg|<iframe|document\.cookie)"
)
CMD_PATTERN = re.compile(
    r"(?i)(;|\|\||&&|\$\(|`|/etc/passwd|/bin/sh|cmd\.exe|powershell|wget\s|curl\s|\.\./|\.\.\\)"
)
METHOD_MAP = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "HEAD": 4, "OPTIONS": 5, "PATCH": 6}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _safe_unquote(text: str) -> str:
    if "%" not in text and "+" not in text:
        return text
    try:
        once = unquote_plus(text)
        return unquote_plus(once) if "%" in once else once
    except Exception:
        return text


def _extract_texts_and_numeric(
    df: pd.DataFrame, max_chars: int = 1000, max_raw_chars: int = 16384
) -> tuple[list[str], np.ndarray]:
    """Build decoded request strings and structural/lexical features strictly from method, uri, and args."""
    texts: list[str] = []
    rows: list[list[float]] = []
    for method, uri, args in zip(
        df["method"].fillna("GET"),
        df["uri"].fillna(""),
        df["args"].fillna(""),
    ):
        raw_uri = str(uri)[:max_raw_chars]
        raw_args = str(args)[:max_raw_chars]
        decoded_uri = _safe_unquote(raw_uri)
        decoded_args = _safe_unquote(raw_args)
        full = f"{decoded_uri}?{decoded_args}" if decoded_args else decoded_uri
        texts.append(f"{method} {full[:max_chars]}")

        uri_len = float(len(decoded_uri))
        args_len = float(len(decoded_args))
        full_len = max(float(len(full)), 1.0)

        sq_count = float(full.count("'"))
        dq_count = float(full.count('"'))
        lt_gt_count = float(full.count("<") + full.count(">"))
        semi_pipe_count = float(full.count(";") + full.count("|") + full.count("&"))
        paren_count = float(full.count("(") + full.count(")"))
        pct_count = float(raw_args.count("%") + raw_uri.count("%"))
        dotdot_count = float(full.count("../") + full.count("..\\"))
        eq_count = float(decoded_args.count("="))
        amp_count = float(decoded_args.count("&"))
        space_count = float(full.count(" "))

        digit_ratio = sum(ch.isdigit() for ch in full) / full_len
        special_ratio = sum(not ch.isalnum() for ch in full) / full_len
        upper_ratio = sum(ch.isupper() for ch in full) / full_len
        entropy = _shannon_entropy((decoded_args if decoded_args else decoded_uri)[:max_chars])

        sqli_hits = float(len(SQLI_PATTERN.findall(full)))
        xss_hits = float(len(XSS_PATTERN.findall(full)))
        cmd_hits = float(len(CMD_PATTERN.findall(full)))
        method_code = float(METHOD_MAP.get(str(method).upper(), 7))

        rows.append(
            [
                method_code,
                uri_len,
                args_len,
                sq_count,
                dq_count,
                lt_gt_count,
                semi_pipe_count,
                paren_count,
                pct_count,
                dotdot_count,
                eq_count,
                amp_count,
                space_count,
                digit_ratio,
                special_ratio,
                upper_ratio,
                entropy,
                sqli_hits,
                xss_hits,
                cmd_hits,
            ]
        )
    return texts, np.asarray(rows, dtype=np.float32)


class WafFeatureExtractor:
    """Combines char-ngram TF-IDF and scaled lexical features into a CSR matrix."""

    def __init__(self, max_tfidf_features: int = 30000) -> None:
        self.vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 4),
            min_df=5,
            max_features=max_tfidf_features,
            sublinear_tf=True,
            dtype=np.float32,
        )
        self.scaler = MaxAbsScaler()

    def fit_transform(self, df: pd.DataFrame) -> sparse.csr_matrix:
        texts, x_num = _extract_texts_and_numeric(df)
        x_tfidf = self.vectorizer.fit_transform(texts)
        x_num_scaled = self.scaler.fit_transform(sparse.csr_matrix(x_num))
        return sparse.hstack([x_tfidf, x_num_scaled], format="csr")

    def transform(self, df: pd.DataFrame) -> sparse.csr_matrix:
        texts, x_num = _extract_texts_and_numeric(df)
        x_tfidf = self.vectorizer.transform(texts)
        x_num_scaled = self.scaler.transform(sparse.csr_matrix(x_num))
        return sparse.hstack([x_tfidf, x_num_scaled], format="csr")
