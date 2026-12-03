import azure.functions as func
import logging
import os
import json
import uuid
import pyodbc
import requests
import re
import base64
import hashlib
import hmac
import secrets
import time
import threading
import html
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, unquote, quote
from azure.storage.blob import (
    BlobServiceClient,
    generate_blob_sas,
    BlobSasPermissions,
)

app = func.FunctionApp()

_GHL_FIELD_MAP_CACHE = None

GHL_CLIENT_SUBMISSION_TAG = os.getenv(
    "GHL_CLIENT_SUBMISSION_TAG",
    "client-submission-received",
).strip() or "client-submission-received"

GHL_CLIENT_SUBMISSION_WORKFLOW_ID = os.getenv(
    "GHL_CLIENT_SUBMISSION_WORKFLOW_ID",
    "",
).strip()

GHL_PASSWORD_CHANGED_TAG = os.getenv(
    "GHL_PASSWORD_CHANGED_TAG",
    "client-password-changed",
).strip() or "client-password-changed"

GHL_REFERRER_ACCOUNT_CREATED_TAG = os.getenv(
    "GHL_REFERRER_ACCOUNT_CREATED_TAG", "referrer-account-created"
).strip() or "referrer-account-created"

GHL_REFERRAL_SUBMITTED_TAG = os.getenv(
    "GHL_REFERRAL_SUBMITTED_TAG", "referral-submission-received"
).strip() or "referral-submission-received"

GHL_COBORROWER_SUBMISSION_TAG = os.getenv(
    "GHL_COBORROWER_SUBMISSION_TAG", "co-borrower-submission-received"
).strip() or "co-borrower-submission-received"

PASSWORD_HASH_ITERATIONS = int(
    os.getenv("PASSWORD_HASH_ITERATIONS", "310000")
)

TRANSACTION_DOCUMENTS = {
    "alt_doc": [
        "bas-from-ato-portal",
        "business-banking-statements",
        "id",
        "passport",
        "last-6-months-mortgage-statements",
        "council-rates-notice",
    ],
    "full_doc": [
        "payslip",
        "management-reports-financial-statements",
        "group-certificate-payment-summary",
        "id",
        "passport",
        "company-tax-returns",
        "individual-tax-returns",
        "last-6-months-mortgage-statements",
        "council-rates-notice",
    ],
}

DOCUMENT_LABELS = {
    "bas-from-ato-portal": "BAS from ATO Portal",
    "business-banking-statements": "Business Banking Statements",
    "id": "Driver license",
    "passport": "Passport",
    "payslip": "Payslip",
    "management-reports-financial-statements": "Management Reports / Financial Statements",
    "group-certificate-payment-summary": "Group Certificate / Payment Summary",
    "company-tax-returns": "Company Tax Returns",
    "individual-tax-returns": "Individual Tax Returns",
    "last-6-months-mortgage-statements": "Last 6 Months Mortgage Statements",
    "council-rates-notice": "Council Rates Notice",
}

DOCUMENT_INTELLIGENCE_ENDPOINT = os.getenv(
    "DOCUMENT_INTELLIGENCE_ENDPOINT",
    "",
).strip().rstrip("/")
DOCUMENT_INTELLIGENCE_KEY = os.getenv(
    "DOCUMENT_INTELLIGENCE_KEY",
    "",
).strip()
DOCUMENT_INTELLIGENCE_API_VERSION = os.getenv(
    "DOCUMENT_INTELLIGENCE_API_VERSION",
    "2024-11-30",
).strip() or "2024-11-30"
DOCUMENT_INTELLIGENCE_CLASSIFIER_ID = os.getenv(
    "DOCUMENT_INTELLIGENCE_CLASSIFIER_ID",
    "",
).strip()
DOCUMENT_COMPARISON_TIMEOUT_SECONDS = max(
    30,
    int(os.getenv("DOCUMENT_COMPARISON_TIMEOUT_SECONDS", "120")),
)

DOCUMENT_TYPE_KEYWORDS = {
    "payslip": [
        "payslip", "pay slip", "pay period", "gross pay", "net pay",
        "earnings", "deductions", "employer", "employee",
    ],
    "id": [
        "driver licence", "driver license", "identity", "date of birth",
        "licence number", "license number", "expiry", "address",
    ],
    "passport": [
        "passport", "nationality", "date of birth", "date of expiry",
        "place of birth", "passport number", "issuing authority",
    ],
    "bas-from-ato-portal": [
        "business activity statement", "australian taxation office", "ato",
        "gst", "pay as you go", "activity statement",
    ],
    "business-banking-statements": [
        "bank statement", "account number", "opening balance",
        "closing balance", "debit", "credit", "transaction",
    ],
    "management-reports-financial-statements": [
        "financial statements", "balance sheet", "profit and loss",
        "income statement", "assets", "liabilities", "equity",
    ],
    "group-certificate-payment-summary": [
        "payment summary", "income statement", "gross payments",
        "tax withheld", "payer", "payee", "financial year",
    ],
    "company-tax-returns": [
        "company tax return", "taxable income", "income tax",
        "australian taxation office", "abn", "financial year",
    ],
    "individual-tax-returns": [
        "individual tax return", "taxable income", "income tax",
        "australian taxation office", "tax file number", "financial year",
    ],
    "last-6-months-mortgage-statements": [
        "mortgage statement", "home loan", "loan account", "interest rate",
        "repayment", "principal", "outstanding balance",
    ],
    "council-rates-notice": [
        "rates notice", "council", "property", "valuation", "rateable",
        "assessment number", "amount due",
    ],
}

DOCUMENT_COMPARISON_STOP_WORDS = {
    "and", "are", "for", "from", "has", "have", "into", "not", "of",
    "on", "or", "the", "this", "to", "was", "were", "will", "with",
}


GHL_CUSTOM_FIELD_CONFIG = {
    "GHL_CUSTOM_FIELD_CLIENT_ID": ["client_id", "unique_id"],
    "GHL_CUSTOM_FIELD_DOCUMENT_STATUS": ["document_status"],
    "GHL_CUSTOM_FIELD_MISSING_DOCUMENTS": ["missing_documents"],
    "GHL_CUSTOM_FIELD_REQUIRED_DOCUMENTS": [
        "required_documents",
        "required_document_list",
        "documents_required",
    ],
    "GHL_APPLICATION_SOURCE_FIELD": ["application_source"],
    "GHL_CLASSIFICATION_FIELD": ["classification_type"],
    "GHL_BORROWER_FIELD": ["borrower_type"],
    "GHL_OBJECTIVE_FIELD": ["objective"],
    "GHL_LOAN_TYPE_FIELD": ["loan_type"],
    "GHL_PURPOSE_FIELD": ["purpose"],
    "GHL_TRANSACTION_FIELD": ["transaction_type"],
    "GHL_WITH_BORROWERS_GUARANTORS_FIELD": [
        "with_borrowers__guarantors",
        "with_borrowers_guarantors",
        "with_borrowers_guarantors?",
    ],
    "GHL_SETTLEMENT_FIELD": [
        "anticipated_settlement_date",
        "settlement_date",
    ],
    "GHL_REFERRER_FIRST_NAME_FIELD": ["referrer_first_name"],
    "GHL_REFERRER_MIDDLE_NAME_FIELD": ["referrer_middle_name"],
    "GHL_REFERRER_LAST_NAME_FIELD": ["referrer_last_name"],
    "GHL_REFERRER_PHONE_FIELD": ["referrer_phone", "referrer_mobile"],
    "GHL_REFERRER_EMAIL_FIELD": ["referrer_email"],
    "GHL_REFERRER_ID_FIELD": ["referrer_id", "rf_id"],
    "GHL_REFERRER_CODE_FIELD": ["unique_referrer_code", "referral_code"],
    "GHL_REFERRED_CLIENT_NAME_FIELD": ["referred_client_name", "client_name"],
}

REQUIRED_INTAKE_FIELDS = {
    "firstName": "First name",
    "lastName": "Last name",
    "email": "Email",
    "phone": "Phone number",
    "source": "Source",
    "classificationType": "Classification type",
    "borrowerType": "Borrower type",
    "objective": "Objective",
    "loanType": "Loan Type",
    "purpose": "Purpose",
    "transactionType": "Transaction type",
    "anticipatedSettlementDate": "Anticipated Settlement Date",
}

ALL_SUPPORTED_DOCUMENT_TYPES = sorted({
    document_type
    for document_types in TRANSACTION_DOCUMENTS.values()
    for document_type in document_types
})

SIMPLIFIED_INTAKE_FIELDS = {
    "firstName": "First name",
    "lastName": "Last name",
    "email": "Email",
    "phone": "Phone number",
    "source": "Source",
    "borrowerType": "Borrower type",
    "transactionType": "Financial statements availability",
    "withBorrowersGuarantors": "Co-borrower selection",
    "clientNeedsObjectives": "Objective / Tell us your story",
    "hasProperty": "Property ownership",
    "isSelfEmployed": "Self-employment status",
    "hasTaxReturn": "Tax return availability",
}

REFERRAL_INTAKE_FIELDS = {
    "referrerProfession": "Referrer profession",
    "dpnIssues": "DPN issues",
    "isClientCompliant": "Client compliance",
}

LEAD_TYPE_LABELS = {
    "business_owner": "Business Owner",
    "business-owner": "Business Owner",
    "business owner": "Business Owner",
    "broker": "Broker",
    "referral": "Referral",
    "direct-client": "Direct Client",
    "direct client": "Direct Client",
    "referrer": "Referrer",
}


def add_cors(response: func.HttpResponse) -> func.HttpResponse:
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


def get_sql_connection(query_timeout=None):
    conn_str = (
        "DRIVER={ODBC Driver 18 for SQL Server};"
        f"SERVER={os.getenv('SQL_SERVER')};"
        f"DATABASE={os.getenv('SQL_DATABASE')};"
        f"UID={os.getenv('SQL_USERNAME')};"
        f"PWD={os.getenv('SQL_PASSWORD')};"
        "Encrypt=yes;"
        "TrustServerCertificate=no;"
        "Connection Timeout=30;"
    )
    conn = pyodbc.connect(conn_str)
    if query_timeout is not None:
        try:
            conn.timeout = query_timeout
        except Exception:
            conn.close()
            raise
    return conn


def close_sql_resources(cursor, conn):
    """Attempt both closes even when a failed driver operation breaks cleanup."""
    for resource in (cursor, conn):
        if resource is not None:
            try:
                resource.close()
            except Exception:
                logging.exception("SQL resource cleanup failed.")


_notification_reconcile_lock = threading.Lock()
_notification_reconciled_at = None


def refresh_notification_records(conn, cursor):
    """Reconcile at most once per minute per worker; retry after failures."""
    global _notification_reconciled_at
    with _notification_reconcile_lock:
        if (_notification_reconciled_at is not None
                and time.monotonic() - _notification_reconciled_at < 60):
            return
        ensure_admin_notifications_table(cursor)
        reconcile_client_submission_notifications(cursor, ensure_schema=False)
        reconcile_client_document_notifications(cursor, ensure_schema=False)
        conn.commit()
        _notification_reconciled_at = time.monotonic()


def ensure_admin_notifications_table(cursor):
    """Create the shared admin notification store on older databases as needed."""
    cursor.execute("""
        IF OBJECT_ID('dbo.AdminNotifications', 'U') IS NULL
        BEGIN
            CREATE TABLE dbo.AdminNotifications (
                Id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
                ClientId INT NULL,
                UniqueId NVARCHAR(100) NULL,
                ClientName NVARCHAR(300) NULL,
                Title NVARCHAR(200) NOT NULL,
                Message NVARCHAR(1000) NOT NULL,
                NotificationType NVARCHAR(50) NOT NULL,
                DocumentType NVARCHAR(200) NULL,
                Source NVARCHAR(100) NULL,
                RedirectTo NVARCHAR(500) NULL,
                IsRead BIT NOT NULL CONSTRAINT DF_AdminNotifications_IsRead DEFAULT (0),
                CreatedAt DATETIME2 NOT NULL CONSTRAINT DF_AdminNotifications_CreatedAt DEFAULT (SYSUTCDATETIME())
            );

            CREATE INDEX IX_AdminNotifications_CreatedAt
                ON dbo.AdminNotifications (CreatedAt DESC);
        END
    """)
    cursor.execute("""
        IF COL_LENGTH('dbo.AdminNotifications', 'DocumentId') IS NULL
            ALTER TABLE dbo.AdminNotifications ADD DocumentId INT NULL
    """)


def create_admin_notification(
    cursor, *, client_id, unique_id, client_name, title, message,
    notification_type, document_type="", source="", document_id=None, redirect_to=None
):
    ensure_admin_notifications_table(cursor)
    redirect_to = redirect_to or (
        "/dashboard/client-search?"
        f"clientId={quote(str(client_id))}&uniqueId={quote(unique_id or '')}"
    )
    cursor.execute("""
        INSERT INTO AdminNotifications (
            ClientId, UniqueId, ClientName, Title, Message,
            NotificationType, DocumentType, Source, RedirectTo, IsRead, DocumentId
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    """, (
        client_id, unique_id, client_name, title, message,
        notification_type, document_type or None, source or None, redirect_to,
        document_id,
    ))


def reconcile_client_submission_notifications(cursor, ensure_schema=True):
    """Capture clients written by another/older API instance sharing this DB."""
    if ensure_schema:
        ensure_admin_notifications_table(cursor)
    cursor.execute("""
        INSERT INTO AdminNotifications (
            ClientId, UniqueId, ClientName, Title, Message,
            NotificationType, DocumentType, Source, RedirectTo, IsRead
        )
        SELECT
            c.Id,
            c.UniqueId,
            LTRIM(RTRIM(CONCAT(
                COALESCE(c.FirstName, ''), ' ',
                COALESCE(c.MiddleName, ''), ' ',
                COALESCE(c.LastName, '')
            ))),
            'New Client Submission',
            CONCAT(
                LTRIM(RTRIM(CONCAT(
                    COALESCE(c.FirstName, ''), ' ',
                    COALESCE(c.MiddleName, ''), ' ',
                    COALESCE(c.LastName, '')
                ))),
                ' submitted a new client application.'
            ),
            'client',
            NULL,
            COALESCE(NULLIF(c.Source, ''), NULLIF(c.LeadType, '')),
            CONCAT(
                '/dashboard/client-search?clientId=', c.Id,
                '&uniqueId=', COALESCE(c.UniqueId, '')
            ),
            0
        FROM Clients c
        WHERE NOT EXISTS (
            SELECT 1
            FROM AdminNotifications n
            WHERE n.ClientId = c.Id
              AND n.NotificationType = 'client'
        )
    """)


def reconcile_client_document_notifications(cursor, ensure_schema=True):
    """Capture client files saved by another/older API instance."""
    if ensure_schema:
        ensure_admin_notifications_table(cursor)
    cursor.execute("""
        INSERT INTO AdminNotifications (
            ClientId, UniqueId, ClientName, Title, Message,
            NotificationType, DocumentType, Source, RedirectTo, IsRead,
            DocumentId
        )
        SELECT
            c.Id,
            c.UniqueId,
            LTRIM(RTRIM(CONCAT(
                COALESCE(c.FirstName, ''), ' ',
                COALESCE(c.MiddleName, ''), ' ',
                COALESCE(c.LastName, '')
            ))),
            'New Document Upload',
            CONCAT(
                LTRIM(RTRIM(CONCAT(
                    COALESCE(c.FirstName, ''), ' ',
                    COALESCE(c.MiddleName, ''), ' ',
                    COALESCE(c.LastName, '')
                ))),
                ' uploaded ', COALESCE(NULLIF(d.DocumentType, ''), 'a document'),
                ' (',
                CASE
                    WHEN LOWER(COALESCE(d.Remarks, d.VerifiedBy, '')) LIKE '%admin%'
                        THEN 'Admin Upload'
                    WHEN LOWER(COALESCE(d.Remarks, d.VerifiedBy, '')) LIKE '%referrer%'
                        THEN 'Uploaded by Referrer'
                    ELSE 'Uploaded by Client'
                END,
                ').'
            ),
            'file',
            d.DocumentType,
            CASE
                WHEN LOWER(COALESCE(d.Remarks, d.VerifiedBy, '')) LIKE '%admin%'
                    THEN 'Admin Portal'
                WHEN LOWER(COALESCE(d.Remarks, d.VerifiedBy, '')) LIKE '%referrer%'
                    THEN 'Referrer Portal'
                ELSE 'Client Portal'
            END,
            CONCAT(
                '/dashboard/client-search?clientId=', c.Id,
                '&uniqueId=', COALESCE(c.UniqueId, '')
            ),
            0,
            d.Id
        FROM Documents d
        INNER JOIN Clients c ON c.Id = d.ClientId
        WHERE NOT EXISTS (
            SELECT 1
            FROM AdminNotifications n
            WHERE n.DocumentId = d.Id
        )
    """)


def calculate_loan_lvr(loan_amount, security_value):
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
    try:
        loan = Decimal(str(loan_amount).replace(",", "").replace("$", ""))
        security = Decimal(str(security_value).replace(",", "").replace("$", ""))
        if not loan.is_finite() or not security.is_finite() or loan < 0 or security <= 0:
            return None
        return float((loan / security * 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    except (InvalidOperation, ValueError, TypeError, ZeroDivisionError):
        return None


def clean_value(value):
    if not value:
        return ""

    if isinstance(value, str):
        return value.strip()

    return str(value).strip()


def normalize_phone_for_storage(value, *, allow_blank=True):
    """Normalize phone numbers once so SQL, GHL and SMS use the same value.

    phone_number() is provided by sms_integration and is imported when the
    module finishes loading. Azure invokes routes only after module loading,
    so it is safe to resolve it here at request time.
    """
    raw = clean_value(value)

    if not raw:
        if allow_blank:
            return ""
        raise ValueError("Phone number is required.")

    return phone_number(raw)


def document_intelligence_is_configured() -> bool:
    return bool(DOCUMENT_INTELLIGENCE_ENDPOINT and DOCUMENT_INTELLIGENCE_KEY)


def document_intelligence_headers(content_type=None):
    headers = {
        "Ocp-Apim-Subscription-Key": DOCUMENT_INTELLIGENCE_KEY,
    }

    if content_type:
        headers["Content-Type"] = content_type

    return headers


def wait_for_document_intelligence(operation_url: str) -> dict:
    deadline = time.monotonic() + DOCUMENT_COMPARISON_TIMEOUT_SECONDS

    while time.monotonic() < deadline:
        response = requests.get(
            operation_url,
            headers=document_intelligence_headers(),
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        status = clean_value(payload.get("status")).lower()

        if status == "succeeded":
            return payload.get("analyzeResult") or {}

        if status in {"failed", "canceled", "cancelled"}:
            error = payload.get("error") or {}
            raise RuntimeError(
                clean_value(error.get("message"))
                or "Azure Document Intelligence analysis failed."
            )

        time.sleep(1)

    raise TimeoutError(
        "Azure Document Intelligence did not finish before the comparison timeout."
    )


def analyze_document_layout(file_bytes: bytes) -> dict:
    if not document_intelligence_is_configured():
        raise RuntimeError(
            "Azure Document Intelligence endpoint and key are not configured."
        )

    analyze_url = (
        f"{DOCUMENT_INTELLIGENCE_ENDPOINT}/documentintelligence/"
        f"documentModels/prebuilt-layout:analyze"
        f"?api-version={quote(DOCUMENT_INTELLIGENCE_API_VERSION)}"
    )
    response = requests.post(
        analyze_url,
        headers=document_intelligence_headers("application/octet-stream"),
        data=file_bytes,
        timeout=60,
    )

    if response.status_code != 202:
        message = response.text
        try:
            error = response.json().get("error") or {}
            message = clean_value(error.get("message")) or message
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(
            f"Azure Document Intelligence rejected the document: {message}"
        )

    operation_url = response.headers.get("Operation-Location")

    if not operation_url:
        raise RuntimeError(
            "Azure Document Intelligence did not return an operation URL."
        )

    return wait_for_document_intelligence(operation_url)


def classify_document(file_bytes: bytes):
    if not DOCUMENT_INTELLIGENCE_CLASSIFIER_ID:
        return None

    analyze_url = (
        f"{DOCUMENT_INTELLIGENCE_ENDPOINT}/documentintelligence/"
        f"documentClassifiers/{quote(DOCUMENT_INTELLIGENCE_CLASSIFIER_ID)}:analyze"
        f"?api-version={quote(DOCUMENT_INTELLIGENCE_API_VERSION)}&splitMode=none"
    )
    response = requests.post(
        analyze_url,
        headers=document_intelligence_headers("application/octet-stream"),
        data=file_bytes,
        timeout=60,
    )

    if response.status_code != 202:
        message = response.text
        try:
            error = response.json().get("error") or {}
            message = clean_value(error.get("message")) or message
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(
            f"Azure Document Intelligence classifier rejected the document: {message}"
        )

    operation_url = response.headers.get("Operation-Location")

    if not operation_url:
        raise RuntimeError(
            "Azure Document Intelligence classifier returned no operation URL."
        )

    analyze_result = wait_for_document_intelligence(operation_url)
    documents = analyze_result.get("documents") or []

    if not documents:
        return None

    best_match = max(
        documents,
        key=lambda item: float(item.get("confidence") or 0),
    )
    return {
        "documentType": normalize_document_type(best_match.get("docType")),
        "confidence": round(float(best_match.get("confidence") or 0), 4),
    }


def download_private_blob(blob_url: str) -> bytes:
    storage_connection_string = os.getenv("STORAGE_CONNECTION_STRING")

    if not storage_connection_string:
        raise RuntimeError("Azure Blob Storage is not configured.")

    parsed_url = urlparse(blob_url)
    path_parts = parsed_url.path.lstrip("/").split("/", 1)

    if len(path_parts) != 2:
        raise ValueError("The stored Azure Blob URL is invalid.")

    container_name = unquote(path_parts[0])
    blob_name = unquote(path_parts[1])
    blob_service = BlobServiceClient.from_connection_string(
        storage_connection_string
    )
    blob_client = blob_service.get_blob_client(container_name, blob_name)
    return blob_client.download_blob().readall()


def normalize_comparison_text(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def comparison_tokens(value: str) -> set[str]:
    return {
        token
        for token in normalize_comparison_text(value).split()
        if len(token) > 2
        and token not in DOCUMENT_COMPARISON_STOP_WORDS
        and not token.isdigit()
    }


def text_similarity(client_text: str, reference_text: str) -> float:
    client_tokens = comparison_tokens(client_text)
    reference_tokens = comparison_tokens(reference_text)

    if not client_tokens or not reference_tokens:
        return 0.0

    common = client_tokens.intersection(reference_tokens)
    union = client_tokens.union(reference_tokens)
    smaller_set_size = min(len(client_tokens), len(reference_tokens))
    jaccard = len(common) / len(union) if union else 0.0
    containment = len(common) / smaller_set_size if smaller_set_size else 0.0
    return round((jaccard * 0.35) + (containment * 0.65), 4)


def document_keyword_score(document_type: str, content: str) -> tuple[float, list[str]]:
    keywords = DOCUMENT_TYPE_KEYWORDS.get(document_type, [])

    if not keywords:
        return 0.5, []

    normalized_content = normalize_comparison_text(content)
    matched_keywords = [
        keyword
        for keyword in keywords
        if normalize_comparison_text(keyword) in normalized_content
    ]
    expected_hits = min(4, len(keywords))
    score = min(1.0, len(matched_keywords) / expected_hits)
    return round(score, 4), matched_keywords


def layout_similarity(client_result: dict, reference_result: dict) -> float:
    client_pages = client_result.get("pages") or []
    reference_pages = reference_result.get("pages") or []
    client_page_count = max(1, len(client_pages))
    reference_page_count = max(1, len(reference_pages))
    page_score = min(client_page_count, reference_page_count) / max(
        client_page_count,
        reference_page_count,
    )

    client_lines = sum(len(page.get("lines") or []) for page in client_pages)
    reference_lines = sum(
        len(page.get("lines") or []) for page in reference_pages
    )

    if client_lines and reference_lines:
        line_score = min(client_lines, reference_lines) / max(
            client_lines,
            reference_lines,
        )
    else:
        line_score = page_score

    return round((page_score * 0.6) + (line_score * 0.4), 4)


def build_document_comparison(
    document_type: str,
    client_bytes: bytes,
    reference_bytes: bytes,
) -> dict:
    client_hash = hashlib.sha256(client_bytes).hexdigest()
    reference_hash = hashlib.sha256(reference_bytes).hexdigest()

    if hmac.compare_digest(client_hash, reference_hash):
        return {
            "result": "Matched",
            "confidence": 1.0,
            "exactMatch": True,
            "textSimilarity": 1.0,
            "keywordScore": 1.0,
            "layoutSimilarity": 1.0,
            "predictedDocumentType": document_type,
            "classifierConfidence": 1.0,
            "matchedKeywords": [],
            "reasons": ["The submitted file is byte-for-byte identical to the admin reference."],
            "clientContentHash": client_hash,
            "referenceContentHash": reference_hash,
        }

    client_layout = analyze_document_layout(client_bytes)
    reference_layout = analyze_document_layout(reference_bytes)
    client_text = client_layout.get("content") or ""
    reference_text = reference_layout.get("content") or ""
    overlap_score = text_similarity(client_text, reference_text)
    keyword_score, matched_keywords = document_keyword_score(
        document_type,
        client_text,
    )
    structure_score = layout_similarity(client_layout, reference_layout)
    classifier_result = classify_document(client_bytes)
    predicted_document_type = None
    classifier_confidence = None

    if classifier_result:
        predicted_document_type = classifier_result["documentType"]
        classifier_confidence = classifier_result["confidence"]
        classifier_matches = predicted_document_type == document_type
        classifier_score = (
            classifier_confidence
            if classifier_matches
            else max(0.0, 1.0 - classifier_confidence)
        )
        confidence = (
            (classifier_score * 0.65)
            + (keyword_score * 0.2)
            + (overlap_score * 0.1)
            + (structure_score * 0.05)
        )
    else:
        classifier_matches = None
        confidence = (
            (keyword_score * 0.55)
            + (overlap_score * 0.3)
            + (structure_score * 0.15)
        )

    confidence = round(min(1.0, max(0.0, confidence)), 4)
    reasons = []

    if classifier_result:
        reasons.append(
            "Classifier identified the file as "
            f"{format_document_type(predicted_document_type)} "
            f"with {round(classifier_confidence * 100)}% confidence."
        )

    if matched_keywords:
        reasons.append(
            "Expected document signals found: " + ", ".join(matched_keywords[:6]) + "."
        )
    else:
        reasons.append("No strong expected document keywords were detected.")

    reasons.append(
        f"Text/template similarity is {round(overlap_score * 100)}%; "
        f"layout similarity is {round(structure_score * 100)}%."
    )

    if (
        classifier_result
        and not classifier_matches
        and classifier_confidence >= 0.75
    ):
        result = "NotMatched"
        reasons.insert(0, "The trained classifier identified a different document type.")
    elif confidence >= 0.78 and keyword_score >= 0.5:
        result = "Matched"
    elif confidence <= 0.3 and keyword_score <= 0.25:
        result = "NotMatched"
    else:
        result = "NeedsReview"

    return {
        "result": result,
        "confidence": confidence,
        "exactMatch": False,
        "textSimilarity": overlap_score,
        "keywordScore": keyword_score,
        "layoutSimilarity": structure_score,
        "predictedDocumentType": predicted_document_type,
        "classifierConfidence": classifier_confidence,
        "matchedKeywords": matched_keywords,
        "reasons": reasons,
        "clientContentHash": client_hash,
        "referenceContentHash": reference_hash,
    }


def hash_client_password(password: str) -> str:
    if not password:
        raise ValueError("Password cannot be empty.")

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )

    return "pbkdf2_sha256${iterations}${salt}${digest}".format(
        iterations=PASSWORD_HASH_ITERATIONS,
        salt=base64.urlsafe_b64encode(salt).decode("ascii"),
        digest=base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_client_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, digest_text = stored_hash.split("$", 3)

        if algorithm != "pbkdf2_sha256":
            return False

        iterations = int(iterations_text)
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected_digest = base64.urlsafe_b64decode(digest_text.encode("ascii"))

        actual_digest = hashlib.pbkdf2_hmac(
            "sha256",
            (password or "").encode("utf-8"),
            salt,
            iterations,
        )

        return hmac.compare_digest(actual_digest, expected_digest)

    except (ValueError, TypeError):
        logging.warning("Invalid client password hash format.")
        return False


def validate_new_password(password: str) -> list[str]:
    errors = []

    if len(password or "") < 8:
        errors.append("Password must contain at least 8 characters.")

    if not re.search(r"[A-Z]", password or ""):
        errors.append("Password must contain at least one uppercase letter.")

    if not re.search(r"[a-z]", password or ""):
        errors.append("Password must contain at least one lowercase letter.")

    if not re.search(r"\d", password or ""):
        errors.append("Password must contain at least one number.")

    if not re.search(r"[^A-Za-z0-9]", password or ""):
        errors.append("Password must contain at least one special character.")

    return errors


def ensure_password_reset_tokens_table(cursor):
    cursor.execute("""
        IF OBJECT_ID('dbo.ClientPasswordResetTokens', 'U') IS NULL
        BEGIN
            CREATE TABLE dbo.ClientPasswordResetTokens (
                Id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
                ClientId INT NOT NULL,
                TokenHash CHAR(64) NOT NULL UNIQUE,
                ExpiresAt DATETIME2 NOT NULL,
                UsedAt DATETIME2 NULL,
                RequestedIp NVARCHAR(100) NULL,
                CreatedAt DATETIME2 NOT NULL
                    CONSTRAINT DF_ClientPasswordResetTokens_CreatedAt
                    DEFAULT (SYSUTCDATETIME())
            );
            CREATE INDEX IX_ClientPasswordResetTokens_ClientCreated
                ON dbo.ClientPasswordResetTokens (ClientId, CreatedAt DESC);
        END
    """)


def send_ghl_password_reset_email(contact_id, email, client_name, reset_code):
    ghl_api_base = os.getenv(
        "GHL_API_BASE", "https://services.leadconnectorhq.com"
    ).rstrip("/")
    safe_name = html.escape(clean_value(client_name) or "there")
    safe_code = html.escape(reset_code)
    message = (
        "A password reset was requested for your SBR Funding Client Portal "
        "account. Use the temporary code below as your password. "
        "The code expires in 20 minutes."
    )
    response = requests.post(
        f"{ghl_api_base}/conversations/messages",
        headers=get_ghl_headers(),
        json={
            "type": "Email",
            "contactId": contact_id,
            "emailTo": email,
            "subject": "Reset your SBR Funding Client Portal password",
            "message": f"{message}\n\nTemporary password: {reset_code}",
            "html": (
                f"<p>Hi {safe_name},</p><p>{html.escape(message)}</p>"
                "<p style=\"margin:24px 0 8px\">Temporary password:</p>"
                f"<p style=\"display:inline-block;padding:14px 22px;"
                "background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;"
                "font-family:monospace;font-size:22px;font-weight:700;"
                f"letter-spacing:3px\">{safe_code}</p>"
                "<p>Open the Client Portal, paste this code into the Password field, "
                "and sign in. You will then be required to create a new password.</p>"
                "<p>If you did not request this, you can safely ignore this email.</p>"
            ),
            "status": "pending",
        },
        timeout=30,
    )
    response.raise_for_status()
    return response.json() if response.content else {"success": True}


def none_if_empty(value):
    value = clean_value(value)
    return value if value else None


def get_form_value(form, *keys):
    for key in keys:
        value = form.get(key)
        if value not in [None, ""]:
            return clean_value(value)
    return ""


def get_optional_form_value(form, *keys):
    value = get_form_value(form, *keys)
    return value if value else None


def normalize_co_borrowers(value) -> list[dict]:
    if value in [None, ""]:
        return []

    parsed = value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            logging.warning("Invalid co-borrowers JSON payload.")
            return []

    if isinstance(parsed, dict):
        parsed = (
            parsed.get("coBorrowers")
            or parsed.get("CoBorrowers")
            or parsed.get("co_borrowers")
            or parsed.get("additionalCoBorrowers")
            or []
        )

    if not isinstance(parsed, list):
        return []

    normalized = []

    for item in parsed:
        if not isinstance(item, dict):
            continue

        first_name = clean_value(
            item.get("firstName")
            or item.get("FirstName")
            or item.get("first_name")
        )
        middle_name = clean_value(
            item.get("middleName")
            or item.get("MiddleName")
            or item.get("middle_name")
        )
        last_name = clean_value(
            item.get("lastName")
            or item.get("LastName")
            or item.get("last_name")
        )
        phone_country_code = clean_value(
            item.get("phoneCountryCode")
            or item.get("PhoneCountryCode")
            or item.get("phone_country_code")
        )
        phone = clean_value(
            item.get("phone")
            or item.get("Phone")
            or item.get("mobile")
            or item.get("Mobile")
        )
        email = clean_value(item.get("email") or item.get("Email"))

        if not any([first_name, last_name, phone, email]):
            continue

        if phone:
            try:
                phone = normalize_phone_for_storage(phone)
            except ValueError:
                logging.warning(
                    "Invalid co-borrower phone number; preserving blank value. raw=%s",
                    phone,
                )
                phone = ""

        normalized.append({
            "firstName": first_name,
            "middleName": middle_name,
            "lastName": last_name,
            "phoneCountryCode": phone_country_code,
            "phone": phone,
            "email": email,
        })

    return normalized


def get_client_co_borrowers(cursor, client_id: int) -> list[dict]:
    if not client_id:
        return []

    cursor.execute("""
        SELECT
            FirstName,
            MiddleName,
            LastName,
            PhoneCountryCode,
            Phone,
            Email
        FROM dbo.ClientCoBorrowers
        WHERE ClientId = ?
        ORDER BY SortOrder, Id
    """, client_id)

    return [
        {
            "firstName": clean_value(row.FirstName),
            "middleName": clean_value(row.MiddleName),
            "lastName": clean_value(row.LastName),
            "phoneCountryCode": clean_value(row.PhoneCountryCode),
            "phone": clean_value(row.Phone),
            "email": clean_value(row.Email),
        }
        for row in cursor.fetchall()
    ]


def replace_client_co_borrowers(
    cursor,
    client_id: int,
    co_borrowers: list[dict],
) -> None:
    cursor.execute(
        "DELETE FROM dbo.ClientCoBorrowers WHERE ClientId = ?",
        client_id,
    )

    for sort_order, co_borrower in enumerate(co_borrowers, start=1):
        cursor.execute("""
            INSERT INTO dbo.ClientCoBorrowers (
                ClientId,
                SortOrder,
                FirstName,
                MiddleName,
                LastName,
                PhoneCountryCode,
                Phone,
                Email
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            client_id,
            sort_order,
            co_borrower.get("firstName", ""),
            co_borrower.get("middleName", ""),
            co_borrower.get("lastName", ""),
            co_borrower.get("phoneCountryCode", ""),
            co_borrower.get("phone", ""),
            co_borrower.get("email", ""),
        ))


def client_message_to_dict(row) -> dict:
    created_at = row.CreatedAt

    if isinstance(created_at, datetime):
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)

        created_at = created_at.astimezone(timezone.utc).isoformat().replace(
            "+00:00",
            "Z",
        )
    elif created_at:
        created_at = str(created_at)
    else:
        created_at = None

    return {
        "id": row.Id,
        "clientId": row.ClientId,
        "senderType": clean_value(row.SenderType) or "Client",
        "senderName": clean_value(row.SenderName) or "Client",
        "message": row.MessageText or "",
        "createdAt": created_at,
    }


def extract_ghl_contact_id(ghl_sync):
    body = ghl_sync.get("body") if isinstance(ghl_sync, dict) else None

    if not isinstance(body, dict):
        return ""

    direct_keys = ["id", "_id", "contactId", "contact_id"]
    for key in direct_keys:
        value = clean_value(body.get(key))
        if value:
            return value

    contact = body.get("contact")
    if isinstance(contact, dict):
        for key in direct_keys:
            value = clean_value(contact.get(key))
            if value:
                return value

    data = body.get("data")
    if isinstance(data, dict):
        for key in direct_keys:
            value = clean_value(data.get(key))
            if value:
                return value

        contact = data.get("contact")
        if isinstance(contact, dict):
            for key in direct_keys:
                value = clean_value(contact.get(key))
                if value:
                    return value

    return ""


def normalize_transaction_type(transaction_type: str) -> str:
    normalized = re.sub(
        r"[^a-z0-9]+",
        "_",
        clean_value(transaction_type).lower(),
    ).strip("_")

    aliases = {
        "alt": "alt_doc",
        "alt_doc": "alt_doc",
        "altdoc": "alt_doc",
        "alternative_doc": "alt_doc",
        "alternative_document": "alt_doc",
        "full": "full_doc",
        "full_doc": "full_doc",
        "fulldoc": "full_doc",
        "full_document": "full_doc",
    }

    return aliases.get(normalized, normalized)


DOCUMENT_TYPE_ALIASES = {
    "id": "id",
    "id_file": "id",
    "valid_id": "id",
    "identification": "id",
    "identity_document": "id",
    "passport": "passport",
    "passport_file": "passport",
    "payslip": "payslip",
    "payslip_file": "payslip",
    "pay_slip": "payslip",
    "bas": "bas-from-ato-portal",
    "bas_from_ato": "bas-from-ato-portal",
    "bas_from_ato_portal": "bas-from-ato-portal",
    "business_banking_statement": "business-banking-statements",
    "business_banking_statements": "business-banking-statements",
    "management_report": "management-reports-financial-statements",
    "management_reports": "management-reports-financial-statements",
    "financial_statement": "management-reports-financial-statements",
    "financial_statements": "management-reports-financial-statements",
    "management_reports_financial_statements": "management-reports-financial-statements",
    "group_certificate": "group-certificate-payment-summary",
    "payment_summary": "group-certificate-payment-summary",
    "group_certificate_payment_summary": "group-certificate-payment-summary",
    "company_tax_return": "company-tax-returns",
    "company_tax_returns": "company-tax-returns",
    "individual_tax_return": "individual-tax-returns",
    "individual_tax_returns": "individual-tax-returns",
    "last_6_months_mortgage_statement": "last-6-months-mortgage-statements",
    "last_6_months_mortgage_statements": "last-6-months-mortgage-statements",
    "last_six_months_mortgage_statements": "last-6-months-mortgage-statements",
    "council_rate_notice": "council-rates-notice",
    "council_rates_notice": "council-rates-notice",
}


def normalize_document_type(document_type: str) -> str:
    normalized = re.sub(
        r"[^a-z0-9]+",
        "_",
        clean_value(document_type).lower(),
    ).strip("_")

    if not normalized:
        return ""

    if normalized.endswith("_file"):
        normalized = normalized[:-5]

    return DOCUMENT_TYPE_ALIASES.get(
        normalized,
        normalized.replace("_", "-"),
    )


def get_required_documents(transaction_type: str, client=None) -> list[str]:
    def field(name):
        if isinstance(client, dict):
            return clean_value(client.get(name) or client.get(name[0].lower() + name[1:])).lower()
        return clean_value(getattr(client, name, "")).lower() if client else ""

    transaction = normalize_transaction_type(transaction_type)
    source = re.sub(r"[^a-z0-9]", "", field("Source") or field("LeadType"))
    simplified = source in ("directclient", "referral", "referrer")
    payslips = ["payslip"] if field("IsSelfEmployed") == "no" else []
    if not simplified:
        return list(dict.fromkeys([*TRANSACTION_DOCUMENTS.get(transaction, []), *payslips]))
    documents = ["id", "passport", *payslips]
    if field("HasProperty") == "yes":
        documents.extend(["last-6-months-mortgage-statements", "council-rates-notice"])
    if transaction == "full_doc":
        documents.append("management-reports-financial-statements")
        if field("IsSelfEmployed") != "yes":
            documents.append("group-certificate-payment-summary")
    elif field("IsSelfEmployed") == "yes":
        documents.extend(["bas-from-ato-portal", "business-banking-statements"])
    if field("HasTaxReturn") == "yes":
        borrower = field("BorrowerType")
        if borrower != "personal":
            documents.append("company-tax-returns")
        if borrower != "business":
            documents.append("individual-tax-returns")
    return list(dict.fromkeys(documents))


def get_client_waived_documents(cursor, client_id: int) -> list[str]:
    if not client_id:
        return []

    cursor.execute("""
        SELECT DocumentType
        FROM dbo.DocumentWaivers
        WHERE ClientId = ?
        ORDER BY WaivedAt ASC, Id ASC
    """, client_id)

    return sorted({
        normalize_document_type(row.DocumentType)
        for row in cursor.fetchall()
        if clean_value(row.DocumentType)
    })


def is_valid_document_type(transaction_type: str, document_type: str) -> bool:
    normalized_document_type = normalize_document_type(document_type)

    if not normalized_document_type:
        return True

    # The redesigned intake creates a conditional checklist from property,
    # employment and tax-return answers. A required document can therefore
    # come from either legacy transaction group.
    return normalized_document_type in ALL_SUPPORTED_DOCUMENT_TYPES


def format_document_type(document_type: str) -> str:
    clean_type = normalize_document_type(document_type)
    return DOCUMENT_LABELS.get(
        clean_type,
        clean_type.replace("-", " ").title() if clean_type else "Document",
    )


def get_required_document_types(transaction_type: str) -> list[str]:
    normalized_transaction_type = normalize_ghl_key(transaction_type)

    if normalized_transaction_type not in TRANSACTION_DOCUMENTS:
        return []

    return list(TRANSACTION_DOCUMENTS[normalized_transaction_type])


def get_required_document_labels(transaction_type: str) -> list[str]:
    return [
        format_document_type(document_type)
        for document_type in get_required_document_types(transaction_type)
    ]


def format_required_documents_for_ghl(transaction_type: str) -> str:
    labels = get_required_document_labels(transaction_type)

    if not labels:
        return ""

    return "\n".join(f"• {label}" for label in labels)


def format_lead_type(lead_type: str) -> str:
    clean_type = (lead_type or "broker").strip().lower()
    return LEAD_TYPE_LABELS.get(clean_type, clean_type.replace("-", " ").title())


def get_client_document_status(cursor, client_id: int):
    cursor.execute("""
        SELECT TOP 1 TransactionType, Source, LeadType, BorrowerType,
            IsSelfEmployed, HasProperty, HasTaxReturn
        FROM Clients
        WHERE Id = ?
    """, client_id)

    client_row = cursor.fetchone()
    transaction_type = (
        clean_value(client_row.TransactionType)
        if client_row
        else ""
    )
    required_documents = get_required_documents(transaction_type, client_row)
    waived_documents = get_client_waived_documents(cursor, client_id)

    cursor.execute("""
        SELECT
            DocumentType,
            COALESCE(Status, 'Pending') AS Status
        FROM Documents
        WHERE ClientId = ?
    """, client_id)

    rows = cursor.fetchall()

    uploaded_raw = [
        normalize_document_type(row.DocumentType)
        for row in rows
        if row.DocumentType and (row.Status or "").strip().lower() not in ("rejected", "declined", "failed")
    ]

    verified_raw = [
        normalize_document_type(row.DocumentType)
        for row in rows
        if row.DocumentType and (row.Status or "").strip().lower() in ("verified", "approved", "complete", "completed")
    ]

    uploaded_documents = sorted(set(uploaded_raw))
    verified_documents = sorted(set(verified_raw))

    missing_documents = [
        document_type
        for document_type in required_documents
        if document_type not in uploaded_documents
        and document_type not in waived_documents
    ]

    outstanding_documents = [
        document_type for document_type in required_documents
        if document_type not in verified_documents and document_type not in waived_documents
    ]

    unverified_documents = [
        document_type
        for document_type in required_documents
        if document_type in uploaded_documents
        and document_type not in verified_documents
        and document_type not in waived_documents
    ]

    satisfied_documents = sorted({
        document_type
        for document_type in required_documents
        if document_type in verified_documents
        or document_type in waived_documents
    })

    progress = (
        round((len([
            item for item in satisfied_documents if item in required_documents
        ]) / len(required_documents)) * 100)
        if required_documents
        else 0
    )
    is_complete = (
        bool(required_documents)
        and len(missing_documents) == 0
        and len(unverified_documents) == 0
    )

    return {
        "transactionType": transaction_type,
        "requiredDocuments": required_documents,
        "uploadedDocuments": uploaded_documents,
        "verifiedDocuments": verified_documents,
        "waivedDocuments": waived_documents,
        "satisfiedDocuments": satisfied_documents,
        "missingDocuments": missing_documents,
        "outstandingDocuments": outstanding_documents,
        "unverifiedDocuments": unverified_documents,
        "isComplete": is_complete,
        "progress": progress,
        "documentStatus": "Complete" if is_complete else "Incomplete",
    }



def update_client_workflow_status(cursor, client_id: int):
    status_info = get_client_document_status(cursor, client_id)
    completed_date_value = datetime.utcnow() if status_info["isComplete"] else None

    cursor.execute("""
        UPDATE Clients
        SET
            Progress = ?,
            CompletedDate = CASE WHEN ? = 1 THEN COALESCE(CompletedDate, ?) ELSE NULL END,
            Status = CASE WHEN ? = 1 THEN 'Documents Complete' ELSE COALESCE(Status, 'Pending Team Call') END
        WHERE Id = ?
    """, (
        status_info["progress"],
        1 if status_info["isComplete"] else 0,
        completed_date_value,
        1 if status_info["isComplete"] else 0,
        client_id,
    ))

    return status_info


def get_ghl_headers():
    token = os.getenv("GHL_ACCESS_TOKEN", "").strip()

    if not token:
        raise ValueError("GHL_ACCESS_TOKEN is not configured.")

    authorization = (
        token
        if token.lower().startswith("bearer ")
        else f"Bearer {token}"
    )

    return {
        "Authorization": authorization,
        "Accept": "application/json",
        "Version": "2021-07-28",
        "Content-Type": "application/json",
    }


def add_ghl_tags(contact_id: str, tags: list[str]) -> dict:
    contact_id = clean_value(contact_id)
    clean_tags = list(dict.fromkeys(
        clean_value(tag) for tag in tags if clean_value(tag)
    ))

    if not contact_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL contact ID.",
        }

    if not clean_tags:
        return {
            "success": False,
            "skipped": True,
            "message": "No GHL tags supplied.",
        }

    ghl_api_base = os.getenv(
        "GHL_API_BASE",
        "https://services.leadconnectorhq.com",
    ).rstrip("/")

    try:
        response = requests.post(
            f"{ghl_api_base}/contacts/{contact_id}/tags",
            headers=get_ghl_headers(),
            json={"tags": clean_tags},
            timeout=30,
        )

        logging.info(
            "GHL add tags response: %s %s",
            response.status_code,
            response.text[:1000],
        )

        try:
            body = response.json()
        except ValueError:
            body = response.text

        return {
            "success": response.status_code in [200, 201],
            "statusCode": response.status_code,
            "body": body,
        }

    except requests.RequestException as exc:
        logging.exception("Failed to add GHL tags.")
        return {
            "success": False,
            "statusCode": 500,
            "message": str(exc),
        }



def remove_ghl_tags(contact_id: str, tags: list[str]) -> dict:
    contact_id = clean_value(contact_id)
    clean_tags = list(dict.fromkeys(
        clean_value(tag) for tag in tags if clean_value(tag)
    ))

    if not contact_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL contact ID.",
        }

    if not clean_tags:
        return {
            "success": False,
            "skipped": True,
            "message": "No GHL tags supplied.",
        }

    ghl_api_base = os.getenv(
        "GHL_API_BASE",
        "https://services.leadconnectorhq.com",
    ).rstrip("/")

    try:
        response = requests.delete(
            f"{ghl_api_base}/contacts/{contact_id}/tags",
            headers=get_ghl_headers(),
            json={"tags": clean_tags},
            timeout=30,
        )

        logging.info(
            "GHL remove tags response: %s %s",
            response.status_code,
            response.text[:1000],
        )

        try:
            body = response.json()
        except ValueError:
            body = response.text

        return {
            "success": response.status_code in [200, 201, 204],
            "statusCode": response.status_code,
            "body": body,
        }

    except requests.RequestException as exc:
        logging.exception("Failed to remove GHL tags.")
        return {
            "success": False,
            "statusCode": 500,
            "message": str(exc),
        }


def remove_contact_from_ghl_workflow(
    contact_id: str,
    workflow_id: str,
) -> dict:
    contact_id = clean_value(contact_id)
    workflow_id = clean_value(workflow_id)

    if not contact_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL contact ID.",
        }

    if not workflow_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL workflow ID.",
        }

    ghl_api_base = os.getenv(
        "GHL_API_BASE",
        "https://services.leadconnectorhq.com",
    ).rstrip("/")

    url = f"{ghl_api_base}/contacts/{contact_id}/workflow/{workflow_id}"

    try:
        response = requests.delete(
            url,
            headers=get_ghl_headers(),
            timeout=30,
        )

        logging.info(
            "GHL remove workflow | contact=%s workflow=%s status=%s body=%s",
            contact_id,
            workflow_id,
            response.status_code,
            response.text[:2000],
        )

        try:
            body = response.json()
        except ValueError:
            body = response.text

        return {
            "success": response.status_code in [200, 201, 204],
            "statusCode": response.status_code,
            "body": body,
            "contactId": contact_id,
            "workflowId": workflow_id,
        }

    except requests.RequestException as exc:
        logging.exception("Failed to remove contact from GHL workflow.")
        return {
            "success": False,
            "statusCode": 500,
            "message": str(exc),
            "contactId": contact_id,
            "workflowId": workflow_id,
        }


def add_contact_to_ghl_workflow(
    contact_id: str,
    workflow_id: str,
) -> dict:
    contact_id = clean_value(contact_id)
    workflow_id = clean_value(workflow_id)

    if not contact_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL contact ID.",
        }

    if not workflow_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL workflow ID.",
        }

    ghl_api_base = os.getenv(
        "GHL_API_BASE",
        "https://services.leadconnectorhq.com",
    ).rstrip("/")

    url = f"{ghl_api_base}/contacts/{contact_id}/workflow/{workflow_id}"

    try:
        response = requests.post(
            url,
            headers=get_ghl_headers(),
            json={},
            timeout=30,
        )

        logging.info(
            "GHL add workflow | contact=%s workflow=%s status=%s body=%s",
            contact_id,
            workflow_id,
            response.status_code,
            response.text[:2000],
        )

        try:
            body = response.json()
        except ValueError:
            body = response.text

        return {
            "success": response.status_code in [200, 201, 204],
            "statusCode": response.status_code,
            "body": body,
            "contactId": contact_id,
            "workflowId": workflow_id,
        }

    except requests.RequestException as exc:
        logging.exception("Failed to add contact to GHL workflow.")
        return {
            "success": False,
            "statusCode": 500,
            "message": str(exc),
            "contactId": contact_id,
            "workflowId": workflow_id,
        }


def retrigger_ghl_tag(contact_id: str, tag: str) -> dict:
    remove_result = remove_ghl_tags(contact_id, [tag])

    logging.info(
        "GHL tag removal | contact=%s tag=%s result=%s",
        contact_id,
        tag,
        json.dumps(remove_result, default=str)[:2000],
    )

    time.sleep(2)

    add_result = add_ghl_tags(contact_id, [tag])

    logging.info(
        "GHL tag addition | contact=%s tag=%s result=%s",
        contact_id,
        tag,
        json.dumps(add_result, default=str)[:2000],
    )

    return {
        "success": bool(add_result.get("success")),
        "tag": tag,
        "remove": remove_result,
        "add": add_result,
    }


def start_submission_workflow(contact_id: str) -> dict:
    """
    Start the submission workflow directly through the HighLevel workflow API.

    Direct enrollment avoids relying only on a tag event. If the contact is
    already active, the old execution is removed and enrollment is retried.
    """
    contact_id = clean_value(contact_id)

    if not contact_id:
        return {
            "success": False,
            "skipped": True,
            "message": "Missing GHL contact ID.",
        }

    if not GHL_CLIENT_SUBMISSION_WORKFLOW_ID:
        logging.warning(
            "GHL_CLIENT_SUBMISSION_WORKFLOW_ID is missing; using tag trigger fallback."
        )
        fallback = retrigger_ghl_tag(
            contact_id,
            GHL_CLIENT_SUBMISSION_TAG,
        )
        return {
            "success": bool(fallback.get("success")),
            "mode": "tag-fallback",
            "workflowId": None,
            "tagTrigger": fallback,
        }

    workflow_id = GHL_CLIENT_SUBMISSION_WORKFLOW_ID

    removal_result = remove_contact_from_ghl_workflow(
        contact_id,
        workflow_id,
    )

    logging.info(
        "Submission workflow removal result: %s",
        json.dumps(removal_result, default=str)[:3000],
    )

    time.sleep(3)

    attempts = []
    retry_delays = [0, 3, 5, 8]

    for attempt_number, delay_seconds in enumerate(retry_delays, start=1):
        if delay_seconds:
            time.sleep(delay_seconds)

        add_result = add_contact_to_ghl_workflow(
            contact_id,
            workflow_id,
        )
        attempts.append(add_result)

        logging.info(
            "Submission workflow enrollment attempt %s: %s",
            attempt_number,
            json.dumps(add_result, default=str)[:3000],
        )

        if add_result.get("success"):
            tag_result = add_ghl_tags(
                contact_id,
                [GHL_CLIENT_SUBMISSION_TAG],
            )

            return {
                "success": True,
                "mode": "direct-workflow",
                "workflowId": workflow_id,
                "workflowRemoval": removal_result,
                "workflowEnrollment": add_result,
                "attempts": attempts,
                "reportingTag": tag_result,
            }

        if add_result.get("statusCode") not in [400, 409, 422]:
            break

    return {
        "success": False,
        "mode": "direct-workflow",
        "workflowId": workflow_id,
        "message": "HighLevel did not enroll the contact in the submission workflow.",
        "workflowRemoval": removal_result,
        "attempts": attempts,
    }



def normalize_ghl_key(value):
    raw = (value or "").strip()

    if not raw:
        return ""

    raw = raw.replace("{{", "").replace("}}", "")
    raw = raw.replace("contact.", "")
    raw = raw.replace("customFields.", "")
    raw = raw.replace("custom_fields.", "")
    raw = raw.strip().lower()
    raw = re.sub(r"[^a-z0-9]+", "_", raw)
    raw = re.sub(r"_+", "_", raw).strip("_")

    return raw


def normalize_ghl_field_value(field_key, value):
    value = clean_value(value)

    if not value:
        return ""

    normalized_key = normalize_ghl_key(field_key)
    normalized_value = normalize_ghl_key(value)

    dropdown_value_map = {
        "classification_type": {
            "residential": "residential",
            "commercial": "commercial",
        },
        "borrower_type": {
            "individual": "individual",
            "company": "company",
        },
        "objective": {
            "purchase": "purchase",
            "refinance": "refinance",
            "refinancing": "refinance",
            "asset_finance": "asset_finance",
            "construction": "construction",
            "development": "development",
            "personal_loan": "personal_loan",
            "business_loan": "business_loan",
        },
        "loan_type": {
            "residential": "residential",
            "commercial": "commercial",
        },
        "purpose": {
            "investment": "investment",
            "owner_occupied": "owner_occupied",
        },
        "transaction_type": {
            "alt_doc": "alt_doc",
            "full_doc": "full_doc",
        },
        "application_source": {
            "broker": "broker",
            "referral": "referral",
            "direct_client": "direct_client",
            "directclient": "direct_client",
        },
        "with_borrowers_guarantors": {
            "yes": "yes",
            "no": "no",
        },
        "with_borrowers__guarantors": {
            "yes": "yes",
            "no": "no",
        },
    }

    return dropdown_value_map.get(normalized_key, {}).get(normalized_value, value)


def extract_ghl_custom_fields(response_body):
    if isinstance(response_body, list):
        return response_body

    if not isinstance(response_body, dict):
        return []

    for key in [
        "customFields",
        "custom_fields",
        "fields",
        "data",
        "items",
    ]:
        fields = response_body.get(key)

        if isinstance(fields, list):
            return fields

    return []


def get_ghl_custom_field_map(ghl_api_base, location_id, force_refresh=False):
    global _GHL_FIELD_MAP_CACHE

    if _GHL_FIELD_MAP_CACHE is not None and not force_refresh:
        return _GHL_FIELD_MAP_CACHE

    field_map = {}

    if not ghl_api_base or not location_id:
        return field_map

    try:
        response = requests.get(
            f"{ghl_api_base}/locations/{location_id}/customFields",
            headers=get_ghl_headers(),
            timeout=30,
        )

        logging.info(
            "GHL custom fields response: %s %s",
            response.status_code,
            response.text[:1000],
        )

        if response.status_code not in [200, 201]:
            return field_map

        response_body = response.json()
        fields = extract_ghl_custom_fields(response_body)

        for field in fields:
            if not isinstance(field, dict):
                continue

            field_id = clean_value(
                field.get("id")
                or field.get("_id")
                or field.get("fieldId")
                or field.get("field_id")
            )

            if not field_id:
                continue

            raw_keys = [
                field.get("fieldKey"),
                field.get("field_key"),
                field.get("key"),
                field.get("name"),
                field.get("fieldName"),
                field.get("field_name"),
            ]

            for raw_key in raw_keys:
                normalized_key = normalize_ghl_key(str(raw_key or ""))

                if normalized_key:
                    field_map[normalized_key] = field_id

    except Exception:
        logging.exception("Failed to load GHL custom fields.")

    _GHL_FIELD_MAP_CACHE = field_map
    return field_map


def get_ghl_field_id(env_name, ghl_field_map=None):
    env_field_id = os.getenv(env_name, "").strip()

    if env_field_id:
        return env_field_id

    for field_key in GHL_CUSTOM_FIELD_CONFIG.get(env_name, []):
        normalized_key = normalize_ghl_key(field_key)

        if normalized_key and ghl_field_map and normalized_key in ghl_field_map:
            return ghl_field_map[normalized_key]

    return ""


def add_ghl_field(custom_fields, env_name, field_value, ghl_field_map=None):
    if field_value in [None, ""]:
        return

    field_id = get_ghl_field_id(env_name, ghl_field_map)

    if not field_id:
        logging.warning("GHL custom field skipped. Missing field ID for %s.", env_name)
        return

    field_key = (
        GHL_CUSTOM_FIELD_CONFIG.get(env_name, [env_name])[0]
        if GHL_CUSTOM_FIELD_CONFIG.get(env_name)
        else env_name
    )

    custom_fields.append({
        "id": field_id,
        "field_value": normalize_ghl_field_value(field_key, field_value),
    })


def build_ghl_custom_fields(
    unique_id,
    document_status,
    missing_documents,
    required_documents,
    source,
    classification_type,
    borrower_type,
    objective,
    loan_type,
    purpose,
    transaction_type,
    with_borrowers_guarantors,
    anticipated_settlement_date,
    referrer_first_name,
    referrer_middle_name,
    referrer_last_name,
    referrer_phone,
    referrer_email,
    ghl_field_map=None,
):
    custom_fields = []

    add_ghl_field(
        custom_fields,
        "GHL_CUSTOM_FIELD_CLIENT_ID",
        unique_id,
        ghl_field_map,
    )

    add_ghl_field(
        custom_fields,
        "GHL_CUSTOM_FIELD_DOCUMENT_STATUS",
        document_status,
        ghl_field_map,
    )

    add_ghl_field(
        custom_fields,
        "GHL_CUSTOM_FIELD_MISSING_DOCUMENTS",
        ", ".join(missing_documents),
        ghl_field_map,
    )

    add_ghl_field(
        custom_fields,
        "GHL_CUSTOM_FIELD_REQUIRED_DOCUMENTS",
        required_documents,
        ghl_field_map,
    )

    add_ghl_field(custom_fields, "GHL_APPLICATION_SOURCE_FIELD", source, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_CLASSIFICATION_FIELD", classification_type, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_BORROWER_FIELD", borrower_type, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_OBJECTIVE_FIELD", objective, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_LOAN_TYPE_FIELD", loan_type, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_PURPOSE_FIELD", purpose, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_TRANSACTION_FIELD", transaction_type, ghl_field_map)
    add_ghl_field(
        custom_fields,
        "GHL_WITH_BORROWERS_GUARANTORS_FIELD",
        with_borrowers_guarantors,
        ghl_field_map,
    )
    add_ghl_field(
        custom_fields,
        "GHL_SETTLEMENT_FIELD",
        anticipated_settlement_date,
        ghl_field_map,
    )

    add_ghl_field(custom_fields, "GHL_REFERRER_FIRST_NAME_FIELD", referrer_first_name, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_REFERRER_MIDDLE_NAME_FIELD", referrer_middle_name, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_REFERRER_LAST_NAME_FIELD", referrer_last_name, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_REFERRER_PHONE_FIELD", referrer_phone, ghl_field_map)
    add_ghl_field(custom_fields, "GHL_REFERRER_EMAIL_FIELD", referrer_email, ghl_field_map)

    return custom_fields

def sync_client_to_ghl(
    unique_id,
    first_name,
    middle_name,
    last_name,
    email,
    phone,
    lead_type,
    source,
    classification_type,
    borrower_type,
    objective,
    loan_type,
    purpose,
    transaction_type,
    with_borrowers_guarantors,
    anticipated_settlement_date,
    referrer_first_name,
    referrer_middle_name,
    referrer_last_name,
    referrer_phone,
    referrer_email,
    uploaded_documents,
    missing_documents,
    required_documents=None,
):
    try:
        ghl_api_base = os.getenv(
            "GHL_API_BASE",
            "https://services.leadconnectorhq.com",
        ).rstrip("/")

        ghl_token = os.getenv("GHL_ACCESS_TOKEN", "").strip()
        location_id = os.getenv("GHL_LOCATION_ID", "").strip()

        if not ghl_token:
            logging.warning("GHL sync skipped. Missing GHL_ACCESS_TOKEN.")
            return {
                "success": False,
                "skipped": True,
                "message": "Missing GHL_ACCESS_TOKEN.",
            }

        if not location_id:
            logging.warning("GHL sync skipped. Missing GHL_LOCATION_ID.")
            return {
                "success": False,
                "skipped": True,
                "message": "Missing GHL_LOCATION_ID.",
            }

        if not email:
            logging.warning("GHL sync skipped. Missing client email.")
            return {
                "success": False,
                "skipped": True,
                "message": "Missing client email.",
            }

        uploaded_labels = [
            format_document_type(document_type)
            for document_type in uploaded_documents
        ]

        missing_labels = [
            format_document_type(document_type)
            for document_type in missing_documents
        ]

        required_labels = (
            [format_document_type(document) for document in required_documents]
            if required_documents is not None else get_required_document_labels(transaction_type)
        )
        required_documents_text = "\n".join(f"• {label}" for label in required_labels)

        is_complete = len(missing_documents) == 0
        document_status = "Complete" if is_complete else "Incomplete"
        lead_label = format_lead_type(lead_type)
        source_label = format_lead_type(source)

        tags = [
            "Azure Client Portal",
            "Website Intake",
            lead_label,
            source_label,
            "Pending Team Call",
            "Documents Complete" if is_complete else "Documents Incomplete",
        ]

        for label in uploaded_labels:
            tags.append(f"Uploaded: {label}")

        for label in missing_labels:
            tags.append(f"Missing: {label}")

        payload = {
            "locationId": location_id,
            "firstName": clean_value(first_name),
            "lastName": clean_value(last_name),
            "email": clean_value(email),
            "phone": normalize_phone_for_storage(phone) if clean_value(phone) else "",
            "source": source_label or "Website Intake",
            "tags": tags,
        }

        ghl_field_map = get_ghl_custom_field_map(ghl_api_base, location_id)

        custom_fields = build_ghl_custom_fields(
            unique_id=unique_id,
            document_status=document_status,
            missing_documents=missing_labels,
            required_documents=required_documents_text,
            source=source_label,
            classification_type=classification_type,
            borrower_type=borrower_type,
            objective=objective,
            loan_type=loan_type,
            purpose=purpose,
            transaction_type=transaction_type,
            with_borrowers_guarantors=with_borrowers_guarantors,
            anticipated_settlement_date=anticipated_settlement_date,
            referrer_first_name=referrer_first_name,
            referrer_middle_name=referrer_middle_name,
            referrer_last_name=referrer_last_name,
            referrer_phone=referrer_phone,
            referrer_email=referrer_email,
            ghl_field_map=ghl_field_map,
        )

        if custom_fields:
            payload["customFields"] = custom_fields

        response = requests.post(
            f"{ghl_api_base}/contacts/upsert",
            headers=get_ghl_headers(),
            json=payload,
            timeout=30,
        )

        logging.info(
            "GHL sync response: %s %s",
            response.status_code,
            response.text,
        )

        try:
            parsed_body = response.json()
        except Exception:
            parsed_body = response.text

        return {
            "success": response.status_code in [200, 201],
            "statusCode": response.status_code,
            "body": parsed_body,
        }

    except Exception as e:
        logging.exception("GHL sync failed.")
        return {
            "success": False,
            "statusCode": 500,
            "message": str(e),
        }


@app.route(route="ghl-custom-fields", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def debug_ghl_custom_fields(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        ghl_api_base = os.getenv(
            "GHL_API_BASE",
            "https://services.leadconnectorhq.com",
        ).rstrip("/")
        location_id = os.getenv("GHL_LOCATION_ID", "").strip()

        field_map = get_ghl_custom_field_map(ghl_api_base, location_id)

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "fieldMap": field_map,
                "mappedKeys": sorted(field_map.keys()),
                "count": len(field_map),
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Fetch GHL custom fields failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e),
            }),
            status_code=500,
            mimetype="application/json"
        ))


@app.route(route="login", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "OPTIONS"])
def login(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        data = req.get_json()
        username = data.get("username", "").strip()
        password = data.get("password", "").strip()

        if not username or not password:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Username and password are required."
                }),
                status_code=400,
                mimetype="application/json"
            ))

        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT Id, Username, Role
            FROM Users
            WHERE Username = ?
            AND Password = ?
        """, (username, password))

        user = cursor.fetchone()


        if not user:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Invalid username or password."
                }),
                status_code=401,
                mimetype="application/json"
            ))

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Login successful.",
                "chatToken": issue_chat_token("Admin", int(user.Id), user.Username) if str(user.Role).strip().lower() in ("admin", "administrator") else None,
                "user": {
                    "id": user.Id,
                    "username": user.Username,
                    "role": user.Role
                }
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Login failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e)
            }),
            status_code=500,
            mimetype="application/json"
        ))
    finally:
        close_sql_resources(cursor, conn)



def upsert_referrer_account(
    cursor,
    referral_code,
    first_name,
    middle_name,
    last_name,
    email,
    phone,
    profession,
):
    """Resolve an existing referral code or create the first RF account."""
    referral_code = clean_value(referral_code).upper()
    email = clean_value(email).lower()
    phone = normalize_phone_for_storage(phone) if clean_value(phone) else ""

    if referral_code:
        cursor.execute("""
            SELECT TOP 1 Id, ReferrerId, ReferralCode, FirstName, MiddleName,
                LastName, Email, Phone, Profession, MustChangePassword,
                GHLContactId
            FROM dbo.Referrers
            WHERE ReferralCode = ? AND IsActive = 1
        """, referral_code)
        existing = cursor.fetchone()
        if not existing:
            raise ValueError("The Unique Referrer Code was not found.")

        existing_phone = clean_value(existing.Phone)
        normalized_existing_phone = (
            normalize_phone_for_storage(existing_phone)
            if existing_phone
            else phone
        )
        if normalized_existing_phone and normalized_existing_phone != existing_phone:
            cursor.execute(
                "UPDATE dbo.Referrers SET Phone = ?, UpdatedAt = SYSUTCDATETIME() WHERE Id = ?",
                normalized_existing_phone,
                existing.Id,
            )

        return {
            "id": existing.Id,
            "referrerId": existing.ReferrerId,
            "referralCode": existing.ReferralCode,
            "email": existing.Email,
            "firstName": existing.FirstName,
            "middleName": existing.MiddleName,
            "lastName": existing.LastName,
            "phone": normalized_existing_phone,
            "profession": existing.Profession,
            "ghlContactId": existing.GHLContactId,
            "created": False,
        }

    if not first_name or not last_name or not email:
        raise ValueError(
            "Referrer first name, last name, and email are required to create an account."
        )

    cursor.execute("""
        SELECT TOP 1 Id, ReferrerId, ReferralCode
        FROM dbo.Referrers
        WHERE LOWER(Email) = LOWER(?) AND IsActive = 1
        ORDER BY Id ASC
    """, email)
    email_match = cursor.fetchone()
    if email_match:
        return upsert_referrer_account(
            cursor, email_match.ReferralCode, first_name, middle_name,
            last_name, email, phone, profession
        )

    referrer_id = f"RF-{uuid.uuid4().hex[:8].upper()}"
    referral_code = f"REF-{uuid.uuid4().hex[:8].upper()}"
    temporary_password = last_name.strip()
    password_hash = hash_client_password(temporary_password)

    cursor.execute("""
        INSERT INTO dbo.Referrers (
            ReferrerId, ReferralCode, FirstName, MiddleName, LastName,
            Email, Phone, Profession, PasswordHash, MustChangePassword
        )
        OUTPUT INSERTED.Id
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
    """, referrer_id, referral_code, first_name, middle_name, last_name,
        email, phone, profession, password_hash)

    return {
        "id": cursor.fetchone()[0],
        "referrerId": referrer_id,
        "referralCode": referral_code,
        "email": email,
        "firstName": first_name,
        "middleName": middle_name,
        "lastName": last_name,
        "phone": phone,
        "profession": profession,
        "ghlContactId": "",
        "created": True,
    }


def notify_referrer_via_ghl(referrer, client_name):
    """Upsert the referrer contact and trigger the configured GHL email tags."""
    try:
        token = os.getenv("GHL_ACCESS_TOKEN", "").strip()
        location_id = os.getenv("GHL_LOCATION_ID", "").strip()
        api_base = os.getenv(
            "GHL_API_BASE", "https://services.leadconnectorhq.com"
        ).rstrip("/")
        if not token or not location_id or not referrer.get("email"):
            return {"success": False, "skipped": True, "message": "GHL referrer notification is not configured."}

        # Referrer fields may have been added in GHL after this Function App
        # instance started. Refresh the map so credentials are never omitted
        # because of a stale in-memory custom-field cache.
        field_map = get_ghl_custom_field_map(
            api_base,
            location_id,
            force_refresh=True,
        )
        custom_fields = []
        add_ghl_field(custom_fields, "GHL_REFERRER_ID_FIELD", referrer["referrerId"], field_map)
        add_ghl_field(custom_fields, "GHL_REFERRER_CODE_FIELD", referrer["referralCode"], field_map)
        add_ghl_field(custom_fields, "GHL_REFERRED_CLIENT_NAME_FIELD", client_name, field_map)

        # Only use a non-triggering classification tag during the upsert.
        # Trigger tags are applied after GHL confirms the custom fields were
        # saved. Adding them in this payload can start the workflows before
        # the RF ID/referral code/client name are available and can also cause
        # duplicate emails when retrigger_ghl_tag runs below.
        tags = ["SBR Referrer"]
        workflow_tags = [GHL_REFERRAL_SUBMITTED_TAG]
        if referrer.get("created"):
            workflow_tags.append(GHL_REFERRER_ACCOUNT_CREATED_TAG)

        payload = {
            "locationId": location_id,
            "firstName": clean_value(referrer.get("firstName")),
            "lastName": clean_value(referrer.get("lastName")),
            "email": clean_value(referrer.get("email")),
            "source": "SBR Referral Submission",
            "tags": tags,
        }
        if clean_value(referrer.get("phone")):
            try:
                payload["phone"] = normalize_phone_for_storage(referrer.get("phone"))
            except ValueError:
                logging.warning("Referrer phone invalid; email synchronization will continue.")
        if custom_fields:
            payload["customFields"] = custom_fields

        response = requests.post(
            f"{api_base}/contacts/upsert",
            headers=get_ghl_headers(),
            json=payload,
            timeout=30,
        )
        body = response.json() if response.content else {}
        contact_id = extract_ghl_contact_id({"body": body})
        triggers = []
        if contact_id and response.status_code in (200, 201):
            # Allow GHL's contact update to become visible to workflow merge
            # fields before the tag-based workflows are enrolled.
            time.sleep(1)
            triggers.append(retrigger_ghl_tag(contact_id, GHL_REFERRAL_SUBMITTED_TAG))
            if referrer.get("created"):
                triggers.append(retrigger_ghl_tag(contact_id, GHL_REFERRER_ACCOUNT_CREATED_TAG))

        return {
            "success": bool(contact_id) and response.status_code in (200, 201) and bool(triggers) and all(t.get("success") for t in triggers),
            "contactSynced": bool(contact_id) and response.status_code in (200, 201),
            "statusCode": response.status_code,
            "contactId": contact_id,
            "clientName": client_name,
            "tags": tags,
            "workflowTags": workflow_tags,
            "customFieldsSent": len(custom_fields),
            "triggers": triggers,
            "body": body,
        }
    except Exception as exc:
        logging.exception("Referrer GHL notification failed.")
        return {"success": False, "message": str(exc)}


def send_liquidator_referral_email(contact_id, recipient, subject, paragraphs):
    api_base = os.getenv("GHL_API_BASE", "https://services.leadconnectorhq.com").rstrip("/")
    response = requests.post(
        f"{api_base}/conversations/messages",
        headers=get_ghl_headers(),
        json={
            "type": "Email",
            "contactId": contact_id,
            "emailTo": recipient,
            "subject": subject,
            "message": "\n\n".join(paragraphs) + "\n\nKind regards,\nSBR Funding Team",
            "html": "".join(f"<p>{html.escape(paragraph)}</p>" for paragraph in paragraphs)
            + "<p>Kind regards,<br>SBR Funding Team</p>",
            "status": "pending",
        },
        timeout=30,
    )
    response.raise_for_status()
    return {"success": True, "statusCode": response.status_code}


def notify_client_of_liquidator_referral(contact_id, email, client_name):
    try:
        return send_liquidator_referral_email(
            contact_id,
            email,
            "SBR Funding received your referral",
            [
                f"Hi {client_name},",
                "We have received a referral from your insolvency practitioner regarding a potential funding solution for your circumstances.",
                "Our team will be reaching out to you shortly to discuss your requirements and commence our initial review.",
                "In the meantime, should you have any questions, please feel free to contact our office.",
                "We look forward to assisting you.",
            ],
        )
    except Exception:
        logging.exception("Client liquidator referral notification failed.")
        return {"success": False, "message": "Could not send the client referral email."}


def notify_accountant_via_ghl(accountant, client_name, *, include_sms=True):
    """Send the accountant referral email, with SMS for automatic notifications."""
    if not os.getenv("GHL_ACCESS_TOKEN", "").strip() or not os.getenv("GHL_LOCATION_ID", "").strip():
        return {"success": False, "skipped": True, "message": "GHL email is not configured."}

    api_base = os.getenv("GHL_API_BASE", "https://services.leadconnectorhq.com").rstrip("/")
    first_name, _, last_name = accountant["name"].partition(" ")
    try:
        contact_details = {}
        if include_sms:
            normalized_phone = normalize_phone_for_storage(accountant.get("phone"), allow_blank=False)
            contact_details = {"phone": normalized_phone, "tags": ["SBR Accountant"]}
        contact = requests.post(
            f"{api_base}/contacts/upsert",
            headers=get_ghl_headers(),
            json={
                "locationId": os.environ["GHL_LOCATION_ID"].strip(),
                "firstName": first_name,
                "lastName": last_name,
                "email": accountant["email"],
                "source": "SBR Accountant Referral",
                **contact_details,
            },
            timeout=30,
        )
        contact.raise_for_status()
        contact_id = extract_ghl_contact_id({"body": contact.json()})
        if not contact_id:
            return {"success": False, "message": "GHL did not return an accountant contact ID."}

        email_result = send_liquidator_referral_email(
            contact_id,
            accountant["email"],
            "SBR Funding received a scenario referral",
            [
                f"Hi {accountant['name']},",
                f"We wish to advise that our mutual client, {client_name}, has been referred to SBR Funding for a potential funding transaction.",
                f"Our team will be reaching out to {client_name} to commence the initial review process.",
                "Should we require any income or financial documentation to assist with our assessment, we may contact you directly.",
                "If you have any questions, please feel free to reach out.",
            ],
        )

        sms_result = {
            "success": False,
            "skipped": True,
            "reason": "sms_sending_disabled",
        }
        if include_sms and os.getenv("SMS_SENDING_ENABLED", "").strip().lower() == "true":
            try:
                ghl_contact_response = requests.get(
                    f"{api_base}/contacts/{contact_id}",
                    headers=get_ghl_headers(),
                    timeout=(5, 15),
                )
                ghl_contact_response.raise_for_status()
                ghl_contact = (ghl_contact_response.json() or {}).get("contact", {})

                if blocked_contact(ghl_contact):
                    sms_result = {
                        "success": False,
                        "skipped": True,
                        "reason": "contact_opted_out_or_unverified",
                    }
                elif not clean_value(ghl_contact.get("phone")):
                    sms_result = {
                        "success": False,
                        "skipped": True,
                        "reason": "missing_ghl_phone",
                    }
                elif normalize_phone_for_storage(ghl_contact.get("phone"), allow_blank=False) != normalized_phone:
                    sms_result = {
                        "success": False,
                        "skipped": True,
                        "reason": "phone_mismatch",
                    }
                else:
                    sms_text = (
                        f"Hi {accountant['name']}, SBR Funding has received the scenario "
                        f"for {client_name}. Our team may contact you if financial documents "
                        "are required. - SBR Funding"
                    )
                    sms_state, provider_id = send_sms(normalized_phone, sms_text)
                    sms_result = {
                        "success": sms_state == "queued",
                        "skipped": False,
                        "state": sms_state,
                        "providerId": provider_id,
                    }
            except Exception:
                logging.exception("Accountant CompleteSMS notification failed.")
                sms_result = {
                    "success": False,
                    "skipped": False,
                    "state": "error",
                    "reason": "sms_send_failed",
                }

        return {
            "success": bool(email_result.get("success")),
            "contactId": contact_id,
            "email": email_result,
            "sms": sms_result,
        }
    except Exception:
        logging.exception("Accountant GHL notification failed.")
        return {"success": False, "message": "Could not send accountant confirmation."}


def notify_co_borrower_via_ghl(co_borrower, client_name):
    """Upsert a co-borrower contact and trigger their submission email."""
    try:
        token = os.getenv("GHL_ACCESS_TOKEN", "").strip()
        location_id = os.getenv("GHL_LOCATION_ID", "").strip()
        api_base = os.getenv(
            "GHL_API_BASE", "https://services.leadconnectorhq.com"
        ).rstrip("/")
        email = clean_value(co_borrower.get("email")).lower()
        if not token or not location_id or not email:
            return {
                "success": False,
                "skipped": True,
                "email": email,
                "message": "GHL co-borrower notification is not configured or no email was supplied.",
            }

        field_map = get_ghl_custom_field_map(api_base, location_id)
        custom_fields = []
        add_ghl_field(
            custom_fields,
            "GHL_REFERRED_CLIENT_NAME_FIELD",
            client_name,
            field_map,
        )
        payload = {
            "locationId": location_id,
            "firstName": clean_value(co_borrower.get("firstName")),
            "lastName": clean_value(co_borrower.get("lastName")),
            "email": email,
            "phone": normalize_phone_for_storage(co_borrower.get("phone")) if clean_value(co_borrower.get("phone")) else "",
            "source": "SBR Co-Borrower Submission",
            "tags": ["SBR Co-Borrower", GHL_COBORROWER_SUBMISSION_TAG],
        }
        if custom_fields:
            payload["customFields"] = custom_fields

        response = requests.post(
            f"{api_base}/contacts/upsert",
            headers=get_ghl_headers(),
            json=payload,
            timeout=30,
        )
        body = response.json() if response.content else {}
        contact_id = extract_ghl_contact_id({"body": body})
        trigger = (
            retrigger_ghl_tag(contact_id, GHL_COBORROWER_SUBMISSION_TAG)
            if contact_id and response.status_code in (200, 201)
            else None
        )
        return {
            "success": response.status_code in (200, 201),
            "statusCode": response.status_code,
            "contactId": contact_id,
            "email": email,
            "trigger": trigger,
            "body": body,
        }
    except Exception as exc:
        logging.exception("Co-borrower GHL notification failed.")
        return {"success": False, "message": str(exc)}


@app.route(
    route="referrer-lookup",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "OPTIONS"],
)
def referrer_lookup(req: func.HttpRequest) -> func.HttpResponse:
    """Resolve a reusable public REF code without exposing the private RF ID."""
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    referral_code = clean_value(req.params.get("code")).upper()
    if not referral_code.startswith("REF-"):
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": "A valid REF referral code is required.",
            }),
            status_code=400,
            mimetype="application/json",
        ))

    conn = None
    cursor = None
    try:
        conn = get_sql_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT TOP 1 ReferralCode, FirstName, MiddleName, LastName,
                Email, Phone, Profession
            FROM dbo.Referrers
            WHERE ReferralCode = ? AND IsActive = 1
        """, referral_code)
        referrer = cursor.fetchone()

        if not referrer:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Referrer code not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "referrer": {
                    "referralCode": referrer.ReferralCode,
                    "firstName": referrer.FirstName or "",
                    "middleName": referrer.MiddleName or "",
                    "lastName": referrer.LastName or "",
                    "email": referrer.Email or "",
                    "phone": referrer.Phone or "",
                    "profession": referrer.Profession or "",
                },
            }),
            status_code=200,
            mimetype="application/json",
        ))
    except Exception as exc:
        logging.exception("Referrer lookup failed.")
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": str(exc)}),
            status_code=500,
            mimetype="application/json",
        ))
    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


@app.route(route="uploadclient", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "OPTIONS"])
def uploadclient(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        form = req.form
        files = req.files
        uploaded_file = files.get("file")

        existing_unique_id = clean_value(form.get("uniqueId"))
        is_initial_submission = not bool(existing_unique_id)

        first_name = clean_value(form.get("firstName"))
        middle_name = clean_value(form.get("middleName"))
        last_name = clean_value(form.get("lastName"))
        email = clean_value(form.get("email"))
        raw_phone = clean_value(form.get("phone"))

        try:
            phone = normalize_phone_for_storage(raw_phone, allow_blank=False)
        except ValueError:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Enter a valid Australian phone number.",
                    "field": "phone",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        logging.info(
            "Client phone normalized for submission | raw=%s normalized=%s",
            raw_phone,
            phone,
        )

        lead_type = clean_value(form.get("leadType") or form.get("source") or "Broker")
        source = clean_value(form.get("source") or lead_type or "Broker")
        uploader_type = clean_value(form.get("uploaderType"))
        upload_source = clean_value(form.get("uploadSource"))

        raw_document_type = get_form_value(
            form,
            "documentType",
            "DocumentType",
            "document_type",
        )
        document_type = normalize_document_type(raw_document_type)
        uploaded_filename = uploaded_file.filename if uploaded_file else ""
        blob_url = ""
        uploaded_document_id = None

        classification_type = get_form_value(form, "classificationType", "ClassificationType", "classification_type")
        borrower_type = get_form_value(form, "borrowerType", "BorrowerType", "borrower_type")
        objective = get_form_value(form, "objective", "Objective")
        loan_type = get_form_value(form, "loanType", "LoanType", "loan_type")
        purpose = get_form_value(form, "purpose", "Purpose")
        transaction_type = get_form_value(form, "transactionType", "TransactionType", "transaction_type")
        with_borrowers_guarantors = get_form_value(
            form,
            "withBorrowersGuarantors",
            "WithBorrowersGuarantors",
            "with_borrowers_guarantors",
            "withBorrowers",
            "WithBorrowers",
        )
        co_borrower_field_names = (
            "coBorrowers",
            "CoBorrowers",
            "co_borrowers",
            "coBorrowersJson",
            "CoBorrowersJson",
            "additionalCoBorrowers",
            "AdditionalCoBorrowers",
            "additional_co_borrowers",
        )
        co_borrowers_were_supplied = any(
            field_name in form for field_name in co_borrower_field_names
        )
        co_borrowers = normalize_co_borrowers(
            get_form_value(form, *co_borrower_field_names)
        )
        anticipated_settlement_date = get_form_value(
            form,
            "anticipatedSettlementDate",
            "AnticipatedSettlementDate",
            "anticipated_settlement_date",
        )

        veda_issues = get_form_value(form, "vedaIssues", "VedaIssues", "veda_issues")
        conduct_issues = get_form_value(form, "conductIssues", "ConductIssues", "conduct_issues")
        client_needs_objectives = get_form_value(
            form,
            "clientNeedsObjectives",
            "ClientNeedsObjectives",
            "client_needs_objectives",
        )
        applicant_background = get_form_value(
            form,
            "applicantBackground",
            "ApplicantBackground",
            "applicant_background",
        )
        explanation_of_income = get_form_value(
            form,
            "explanationOfIncome",
            "ExplanationOfIncome",
            "explanation_of_income",
        )
        security = get_form_value(form, "security", "Security")
        loan_amount = get_optional_form_value(form, "loanAmount", "LoanAmount", "loan_amount")
        security_value = get_optional_form_value(form, "securityValue", "SecurityValue", "security_value")
        lvr = calculate_loan_lvr(loan_amount, security_value)
        special_notes = get_form_value(form, "specialNotes", "SpecialNotes", "special_notes")

        referrer_profession = get_form_value(
            form, "referrerProfession", "ReferrerProfession", "referrer_profession"
        )
        unique_referrer_code = get_form_value(
            form, "uniqueReferrerCode", "UniqueReferrerCode", "unique_referrer_code"
        )
        has_property = get_form_value(form, "hasProperty", "HasProperty", "has_property")
        property_type = get_form_value(form, "propertyType", "PropertyType", "property_type")
        has_multiple_properties = get_form_value(
            form, "hasMultipleProperties", "HasMultipleProperties", "has_multiple_properties"
        )
        is_self_employed = get_form_value(
            form, "isSelfEmployed", "IsSelfEmployed", "is_self_employed"
        )
        has_tax_return = get_form_value(form, "hasTaxReturn", "HasTaxReturn", "has_tax_return")
        dpn_issues = get_form_value(form, "dpnIssues", "DpnIssues", "dpn_issues")
        dpn_details = get_form_value(form, "dpnDetails", "DpnDetails", "dpn_details")
        is_client_compliant = get_form_value(
            form, "isClientCompliant", "IsClientCompliant", "is_client_compliant"
        )
        pain_point = get_form_value(form, "painPoint", "PainPoint", "pain_point")
        heard_about_us = get_form_value(form, "heardAboutUs", "HeardAboutUs", "heard_about_us")
        sbr_funding_account_manager = get_form_value(
            form,
            "sbrFundingAccountManager",
            "SbrFundingAccountManager",
            "sbr_funding_account_manager",
        )

        normalized_source = source.strip().lower().replace("_", "-").replace(" ", "-")
        uses_simplified_intake = normalized_source in ("direct-client", "referral")
        is_referral_intake = normalized_source == "referral"
        is_direct_client_intake = normalized_source == "direct-client"

        legacy_required_values = {
            "firstName": first_name,
            "lastName": last_name,
            "email": email,
            "phone": phone,
            "source": source,
            "classificationType": classification_type,
            "borrowerType": borrower_type,
            "objective": objective,
            "loanType": loan_type,
            "purpose": purpose,
            "transactionType": transaction_type,
            "anticipatedSettlementDate": anticipated_settlement_date,
        }

        simplified_required_values = {
            "firstName": first_name,
            "lastName": last_name,
            "email": email,
            "phone": phone,
            "source": source,
            "borrowerType": borrower_type,
            "transactionType": transaction_type,
            "withBorrowersGuarantors": with_borrowers_guarantors,
            "clientNeedsObjectives": client_needs_objectives,
            "hasProperty": has_property,
            "isSelfEmployed": is_self_employed,
            "hasTaxReturn": has_tax_return,
        }

        if is_referral_intake:
            simplified_required_values.update({
                "referrerProfession": referrer_profession,
                "dpnIssues": dpn_issues,
                "isClientCompliant": is_client_compliant,
            })
        elif is_direct_client_intake:
            simplified_required_values["heardAboutUs"] = heard_about_us

        if uses_simplified_intake and has_property.strip().lower() == "yes":
            simplified_required_values["propertyType"] = property_type

        required_values = (
            simplified_required_values if uses_simplified_intake else legacy_required_values
        )
        required_labels = {
            **SIMPLIFIED_INTAKE_FIELDS,
            **REFERRAL_INTAKE_FIELDS,
            "heardAboutUs": "How you heard about us",
            "propertyType": "Property type",
        } if uses_simplified_intake else REQUIRED_INTAKE_FIELDS

        missing_required_fields = [
            required_labels[field_name]
            for field_name, field_value in required_values.items()
            if not field_value
        ]

        if missing_required_fields:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Missing required fields.",
                    "missingFields": missing_required_fields,
                }),
                status_code=400,
                mimetype="application/json"
            ))

        if (
            is_initial_submission
            and with_borrowers_guarantors.strip().lower() == "yes"
            and not co_borrowers
        ):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Add at least one co-borrower before submitting.",
                    "field": "coBorrowers",
                }),
                status_code=400,
                mimetype="application/json"
            ))

        required_documents = get_required_documents(transaction_type, {
            "Source": source, "LeadType": lead_type, "BorrowerType": borrower_type,
            "IsSelfEmployed": is_self_employed, "HasProperty": has_property,
            "HasTaxReturn": has_tax_return,
        })

        if not required_documents:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Unsupported transaction type.",
                    "transactionType": transaction_type,
                }),
                status_code=400,
                mimetype="application/json"
            ))

        normalized_transaction_type = normalize_transaction_type(transaction_type)

        logging.info(
            "Upload validation | transaction raw=%s normalized=%s | "
            "document raw=%s normalized=%s | allowed=%s",
            transaction_type,
            normalized_transaction_type,
            raw_document_type,
            document_type,
            required_documents,
        )

        if document_type and not is_valid_document_type(
            normalized_transaction_type,
            document_type,
        ):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "The selected document type is not valid for this transaction type.",
                    "transactionType": transaction_type,
                    "normalizedTransactionType": normalized_transaction_type,
                    "documentType": raw_document_type,
                    "normalizedDocumentType": document_type,
                    "allowedDocumentTypes": required_documents,
                }),
                status_code=400,
                mimetype="application/json"
            ))

        referrer_first_name = get_form_value(form, "referrerFirstName", "ReferrerFirstName", "referrer_first_name")
        referrer_middle_name = get_form_value(form, "referrerMiddleName", "ReferrerMiddleName", "referrer_middle_name")
        referrer_last_name = get_form_value(form, "referrerLastName", "ReferrerLastName", "referrer_last_name")
        raw_referrer_phone = get_form_value(form, "referrerPhone", "ReferrerPhone", "referrer_phone")
        referrer_email = get_form_value(form, "referrerEmail", "ReferrerEmail", "referrer_email")

        try:
            referrer_phone = normalize_phone_for_storage(raw_referrer_phone)
        except ValueError:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Enter a valid referrer phone number.",
                    "field": "referrerPhone",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        if source.lower() == "direct-client":
            referrer_first_name = ""
            referrer_middle_name = ""
            referrer_last_name = ""
            referrer_phone = ""
            referrer_email = ""
            referrer_profession = ""
            unique_referrer_code = ""

        if not is_referral_intake:
            dpn_issues = ""
            dpn_details = ""
            is_client_compliant = ""

        if not is_direct_client_intake:
            heard_about_us = ""
            sbr_funding_account_manager = ""

        conn = get_sql_connection()
        cursor = conn.cursor()

        referrer_account = None
        if source.lower() != "direct-client" and referrer_email:
            referrer_account = upsert_referrer_account(
                cursor,
                unique_referrer_code,
                referrer_first_name,
                referrer_middle_name,
                referrer_last_name,
                referrer_email,
                referrer_phone,
                referrer_profession,
            )
            unique_referrer_code = referrer_account["referralCode"]

        accountant = None
        effective_profession = (
            referrer_account["profession"] if referrer_account else referrer_profession
        )
        accountant_name = get_form_value(form, "accountantName", "AccountantName", "accountant_name")
        accountant_email = get_form_value(form, "accountantEmail", "AccountantEmail", "accountant_email").lower()
        accountant_phone = get_form_value(form, "accountantPhone", "AccountantPhone", "accountant_phone")
        accountant_dial_code = get_form_value(
            form,
            "accountantPhoneDialCode",
            "accountantDialCode",
            "accountantPhoneCountryCode",
            "AccountantPhoneCountryCode",
        )
        has_accountant_details = any([accountant_name, accountant_email, accountant_phone])
        profession_requires_accountant = bool(re.fullmatch(
            r"liquidator\s*/\s*insolvency practitioner",
            clean_value(effective_profession),
            re.IGNORECASE,
        ))

        program_type = ""
        if is_initial_submission and is_referral_intake and profession_requires_accountant:
            program_type = get_form_value(form, "programType")
            if program_type and program_type not in ("SBR Funding", "Liquidation Funding", "Liquidation Fee"):
                conn.rollback()
                close_sql_resources(cursor, conn)
                return add_cors(func.HttpResponse(
                    json.dumps({"success": False, "message": "Select a valid Type of Program."}),
                    status_code=400,
                    mimetype="application/json",
                ))

        if is_initial_submission and is_referral_intake and (has_accountant_details or profession_requires_accountant):
            errors = []
            if not referrer_account:
                errors.append("Enter the referrer details.")
            if not accountant_name or len(accountant_name.encode("utf-16-le")) > 400:
                errors.append("Enter an accountant name of up to 200 characters.")
            if accountant_email and (
                len(accountant_email.encode("utf-16-le")) > 508
                or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", accountant_email)
            ):
                errors.append("Enter a valid accountant email address.")

            mobile_input = accountant_phone
            if accountant_dial_code and mobile_input and not mobile_input.startswith("+"):
                dial_digits = re.sub(r"[^+\d]", "", accountant_dial_code)
                if dial_digits:
                    # Country selectors send the dial code separately. Remove the
                    # local trunk zero before joining, e.g. +61 + 04... -> +614...
                    local_digits = re.sub(r"\D", "", mobile_input)
                    if local_digits.startswith("0"):
                        local_digits = local_digits[1:]
                    mobile_input = f"{dial_digits}{local_digits}"

            try:
                mobile = normalize_phone_for_storage(mobile_input, allow_blank=False)
            except ValueError:
                errors.append("Enter a valid accountant mobile number.")
                mobile = ""

            if errors:
                conn.rollback()
                close_sql_resources(cursor, conn)
                return add_cors(func.HttpResponse(
                    json.dumps({"success": False, "message": " ".join(errors)}),
                    status_code=400,
                    mimetype="application/json",
                ))

            accountant = {
                "name": accountant_name,
                "email": accountant_email,
                "phone": mobile,
            }

        if existing_unique_id:
            cursor.execute("""
                SELECT TOP 1
                    Id,
                    UniqueId,
                    FirstName,
                    MiddleName,
                    LastName,
                    Email
                FROM Clients
                WHERE UniqueId = ?
            """, existing_unique_id)

            existing_client = cursor.fetchone()

            if not existing_client:
                cursor.close()
                conn.close()

                return add_cors(func.HttpResponse(
                    json.dumps({
                        "success": False,
                        "message": "Client Unique ID not found."
                    }),
                    status_code=404,
                    mimetype="application/json"
                ))

            client_id = existing_client.Id
            unique_id = existing_client.UniqueId
            first_name = first_name or existing_client.FirstName or ""
            middle_name = middle_name or existing_client.MiddleName or ""
            last_name = last_name or existing_client.LastName or ""
            email = email or existing_client.Email or ""

            cursor.execute("""
                UPDATE Clients
                SET
                    FirstName = ?,
                    MiddleName = ?,
                    LastName = ?,
                    Email = ?,
                    Phone = ?,
                    LeadType = ?,
                    Source = ?,
                    ClassificationType = ?,
                    BorrowerType = ?,
                    Objective = ?,
                    LoanType = ?,
                    Purpose = ?,
                    TransactionType = ?,
                    WithBorrowersGuarantors = ?,
                    AnticipatedSettlementDate = ?,
                    VedaIssues = ?,
                    ConductIssues = ?,
                    ClientNeedsObjectives = ?,
                    ApplicantBackground = ?,
                    ExplanationOfIncome = ?,
                    Security = ?,
                    LoanAmount = ?,
                    SecurityValue = ?,
                    Lvr = ?,
                    SpecialNotes = ?,
                    Status = ?,
                    ReferrerFirstName = ?,
                    ReferrerMiddleName = ?,
                    ReferrerLastName = ?,
                    ReferrerPhone = ?,
                    ReferrerEmail = ?
                WHERE Id = ?
            """, (
                first_name,
                middle_name,
                last_name,
                email,
                phone,
                lead_type,
                source,
                classification_type,
                borrower_type,
                objective,
                loan_type,
                purpose,
                transaction_type,
                with_borrowers_guarantors,
                anticipated_settlement_date,
                veda_issues,
                conduct_issues,
                client_needs_objectives,
                applicant_background,
                explanation_of_income,
                security,
                loan_amount,
                security_value,
                lvr,
                special_notes,
                "Pending Team Call",
                referrer_first_name,
                referrer_middle_name,
                referrer_last_name,
                referrer_phone,
                referrer_email,
                client_id,
            ))

        else:
            unique_id = f"CL-{uuid.uuid4().hex[:8].upper()}"

            cursor.execute("""
                INSERT INTO Clients (
                    UniqueId,
                    FirstName,
                    MiddleName,
                    LastName,
                    Email,
                    Phone,
                    LeadType,
                    Source,
                    ClassificationType,
                    BorrowerType,
                    Objective,
                    LoanType,
                    Purpose,
                    TransactionType,
                    WithBorrowersGuarantors,
                    AnticipatedSettlementDate,
                    VedaIssues,
                    ConductIssues,
                    ClientNeedsObjectives,
                    ApplicantBackground,
                    ExplanationOfIncome,
                    Security,
                    LoanAmount,
                    SecurityValue,
                    Lvr,
                    SpecialNotes,
                    Status,
                    ReferrerFirstName,
                    ReferrerMiddleName,
                    ReferrerLastName,
                    ReferrerPhone,
                    ReferrerEmail,
                    PasswordHash,
                    MustChangePassword,
                    PasswordChangedDate,
                    DocumentType,
                    FileName,
                    FileUrl
                )
                OUTPUT INSERTED.Id
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                unique_id,
                first_name,
                middle_name,
                last_name,
                email,
                phone,
                lead_type,
                source,
                classification_type,
                borrower_type,
                objective,
                loan_type,
                purpose,
                transaction_type,
                with_borrowers_guarantors,
                anticipated_settlement_date,
                veda_issues,
                conduct_issues,
                client_needs_objectives,
                applicant_background,
                explanation_of_income,
                security,
                loan_amount,
                security_value,
                lvr,
                special_notes,
                "Pending Team Call",
                referrer_first_name,
                referrer_middle_name,
                referrer_last_name,
                referrer_phone,
                referrer_email,
                None,
                1,
                None,
                document_type,
                uploaded_filename,
                blob_url,
            ))

            client_id = cursor.fetchone()[0]

        cursor.execute("""
            UPDATE Clients
            SET
                ReferrerProfession = ?,
                UniqueReferrerCode = ?,
                HasProperty = ?,
                PropertyType = ?,
                HasMultipleProperties = ?,
                IsSelfEmployed = ?,
                HasTaxReturn = ?,
                DpnIssues = ?,
                DpnDetails = ?,
                IsClientCompliant = ?,
                PainPoint = ?,
                HeardAboutUs = ?,
                SbrFundingAccountManager = ?
            WHERE Id = ?
        """, (
            referrer_profession,
            unique_referrer_code,
            has_property,
            property_type,
            has_multiple_properties,
            is_self_employed,
            has_tax_return,
            dpn_issues,
            dpn_details,
            is_client_compliant,
            pain_point,
            heard_about_us,
            sbr_funding_account_manager,
            client_id,
        ))

        if referrer_account:
            cursor.execute("""
                UPDATE Clients
                SET ReferrerAccountId = ?, UniqueReferrerCode = ?
                WHERE Id = ?
            """, referrer_account["id"], unique_referrer_code, client_id)

        if accountant:
            cursor.execute("""
                UPDATE dbo.Clients
                SET AccountantName = ?, AccountantEmail = ?, AccountantPhone = ?
                WHERE Id = ?
            """, accountant["name"], accountant["email"] or None, accountant["phone"], client_id)

        if program_type:
            cursor.execute("UPDATE dbo.Clients SET ProgramType = ? WHERE Id = ?", program_type, client_id)

        if co_borrowers_were_supplied:
            replace_client_co_borrowers(cursor, client_id, co_borrowers)
        else:
            co_borrowers = get_client_co_borrowers(cursor, client_id)

        if uploaded_file:
            storage_connection_string = os.getenv("STORAGE_CONNECTION_STRING")
            container_name = os.getenv("BLOB_CONTAINER_NAME", "client-files")

            blob_service = BlobServiceClient.from_connection_string(
                storage_connection_string
            )
            container_client = blob_service.get_container_client(container_name)

            safe_filename = uploaded_filename.replace(" ", "_")
            blob_name = f"{unique_id}/{uuid.uuid4().hex}-{safe_filename}"

            blob_client = container_client.get_blob_client(blob_name)
            blob_client.upload_blob(uploaded_file.stream.read(), overwrite=True)

            blob_url = blob_client.url

            # Re-upload flow:
            # If the client uploads a new file for the same document type after rejection,
            # remove the old rejected document row so the portal shows only the new Pending file.
            cursor.execute("""
                SELECT
                    Id,
                    BlobUrl
                FROM Documents
                WHERE ClientId = ?
                  AND LOWER(DocumentType) = LOWER(?)
                  AND LOWER(COALESCE(Status, 'Pending')) IN ('rejected', 'declined', 'failed')
            """, (
                client_id,
                document_type,
            ))

            rejected_documents = cursor.fetchall()

            for rejected_document in rejected_documents:
                rejected_blob_url = rejected_document.BlobUrl

                if rejected_blob_url:
                    try:
                        parsed_rejected_url = urlparse(rejected_blob_url)
                        rejected_path_parts = parsed_rejected_url.path.lstrip("/").split("/", 1)

                        if len(rejected_path_parts) == 2:
                            rejected_blob_name = unquote(rejected_path_parts[1])
                            container_client.delete_blob(rejected_blob_name)
                    except Exception:
                        logging.exception(
                            "Failed to delete old rejected blob for document %s.",
                            rejected_document.Id,
                        )

            cursor.execute("""
                DELETE FROM Documents
                WHERE ClientId = ?
                  AND LOWER(DocumentType) = LOWER(?)
                  AND LOWER(COALESCE(Status, 'Pending')) IN ('rejected', 'declined', 'failed')
            """, (
                client_id,
                document_type,
            ))

            cursor.execute("""
                INSERT INTO Documents (
                    ClientId,
                    DocumentType,
                    FileName,
                    BlobUrl,
                    Status,
                    VerifiedBy,
                    VerifiedDate,
                    Remarks
                )
                OUTPUT INSERTED.Id
                VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL)
            """, (
                client_id,
                document_type,
                uploaded_filename,
                blob_url,
                "Pending",
            ))
            uploaded_document_id = cursor.fetchone()[0]
            schedule_document_sms(cursor, client_id, "received", uploaded_document_id)

            cursor.execute("""
                UPDATE Clients
                SET
                    DocumentType = ?,
                    FileName = ?,
                    FileUrl = ?
                WHERE Id = ?
            """, (
                document_type,
                uploaded_filename,
                blob_url,
                client_id
            ))

        document_status = update_client_workflow_status(cursor, client_id)

        client_name = " ".join(
            part for part in (first_name, middle_name, last_name) if part
        ) or unique_id

        if is_initial_submission:
            submission_detail = (
                f" and uploaded {format_document_type(document_type)}"
                if uploaded_file and document_type
                else ""
            )
            create_admin_notification(
                cursor,
                client_id=client_id,
                unique_id=unique_id,
                client_name=client_name,
                title="New Client Submission",
                message=f"{client_name} submitted a new client application{submission_detail}.",
                notification_type="client",
                document_type=document_type if uploaded_file else "",
                source=source,
                document_id=uploaded_document_id,
            )
        elif uploaded_file:
            document_label = format_document_type(document_type) or "a document"
            uploader_label = uploader_type or "Client"
            create_admin_notification(
                cursor,
                client_id=client_id,
                unique_id=unique_id,
                client_name=client_name,
                title="New Document Upload",
                message=f"{client_name} uploaded {document_label} ({uploader_label} Upload).",
                notification_type="file",
                document_type=document_type,
                source=upload_source or f"{uploader_label} Portal",
                document_id=uploaded_document_id,
            )

        conn.commit()
        cursor.close()
        conn.close()

        ghl_sync = sync_client_to_ghl(
            unique_id=unique_id,
            first_name=first_name,
            middle_name=middle_name,
            last_name=last_name,
            email=email,
            phone=phone,
            lead_type=lead_type,
            source=source,
            classification_type=classification_type,
            borrower_type=borrower_type,
            objective=objective,
            loan_type=loan_type,
            purpose=purpose,
            transaction_type=transaction_type,
            with_borrowers_guarantors=with_borrowers_guarantors,
            anticipated_settlement_date=anticipated_settlement_date,
            referrer_first_name=referrer_first_name,
            referrer_middle_name=referrer_middle_name,
            referrer_last_name=referrer_last_name,
            referrer_phone=referrer_phone,
            referrer_email=referrer_email,
            uploaded_documents=document_status["uploadedDocuments"],
            missing_documents=document_status["outstandingDocuments"],
            required_documents=document_status["requiredDocuments"],
        )

        referrer_notification = {
            "success": False,
            "skipped": True,
            "message": "No referrer account is linked to this submission.",
        }
        if is_initial_submission and referrer_account:
            client_name = " ".join(filter(None, [first_name, middle_name, last_name]))
            referrer_notification = notify_referrer_via_ghl(
                referrer_account,
                client_name,
            )
            referrer_contact_id = clean_value(
                referrer_notification.get("contactId")
                if isinstance(referrer_notification, dict)
                else ""
            )
            if referrer_contact_id:
                try:
                    ref_conn = get_sql_connection()
                    ref_cursor = ref_conn.cursor()
                    ref_cursor.execute(
                        "UPDATE dbo.Referrers SET GHLContactId = ?, UpdatedAt = SYSUTCDATETIME() WHERE Id = ?",
                        referrer_contact_id,
                        referrer_account["id"],
                    )
                    if clean_value(referrer_account.get("phone")):
                        schedule_document_sms(ref_cursor, client_id, "referral")
                    ref_conn.commit()
                    ref_cursor.close()
                    ref_conn.close()
                except Exception:
                    logging.exception("Failed to save the referrer GHL contact ID.")

        co_borrower_notifications = []
        if is_initial_submission and co_borrowers:
            client_name = " ".join(filter(None, [first_name, middle_name, last_name]))
            co_borrower_notifications = [
                notify_co_borrower_via_ghl(co_borrower, client_name)
                for co_borrower in co_borrowers
                if clean_value(co_borrower.get("email"))
            ]

        ghl_contact_id = extract_ghl_contact_id(ghl_sync)
        ghl_submission_trigger = {
            "success": False,
            "skipped": True,
            "message": "Not an initial submission, GHL sync failed, or GHL contact was not resolved.",
        }

        submission_sms_scheduled = False
        try:
            ghl_location_id = os.getenv("GHL_LOCATION_ID", "").strip()

            conn = get_sql_connection()
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE Clients
                SET
                    GHLContactId = COALESCE(NULLIF(?, ''), GHLContactId),
                    GHLLocationId = COALESCE(NULLIF(?, ''), GHLLocationId),
                    CreatedInGHL = ?,
                    Status = ?
                WHERE Id = ?
            """, (
                ghl_contact_id,
                ghl_location_id,
                bool(ghl_sync.get("success")) if isinstance(ghl_sync, dict) else False,
                "Pending Team Call",
                client_id,
            ))
            if is_initial_submission and ghl_contact_id and isinstance(ghl_sync, dict) and ghl_sync.get("success"):
                schedule_submission_sms(cursor, client_id)
                schedule_document_sms(cursor, client_id, "reminder1")
                submission_sms_scheduled = True
            conn.commit()
            cursor.close()
            conn.close()
        except Exception:
            submission_sms_scheduled = False
            if conn:
                conn.rollback()
            close_sql_resources(cursor, conn)
            logging.exception("Failed to update GHL sync metadata on client record.")

        if (
            is_initial_submission
            and isinstance(ghl_sync, dict)
            and ghl_sync.get("success")
            and ghl_contact_id
        ):
            ghl_submission_trigger = start_submission_workflow(
                ghl_contact_id,
            )


        accountant_notification = None
        liquidator_client_notification = None
        if accountant:
            client_name = " ".join(filter(None, [first_name, middle_name, last_name]))
            if ghl_contact_id and ghl_sync.get("success"):
                liquidator_client_notification = notify_client_of_liquidator_referral(
                    ghl_contact_id, email, client_name,
                )
            else:
                liquidator_client_notification = {
                    "success": False,
                    "skipped": True,
                    "message": "The client GHL contact could not be synced.",
                }
            existing_recipient_emails = {
                email.lower(),
                clean_value(referrer_account["email"] if referrer_account else referrer_email).lower(),
            }
            if not accountant["email"]:
                accountant_notification = {
                    "success": False,
                    "skipped": True,
                    "message": "No accountant email address was supplied.",
                }
            elif accountant["email"] in existing_recipient_emails:
                accountant_notification = {
                    "success": False,
                    "skipped": True,
                    "message": "The accountant email is already a client or referrer recipient.",
                }
            else:
                accountant_notification = notify_accountant_via_ghl(accountant, client_name)

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Client application submitted successfully.",
                "submissionSmsScheduled": submission_sms_scheduled,
                "clientId": client_id,
                "uniqueId": unique_id,
                "blobUrl": blob_url,
                "leadType": format_lead_type(lead_type),
                "source": format_lead_type(source),
                "status": "Pending Team Call",
                "referrerAccount": (
                    {
                        "created": referrer_account["created"],
                        "referrerId": referrer_account["referrerId"],
                        "referralCode": referrer_account["referralCode"],
                        "email": referrer_account["email"],
                    }
                    if referrer_account
                    else None
                ),
                "referrerNotification": referrer_notification,
                "accountantNotification": accountant_notification,
                "liquidatorClientNotification": liquidator_client_notification,
                "coBorrowerNotifications": co_borrower_notifications,
                "intake": {
                    "classificationType": classification_type,
                    "borrowerType": borrower_type,
                    "objective": objective,
                    "loanType": loan_type,
                    "purpose": purpose,
                    "transactionType": transaction_type,
                    "withBorrowersGuarantors": with_borrowers_guarantors,
                    "coBorrowers": co_borrowers,
                    "anticipatedSettlementDate": anticipated_settlement_date,
                    "vedaIssues": veda_issues,
                    "conductIssues": conduct_issues,
                    "clientNeedsObjectives": client_needs_objectives,
                    "applicantBackground": applicant_background,
                    "explanationOfIncome": explanation_of_income,
                    "security": security,
                    "loanAmount": loan_amount,
                    "securityValue": security_value,
                    "lvr": lvr,
                    "specialNotes": special_notes,
                    "referrer": {
                        "firstName": referrer_first_name,
                        "middleName": referrer_middle_name,
                        "lastName": referrer_last_name,
                        "phone": referrer_phone,
                        "email": referrer_email,
                    },
                },
                "documentStatus": {
                    "transactionType": transaction_type,
                    "requiredDocuments": [
                        format_document_type(item)
                        for item in document_status["requiredDocuments"]
                    ],
                    "requiredDocumentsText": format_required_documents_for_ghl(
                        transaction_type
                    ),
                    "uploadedDocuments": [
                        format_document_type(item)
                        for item in document_status["uploadedDocuments"]
                    ],
                    "waivedDocuments": [
                        format_document_type(item)
                        for item in document_status["waivedDocuments"]
                    ],
                    "missingDocuments": [
                        format_document_type(item)
                        for item in document_status["missingDocuments"]
                    ],
                    "isComplete": document_status["isComplete"],
                },
                "ghlSync": ghl_sync,
                "ghlSubmissionTrigger": ghl_submission_trigger,
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Upload failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e)
            }),
            status_code=500,
            mimetype="application/json"
        ))


@app.route(route="notifications", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def get_admin_notifications(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()
        refresh_notification_records(conn, cursor)
        cursor.execute("""
            SELECT TOP 100
                n.Id, n.ClientId, n.UniqueId, n.ClientName, n.Title, n.Message,
                n.NotificationType, n.DocumentType, n.Source, n.RedirectTo,
                n.IsRead, n.CreatedAt, c.Email AS ClientEmail
            FROM AdminNotifications n
            LEFT JOIN Clients c ON c.Id = n.ClientId
            ORDER BY n.CreatedAt DESC, n.Id DESC
        """)
        notifications = []
        for row in cursor.fetchall():
            notifications.append({
                "id": row.Id,
                "clientId": row.ClientId,
                "uniqueId": row.UniqueId or "",
                "clientName": row.ClientName or "",
                "email": row.ClientEmail or "",
                "title": row.Title,
                "message": row.Message,
                "type": row.NotificationType or "notice",
                "documentType": format_document_type(row.DocumentType or ""),
                "source": row.Source or "",
                "redirectTo": row.RedirectTo or "/dashboard/client-search",
                "unread": not bool(row.IsRead),
                "createdAt": row.CreatedAt.isoformat() + "Z" if row.CreatedAt else None,
            })
        return add_cors(func.HttpResponse(
            json.dumps({"success": True, "notifications": notifications}),
            status_code=200,
            mimetype="application/json",
        ))
    except Exception as exc:
        logging.exception("Failed to load admin notifications.")
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": str(exc)}),
            status_code=500,
            mimetype="application/json",
        ))
    finally:
        close_sql_resources(cursor, conn)


@app.route(route="notifications/{notification_id}", auth_level=func.AuthLevel.ANONYMOUS, methods=["PATCH", "OPTIONS"])
def update_admin_notification(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        notification_id = int(req.route_params.get("notification_id"))
        payload = req.get_json() if req.get_body() else {}
        is_read = bool(payload.get("isRead", True))
        conn = get_sql_connection()
        cursor = conn.cursor()
        ensure_admin_notifications_table(cursor)
        cursor.execute(
            "UPDATE AdminNotifications SET IsRead = ? WHERE Id = ?",
            is_read,
            notification_id,
        )
        conn.commit()
        return add_cors(func.HttpResponse(
            json.dumps({"success": True}),
            status_code=200,
            mimetype="application/json",
        ))
    except (TypeError, ValueError):
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": "Invalid notification id."}),
            status_code=400,
            mimetype="application/json",
        ))
    except Exception as exc:
        logging.exception("Failed to update admin notification.")
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": str(exc)}),
            status_code=500,
            mimetype="application/json",
        ))
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route(route="notifications/mark-all-read", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "OPTIONS"])
def mark_all_admin_notifications_read(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        conn = get_sql_connection()
        cursor = conn.cursor()
        ensure_admin_notifications_table(cursor)
        cursor.execute("UPDATE AdminNotifications SET IsRead = 1 WHERE IsRead = 0")
        conn.commit()
        return add_cors(func.HttpResponse(
            json.dumps({"success": True}),
            status_code=200,
            mimetype="application/json",
        ))
    except Exception as exc:
        logging.exception("Failed to mark admin notifications as read.")
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": str(exc)}),
            status_code=500,
            mimetype="application/json",
        ))
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route(route="documents", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def get_documents(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        client_id = req.params.get("clientId")
        unique_id = req.params.get("uniqueId")
        status = req.params.get("status")

        conn = get_sql_connection()
        cursor = conn.cursor()

        query = """
            SELECT
                d.Id,
                d.ClientId,
                c.UniqueId,
                c.FirstName,
                c.MiddleName,
                c.LastName,
                c.Email,
                d.DocumentType,
                d.FileName,
                d.BlobUrl,
                d.UploadedAt,
                COALESCE(d.Status, 'Pending') AS Status,
                d.VerifiedBy,
                d.VerifiedDate,
                d.Remarks
            FROM Documents d
            INNER JOIN Clients c ON c.Id = d.ClientId
            WHERE 1 = 1
        """

        params = []

        if client_id:
            query += " AND d.ClientId = ?"
            params.append(client_id)

        if unique_id:
            query += " AND c.UniqueId = ?"
            params.append(unique_id)

        if status:
            query += " AND COALESCE(d.Status, 'Pending') = ?"
            params.append(status)

        query += " ORDER BY d.UploadedAt DESC, d.Id DESC"

        cursor.execute(query, params)
        rows = cursor.fetchall()

        documents = []
        for row in rows:
            documents.append({
                "id": row.Id,
                "clientId": row.ClientId,
                "uniqueId": row.UniqueId,
                "clientName": " ".join(filter(None, [
                    row.FirstName,
                    row.MiddleName,
                    row.LastName,
                ])),
                "email": row.Email,
                "documentType": row.DocumentType,
                "documentLabel": format_document_type(row.DocumentType),
                "fileName": row.FileName,
                "fileUrl": row.BlobUrl,
                "uploadedAt": str(row.UploadedAt) if row.UploadedAt else None,
                "status": row.Status,
                "verifiedBy": row.VerifiedBy,
                "verifiedDate": str(row.VerifiedDate) if row.VerifiedDate else None,
                "remarks": row.Remarks,
            })

        cursor.close()
        conn.close()

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "documents": documents,
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Fetch documents failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e),
            }),
            status_code=500,
            mimetype="application/json"
        ))


def update_document_review_status(document_id, new_status, req: func.HttpRequest):
    try:
        data = {}
        try:
            data = req.get_json()
        except Exception:
            data = {}

        verified_by = clean_value(data.get("verifiedBy") or data.get("adminName") or "Admin")
        remarks = clean_value(data.get("remarks"))

        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                d.Id,
                d.ClientId,
                d.DocumentType,
                d.FileName,
                c.UniqueId,
                c.FirstName,
                c.MiddleName,
                c.LastName,
                c.Email,
                c.Phone,
                c.LeadType,
                c.Source,
                c.ClassificationType,
                c.BorrowerType,
                c.Objective,
                c.LoanType,
                c.Purpose,
                c.TransactionType,
                c.WithBorrowersGuarantors,
                c.AnticipatedSettlementDate,
                c.ReferrerFirstName,
                c.ReferrerMiddleName,
                c.ReferrerLastName,
                c.ReferrerPhone,
                c.ReferrerEmail
            FROM Documents d
            INNER JOIN Clients c ON c.Id = d.ClientId
            WHERE d.Id = ?
        """, document_id)

        row = cursor.fetchone()

        if not row:
            cursor.close()
            conn.close()

            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Document not found.",
                }),
                status_code=404,
                mimetype="application/json"
            ))

        verified_date = datetime.utcnow() if new_status == "Verified" else None

        cursor.execute("""
            UPDATE Documents
            SET
                Status = ?,
                VerifiedBy = ?,
                VerifiedDate = ?,
                Remarks = ?
            WHERE Id = ?
        """, (
            new_status,
            verified_by,
            verified_date,
            remarks,
            document_id,
        ))

        document_status = update_client_workflow_status(cursor, row.ClientId)

        conn.commit()
        cursor.close()
        conn.close()

        try:
            sync_client_to_ghl(
                unique_id=row.UniqueId,
                first_name=row.FirstName,
                middle_name=row.MiddleName,
                last_name=row.LastName,
                email=row.Email,
                phone=row.Phone,
                lead_type=row.LeadType,
                source=row.Source,
                classification_type=row.ClassificationType,
                borrower_type=row.BorrowerType,
                objective=row.Objective,
                loan_type=row.LoanType,
                purpose=row.Purpose,
                transaction_type=row.TransactionType,
                with_borrowers_guarantors=row.WithBorrowersGuarantors,
                anticipated_settlement_date=str(row.AnticipatedSettlementDate) if row.AnticipatedSettlementDate else "",
                referrer_first_name=row.ReferrerFirstName,
                referrer_middle_name=row.ReferrerMiddleName,
                referrer_last_name=row.ReferrerLastName,
                referrer_phone=row.ReferrerPhone,
                referrer_email=row.ReferrerEmail,
                uploaded_documents=document_status["uploadedDocuments"],
                missing_documents=document_status["outstandingDocuments"],
                required_documents=document_status["requiredDocuments"],
            )
        except Exception:
            logging.exception("GHL sync after document review failed.")

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": f"Document marked as {new_status}.",
                "document": {
                    "id": row.Id,
                    "clientId": row.ClientId,
                    "uniqueId": row.UniqueId,
                    "documentType": row.DocumentType,
                    "documentLabel": format_document_type(row.DocumentType),
                    "fileName": row.FileName,
                    "status": new_status,
                    "verifiedBy": verified_by,
                    "verifiedDate": verified_date.isoformat() if verified_date else None,
                    "remarks": remarks,
                },
                "documentStatus": {
                    "requiredDocuments": [
                        format_document_type(item)
                        for item in document_status["requiredDocuments"]
                    ],
                    "uploadedDocuments": [
                        format_document_type(item)
                        for item in document_status["uploadedDocuments"]
                    ],
                    "verifiedDocuments": [
                        format_document_type(item)
                        for item in document_status["verifiedDocuments"]
                    ],
                    "waivedDocuments": [
                        format_document_type(item)
                        for item in document_status["waivedDocuments"]
                    ],
                    "missingDocuments": [
                        format_document_type(item)
                        for item in document_status["missingDocuments"]
                    ],
                    "unverifiedDocuments": [
                        format_document_type(item)
                        for item in document_status["unverifiedDocuments"]
                    ],
                    "isComplete": document_status["isComplete"],
                    "progress": document_status["progress"],
                },
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Update document review status failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e),
            }),
            status_code=500,
            mimetype="application/json"
        ))


@app.route(route="documents/{document_id}/verify", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "PUT", "OPTIONS"])
def verify_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    return update_document_review_status(req.route_params.get("document_id"), "Verified", req)


@app.route(route="documents/{document_id}/reject", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "PUT", "OPTIONS"])
def reject_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    return update_document_review_status(req.route_params.get("document_id"), "Rejected", req)


@app.route(route="documents/{document_id}/pending", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST", "PUT", "OPTIONS"])
def pending_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    return update_document_review_status(req.route_params.get("document_id"), "Pending", req)


@app.route(
    route="clients/{client_id}/documents/{document_type}/waive",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "DELETE", "OPTIONS"],
)
def waive_client_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None

    try:
        client_id_text = clean_value(req.route_params.get("client_id"))
        document_type = normalize_document_type(
            req.route_params.get("document_type")
        )

        if not client_id_text.isdigit() or not document_type:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "A valid client ID and document type are required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        client_id = int(client_id_text)
        data = {}

        try:
            data = req.get_json() or {}
        except ValueError:
            data = {}

        waived_by = clean_value(
            data.get("waivedBy") or data.get("adminName") or "Admin"
        )
        remarks = clean_value(data.get("remarks"))

        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP 1 Id, TransactionType, Source, LeadType, BorrowerType,
                IsSelfEmployed, HasProperty, HasTaxReturn
            FROM Clients
            WHERE Id = ?
        """, client_id)
        client = cursor.fetchone()

        if not client:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Client not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        required_documents = get_required_documents(client.TransactionType, client)

        if document_type not in required_documents:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "This document is not required for the client.",
                    "documentType": document_type,
                }),
                status_code=400,
                mimetype="application/json",
            ))

        if req.method == "DELETE":
            cursor.execute("""
                DELETE FROM dbo.DocumentWaivers
                WHERE ClientId = ? AND DocumentType = ?
            """, client_id, document_type)
            action_message = "Document waiver removed."
        else:
            cursor.execute("""
                MERGE dbo.DocumentWaivers AS target
                USING (
                    SELECT ? AS ClientId, ? AS DocumentType
                ) AS source
                ON target.ClientId = source.ClientId
                   AND target.DocumentType = source.DocumentType
                WHEN MATCHED THEN
                    UPDATE SET
                        WaivedBy = ?,
                        Remarks = ?,
                        WaivedAt = SYSUTCDATETIME()
                WHEN NOT MATCHED THEN
                    INSERT (ClientId, DocumentType, WaivedBy, Remarks, WaivedAt)
                    VALUES (?, ?, ?, ?, SYSUTCDATETIME());
            """, (
                client_id,
                document_type,
                waived_by,
                remarks,
                client_id,
                document_type,
                waived_by,
                remarks,
            ))
            action_message = "Document requirement waived."

        document_status = update_client_workflow_status(cursor, client_id)
        conn.commit()

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": action_message,
                "clientId": client_id,
                "documentType": document_type,
                "documentLabel": format_document_type(document_type),
                "waivedBy": waived_by if req.method != "DELETE" else None,
                "remarks": remarks if req.method != "DELETE" else None,
                "documentStatus": document_status,
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except Exception as exc:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass

        logging.exception("Document waiver update failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass


@app.route(
    route="clients/{client_id}/admin-reference-documents/{document_type}",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "POST", "DELETE", "OPTIONS"],
)
def admin_reference_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    new_blob_client = None
    database_committed = False

    try:
        client_id_text = clean_value(req.route_params.get("client_id"))
        document_type = normalize_document_type(
            req.route_params.get("document_type")
        )

        if not client_id_text.isdigit() or not document_type:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "A valid client ID and document type are required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        client_id = int(client_id_text)
        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP 1 Id, TransactionType
            FROM dbo.Clients
            WHERE Id = ?
        """, client_id)
        client = cursor.fetchone()

        if not client:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Client not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        if not is_valid_document_type(client.TransactionType, document_type):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "This document type is not valid for the client.",
                    "documentType": document_type,
                    "allowedDocumentTypes": get_required_documents(client.TransactionType),
                }),
                status_code=400,
                mimetype="application/json",
            ))

        cursor.execute("""
            SELECT TOP 1
                Id,
                ClientId,
                DocumentType,
                FileName,
                BlobUrl,
                UploadedBy,
                UploadedAt
            FROM dbo.AdminReferenceDocuments
            WHERE ClientId = ? AND DocumentType = ?
            ORDER BY UploadedAt DESC, Id DESC
        """, client_id, document_type)
        existing_reference = cursor.fetchone()

        if req.method == "GET":
            reference_document = None

            if existing_reference:
                reference_document = {
                    "id": existing_reference.Id,
                    "clientId": existing_reference.ClientId,
                    "documentType": normalize_document_type(
                        existing_reference.DocumentType
                    ),
                    "documentLabel": format_document_type(
                        existing_reference.DocumentType
                    ),
                    "fileName": existing_reference.FileName,
                    "blobUrl": existing_reference.BlobUrl,
                    "uploadedBy": existing_reference.UploadedBy,
                    "uploadedAt": (
                        existing_reference.UploadedAt.isoformat()
                        if existing_reference.UploadedAt
                        else None
                    ),
                }

            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": True,
                    "clientId": client_id,
                    "documentType": document_type,
                    "referenceDocument": reference_document,
                }),
                status_code=200,
                mimetype="application/json",
            ))

        storage_connection_string = os.getenv("STORAGE_CONNECTION_STRING")
        container_name = os.getenv("BLOB_CONTAINER_NAME", "client-files")

        if not storage_connection_string:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Azure Blob Storage is not configured.",
                }),
                status_code=500,
                mimetype="application/json",
            ))

        blob_service = BlobServiceClient.from_connection_string(
            storage_connection_string
        )
        container_client = blob_service.get_container_client(container_name)

        if req.method == "DELETE":
            if not existing_reference:
                return add_cors(func.HttpResponse(
                    json.dumps({
                        "success": True,
                        "message": "No admin reference document was found.",
                        "clientId": client_id,
                        "documentType": document_type,
                    }),
                    status_code=200,
                    mimetype="application/json",
                ))

            cursor.execute("""
                DELETE FROM dbo.AdminReferenceDocuments
                WHERE Id = ?
            """, existing_reference.Id)
            conn.commit()
            database_committed = True

            try:
                parsed_url = urlparse(existing_reference.BlobUrl)
                path_parts = parsed_url.path.lstrip("/").split("/", 1)

                if len(path_parts) == 2:
                    container_client.delete_blob(unquote(path_parts[1]))
            except Exception:
                logging.exception(
                    "Failed to delete admin reference blob %s.",
                    existing_reference.Id,
                )

            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": True,
                    "message": "Admin reference document removed.",
                    "clientId": client_id,
                    "documentType": document_type,
                }),
                status_code=200,
                mimetype="application/json",
            ))

        uploaded_file = req.files.get("file")

        if not uploaded_file or not clean_value(uploaded_file.filename):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Select an admin reference file to upload.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        uploaded_filename = clean_value(uploaded_file.filename)
        allowed_extensions = {
            ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp",
            ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        }
        file_extension = os.path.splitext(uploaded_filename.lower())[1]

        if file_extension not in allowed_extensions:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Unsupported admin reference file type.",
                    "allowedExtensions": sorted(allowed_extensions),
                }),
                status_code=400,
                mimetype="application/json",
            ))

        uploaded_by = clean_value(
            req.form.get("uploadedBy") or req.form.get("adminName") or "Admin"
        )
        safe_filename = re.sub(
            r"[^A-Za-z0-9._-]+",
            "_",
            uploaded_filename,
        ).strip("._") or f"reference{file_extension}"
        blob_name = (
            f"admin-references/{client_id}/{document_type}/"
            f"{uuid.uuid4().hex}-{safe_filename}"
        )
        new_blob_client = container_client.get_blob_client(blob_name)
        new_blob_client.upload_blob(uploaded_file.stream.read(), overwrite=True)
        new_blob_url = new_blob_client.url

        if existing_reference:
            cursor.execute("""
                UPDATE dbo.AdminReferenceDocuments
                SET
                    FileName = ?,
                    BlobUrl = ?,
                    UploadedBy = ?,
                    UploadedAt = SYSUTCDATETIME()
                WHERE Id = ?
            """, (
                uploaded_filename,
                new_blob_url,
                uploaded_by,
                existing_reference.Id,
            ))
            reference_id = existing_reference.Id
        else:
            cursor.execute("""
                INSERT INTO dbo.AdminReferenceDocuments (
                    ClientId,
                    DocumentType,
                    FileName,
                    BlobUrl,
                    UploadedBy,
                    UploadedAt
                )
                OUTPUT INSERTED.Id
                VALUES (?, ?, ?, ?, ?, SYSUTCDATETIME())
            """, (
                client_id,
                document_type,
                uploaded_filename,
                new_blob_url,
                uploaded_by,
            ))
            reference_id = cursor.fetchone()[0]

        conn.commit()
        database_committed = True

        if existing_reference and existing_reference.BlobUrl:
            try:
                parsed_old_url = urlparse(existing_reference.BlobUrl)
                old_path_parts = parsed_old_url.path.lstrip("/").split("/", 1)

                if len(old_path_parts) == 2:
                    container_client.delete_blob(unquote(old_path_parts[1]))
            except Exception:
                logging.exception(
                    "Failed to delete replaced admin reference blob %s.",
                    existing_reference.Id,
                )

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": (
                    "Admin reference document replaced."
                    if existing_reference
                    else "Admin reference document uploaded."
                ),
                "referenceDocument": {
                    "id": reference_id,
                    "clientId": client_id,
                    "documentType": document_type,
                    "documentLabel": format_document_type(document_type),
                    "fileName": uploaded_filename,
                    "blobUrl": new_blob_url,
                    "uploadedBy": uploaded_by,
                    "uploadedAt": datetime.utcnow().isoformat(),
                },
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except Exception as exc:
        if conn and not database_committed:
            try:
                conn.rollback()
            except Exception:
                pass

        if new_blob_client is not None and not database_committed:
            try:
                new_blob_client.delete_blob()
            except Exception:
                logging.exception(
                    "Failed to clean up an uncommitted admin reference blob."
                )

        logging.exception("Admin reference document request failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass


@app.route(
    route="documents/{document_id}/compare",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def compare_document_with_admin_reference(
    req: func.HttpRequest,
) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None

    try:
        document_id_text = clean_value(req.route_params.get("document_id"))

        if not document_id_text.isdigit():
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "A valid client document ID is required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        if not document_intelligence_is_configured():
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Azure Document Intelligence is not configured in this Function App.",
                }),
                status_code=503,
                mimetype="application/json",
            ))

        document_id = int(document_id_text)
        data = {}

        try:
            data = req.get_json() or {}
        except ValueError:
            data = {}

        compared_by = clean_value(
            data.get("comparedBy") or data.get("adminName") or "AI"
        )
        force_comparison = str(data.get("force") or "").strip().lower() in {
            "1", "true", "yes", "on",
        }
        conn = get_sql_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT TOP 1
                Id,
                ClientId,
                DocumentType,
                FileName,
                BlobUrl
            FROM dbo.Documents
            WHERE Id = ?
        """, document_id)
        document = cursor.fetchone()

        if not document:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Client document not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        document_type = normalize_document_type(document.DocumentType)
        cursor.execute("""
            SELECT TOP 1
                Id,
                ClientId,
                DocumentType,
                FileName,
                BlobUrl
            FROM dbo.AdminReferenceDocuments
            WHERE ClientId = ? AND DocumentType = ?
            ORDER BY UploadedAt DESC, Id DESC
        """, document.ClientId, document_type)
        reference = cursor.fetchone()

        if not reference:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Upload an admin reference document before running AI comparison.",
                    "clientId": document.ClientId,
                    "documentId": document_id,
                    "documentType": document_type,
                }),
                status_code=409,
                mimetype="application/json",
            ))

        supported_extensions = {
            ".pdf", ".jpg", ".jpeg", ".png", ".bmp", ".tif", ".tiff",
            ".heif", ".docx", ".xlsx", ".pptx", ".html",
        }
        client_extension = os.path.splitext(
            clean_value(document.FileName).lower()
        )[1]
        reference_extension = os.path.splitext(
            clean_value(reference.FileName).lower()
        )[1]

        if (
            client_extension not in supported_extensions
            or reference_extension not in supported_extensions
        ):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": (
                        "AI comparison supports PDF, JPEG, PNG, BMP, TIFF, HEIF, "
                        "DOCX, XLSX, PPTX, and HTML files. Convert the unsupported "
                        "file and upload it again."
                    ),
                }),
                status_code=415,
                mimetype="application/json",
            ))

        cursor.close()
        cursor = None
        conn.close()
        conn = None

        client_bytes = download_private_blob(document.BlobUrl)
        reference_bytes = download_private_blob(reference.BlobUrl)

        if not client_bytes or not reference_bytes:
            raise ValueError("One of the comparison files is empty.")

        client_hash = hashlib.sha256(client_bytes).hexdigest()
        reference_hash = hashlib.sha256(reference_bytes).hexdigest()

        if not force_comparison:
            conn = get_sql_connection()
            cursor = conn.cursor()
            cursor.execute("""
                SELECT TOP 1
                    Id,
                    Result,
                    Confidence,
                    ExactMatch,
                    TextSimilarity,
                    KeywordScore,
                    LayoutSimilarity,
                    PredictedDocumentType,
                    ClassifierConfidence,
                    ReasonsJson,
                    ComparedBy,
                    ComparedAt
                FROM dbo.DocumentComparisonResults
                WHERE DocumentId = ?
                  AND AdminReferenceDocumentId = ?
                  AND ClientContentHash = ?
                  AND ReferenceContentHash = ?
                ORDER BY ComparedAt DESC, Id DESC
            """, (
                document_id,
                reference.Id,
                client_hash,
                reference_hash,
            ))
            cached = cursor.fetchone()

            if cached:
                try:
                    cached_reasons = json.loads(cached.ReasonsJson or "[]")
                except (ValueError, TypeError):
                    cached_reasons = []

                return add_cors(func.HttpResponse(
                    json.dumps({
                        "success": True,
                        "message": "Existing automatic comparison loaded.",
                        "comparison": {
                            "id": cached.Id,
                            "documentId": document_id,
                            "adminReferenceDocumentId": reference.Id,
                            "clientId": document.ClientId,
                            "documentType": document_type,
                            "documentLabel": format_document_type(document_type),
                            "clientFileName": document.FileName,
                            "referenceFileName": reference.FileName,
                            "result": cached.Result,
                            "confidence": float(cached.Confidence or 0),
                            "confidencePercent": round(float(cached.Confidence or 0) * 100),
                            "exactMatch": bool(cached.ExactMatch),
                            "textSimilarity": float(cached.TextSimilarity or 0),
                            "keywordScore": float(cached.KeywordScore or 0),
                            "layoutSimilarity": float(cached.LayoutSimilarity or 0),
                            "predictedDocumentType": cached.PredictedDocumentType,
                            "classifierConfidence": (
                                float(cached.ClassifierConfidence)
                                if cached.ClassifierConfidence is not None
                                else None
                            ),
                            "matchedKeywords": [],
                            "reasons": cached_reasons,
                            "requiresHumanReview": cached.Result != "Matched",
                            "comparedBy": cached.ComparedBy,
                            "comparedAt": (
                                cached.ComparedAt.isoformat()
                                if cached.ComparedAt
                                else None
                            ),
                            "cached": True,
                        },
                    }),
                    status_code=200,
                    mimetype="application/json",
                ))

            cursor.close()
            cursor = None
            conn.close()
            conn = None

        comparison = build_document_comparison(
            document_type,
            client_bytes,
            reference_bytes,
        )

        conn = get_sql_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO dbo.DocumentComparisonResults (
                DocumentId,
                AdminReferenceDocumentId,
                ExpectedDocumentType,
                PredictedDocumentType,
                Result,
                Confidence,
                ExactMatch,
                TextSimilarity,
                KeywordScore,
                LayoutSimilarity,
                ClassifierConfidence,
                ClientContentHash,
                ReferenceContentHash,
                ReasonsJson,
                ComparedBy,
                ComparedAt
            )
            OUTPUT INSERTED.Id, INSERTED.ComparedAt
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, SYSUTCDATETIME())
        """, (
            document_id,
            reference.Id,
            document_type,
            comparison["predictedDocumentType"],
            comparison["result"],
            comparison["confidence"],
            1 if comparison["exactMatch"] else 0,
            comparison["textSimilarity"],
            comparison["keywordScore"],
            comparison["layoutSimilarity"],
            comparison["classifierConfidence"],
            comparison["clientContentHash"],
            comparison["referenceContentHash"],
            json.dumps(comparison["reasons"]),
            compared_by,
        ))
        inserted = cursor.fetchone()
        conn.commit()

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Automatic document comparison completed.",
                "comparison": {
                    "id": inserted.Id,
                    "documentId": document_id,
                    "adminReferenceDocumentId": reference.Id,
                    "clientId": document.ClientId,
                    "documentType": document_type,
                    "documentLabel": format_document_type(document_type),
                    "clientFileName": document.FileName,
                    "referenceFileName": reference.FileName,
                    "result": comparison["result"],
                    "confidence": comparison["confidence"],
                    "confidencePercent": round(comparison["confidence"] * 100),
                    "exactMatch": comparison["exactMatch"],
                    "textSimilarity": comparison["textSimilarity"],
                    "keywordScore": comparison["keywordScore"],
                    "layoutSimilarity": comparison["layoutSimilarity"],
                    "predictedDocumentType": comparison["predictedDocumentType"],
                    "classifierConfidence": comparison["classifierConfidence"],
                    "matchedKeywords": comparison["matchedKeywords"],
                    "reasons": comparison["reasons"],
                    "requiresHumanReview": comparison["result"] != "Matched",
                    "comparedBy": compared_by,
                    "comparedAt": (
                        inserted.ComparedAt.isoformat()
                        if inserted.ComparedAt
                        else datetime.utcnow().isoformat()
                    ),
                },
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except Exception as exc:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass

        logging.exception("Automatic document comparison failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass



@app.route(route="file-preview", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def preview_file(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        blob_url = req.params.get("blobUrl")

        if not blob_url:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "blobUrl is required."
                }),
                status_code=400,
                mimetype="application/json",
            ))

        storage_connection_string = os.getenv("STORAGE_CONNECTION_STRING")
        configured_container = os.getenv("BLOB_CONTAINER_NAME", "client-files")

        if not storage_connection_string:
            raise Exception("STORAGE_CONNECTION_STRING is not configured.")

        parsed_url = urlparse(blob_url)
        path_parts = parsed_url.path.lstrip("/").split("/", 1)

        if len(path_parts) < 2:
            raise Exception("Invalid blob URL.")

        container_name = unquote(path_parts[0]) or configured_container
        blob_name = unquote(path_parts[1])

        blob_service = BlobServiceClient.from_connection_string(
            storage_connection_string
        )
        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name,
        )

        properties = blob_client.get_blob_properties()
        content_length = int(properties.size or 0)

        max_preview_size = int(
            os.getenv("MAX_INLINE_PREVIEW_BYTES", str(25 * 1024 * 1024))
        )

        if content_length > max_preview_size:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "This file is too large for inline preview. Please download it instead."
                }),
                status_code=413,
                mimetype="application/json",
            ))

        file_bytes = blob_client.download_blob().readall()
        file_name = os.path.basename(blob_name) or "document.pdf"
        content_type = (
            properties.content_settings.content_type
            or "application/octet-stream"
        )

        # PDF previews require an inline disposition and PDF content type.
        if file_name.lower().endswith(".pdf"):
            content_type = "application/pdf"

        response = func.HttpResponse(
            body=file_bytes,
            status_code=200,
            mimetype=content_type,
        )
        response.headers["Content-Disposition"] = (
            f'inline; filename="{file_name.replace(chr(34), "")}"'
        )
        response.headers["Cache-Control"] = "private, max-age=300"
        response.headers["X-Content-Type-Options"] = "nosniff"

        return add_cors(response)

    except Exception as exc:
        logging.exception("Failed to stream file preview.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc) or "Failed to preview file."
            }),
            status_code=500,
            mimetype="application/json",
        ))


@app.route(route="file-url", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def get_file_url(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        blob_url = req.params.get("blobUrl")

        if not blob_url:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "blobUrl is required."
                }),
                status_code=400,
                mimetype="application/json"
            ))

        storage_connection_string = os.getenv("STORAGE_CONNECTION_STRING")
        configured_container = os.getenv("BLOB_CONTAINER_NAME", "client-files")

        parsed_url = urlparse(blob_url)
        path_parts = parsed_url.path.lstrip("/").split("/", 1)

        if len(path_parts) < 2:
            raise Exception("Invalid blob URL.")

        container_name = unquote(path_parts[0]) or configured_container
        blob_name = unquote(path_parts[1])

        account_name = (
            storage_connection_string
            .split("AccountName=")[1]
            .split(";")[0]
        )

        account_key = (
            storage_connection_string
            .split("AccountKey=")[1]
            .split(";")[0]
        )

        blob_service = BlobServiceClient.from_connection_string(
            storage_connection_string
        )
        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name,
        )

        # Use timezone-aware values and allow for small clock differences between
        # the Function worker and Azure Storage.
        sas_now = datetime.now(timezone.utc)
        sas_token = generate_blob_sas(
            account_name=account_name,
            container_name=container_name,
            blob_name=blob_name,
            account_key=account_key,
            permission=BlobSasPermissions(read=True),
            start=sas_now - timedelta(minutes=5),
            expiry=sas_now + timedelta(minutes=60),
        )

        # BlobClient.url correctly escapes literal percent signs and spaces in
        # blob names. Building this URL manually can produce an invalid SAS
        # signature for names such as "2ND%20BIKERS%20PRINTING.pdf".
        secure_url = f"{blob_client.url}?{sas_token}"

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "url": secure_url,
                "expiresInMinutes": 60
            }),
            status_code=200,
            mimetype="application/json"
        ))

    except Exception as e:
        logging.exception("Generate secure URL failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e)
            }),
            status_code=500,
            mimetype="application/json"
        ))


@app.route(route="clients", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def get_clients(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        document_type = req.params.get("documentType")
        search = req.params.get("search")
        unique_id = req.params.get("uniqueId")

        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()

        session = read_chat_session(req)
        include_accountant = bool(session and session["role"] == "Admin")
        accountant_columns = (
            "c.AccountantName, c.AccountantEmail, c.AccountantPhone, c.ProgramType,"
            if include_accountant else ""
        )

        query = f"""
            SELECT
                {accountant_columns}
                c.Id AS ClientId,
                c.UniqueId,
                c.FirstName,
                c.MiddleName,
                c.LastName,
                c.Email,
                c.Phone,
                c.LeadType,
                c.Source,
                c.ClassificationType,
                c.BorrowerType,
                c.Objective,
                c.LoanType,
                c.Purpose,
                c.TransactionType,
                c.WithBorrowersGuarantors,
                c.AnticipatedSettlementDate,
                c.VedaIssues,
                c.ConductIssues,
                c.ClientNeedsObjectives,
                c.ApplicantBackground,
                c.ExplanationOfIncome,
                c.Security,
                c.LoanAmount,
                c.SecurityValue,
                c.Lvr,
                c.SpecialNotes,
                c.Status,
                c.ReferrerFirstName,
                c.ReferrerMiddleName,
                c.ReferrerLastName,
                c.ReferrerPhone,
                c.ReferrerEmail,
                c.ReferrerProfession,
                c.UniqueReferrerCode,
                r.ReferrerId AS LinkedReferrerId,
                r.ReferralCode AS LinkedReferralCode,
                c.HasProperty,
                c.PropertyType,
                c.HasMultipleProperties,
                c.IsSelfEmployed,
                c.HasTaxReturn,
                c.DpnIssues,
                c.DpnDetails,
                c.IsClientCompliant,
                c.PainPoint,
                c.HeardAboutUs,
                c.SbrFundingAccountManager,
                d.Id AS DocumentId,
                d.DocumentType,
                d.FileName,
                d.BlobUrl,
                d.UploadedAt,
                COALESCE(d.Status, 'Pending') AS DocumentStatus,
                d.VerifiedBy,
                d.VerifiedDate,
                d.Remarks,
                c.Progress,
                c.CompletedDate,
                c.ReminderSent,
                c.LastReminderDate,
                c.AssignedSpecialist,
                (
                    SELECT COUNT(*)
                    FROM dbo.ClientMessages cm
                    WHERE cm.ClientId = c.Id
                ) AS MessageCount,
                (
                    SELECT MAX(cm.CreatedAt)
                    FROM dbo.ClientMessages cm
                    WHERE cm.ClientId = c.Id
                ) AS LatestMessageAt
            FROM Clients c
            LEFT JOIN Documents d ON d.ClientId = c.Id
            LEFT JOIN dbo.Referrers r ON r.Id = c.ReferrerAccountId
            WHERE 1 = 1
        """

        params = []

        if document_type:
            query += " AND LOWER(d.DocumentType) = LOWER(?)"
            params.append(normalize_document_type(document_type))

        if unique_id:
            query += " AND c.UniqueId = ?"
            params.append(unique_id)

        if search:
            query += """
                AND (
                    c.UniqueId LIKE ?
                    OR c.FirstName LIKE ?
                    OR c.MiddleName LIKE ?
                    OR c.LastName LIKE ?
                    OR c.Email LIKE ?
                    OR c.Phone LIKE ?
                    OR c.Source LIKE ?
                    OR c.ClassificationType LIKE ?
                    OR c.BorrowerType LIKE ?
                    OR c.Objective LIKE ?
                    OR c.LoanType LIKE ?
                    OR c.Purpose LIKE ?
                    OR c.TransactionType LIKE ?
                    OR c.VedaIssues LIKE ?
                    OR c.ConductIssues LIKE ?
                    OR c.ClientNeedsObjectives LIKE ?
                    OR c.ApplicantBackground LIKE ?
                    OR c.ExplanationOfIncome LIKE ?
                    OR c.Security LIKE ?
                    OR c.ReferrerProfession LIKE ?
                    OR c.UniqueReferrerCode LIKE ?
                    OR r.ReferrerId LIKE ?
                    OR r.ReferralCode LIKE ?
                    OR c.PropertyType LIKE ?
                    OR c.DpnDetails LIKE ?
                    OR c.PainPoint LIKE ?
                    OR c.HeardAboutUs LIKE ?
                    OR c.SbrFundingAccountManager LIKE ?
                    OR CAST(c.LoanAmount AS NVARCHAR(50)) LIKE ?
                    OR CAST(c.SecurityValue AS NVARCHAR(50)) LIKE ?
                    OR CAST(c.Lvr AS NVARCHAR(50)) LIKE ?
                    OR c.SpecialNotes LIKE ?
                    OR d.FileName LIKE ?
                    OR d.DocumentType LIKE ?
                )
            """
            like = f"%{search}%"
            params.extend([
                like, like, like, like, like,
                like, like, like, like, like,
                like, like, like, like, like,
                like, like, like, like, like,
                like, like, like, like, like,
                like, like, like, like, like,
                like, like, like, like,
            ])

        query += " ORDER BY COALESCE(d.UploadedAt, '1900-01-01') DESC, c.Id DESC"

        cursor.execute(query, params)
        rows = cursor.fetchall()

        clients = []
        co_borrowers_by_client_id = {}
        waived_documents_by_client_id = {}

        for row in rows:
            if row.ClientId not in co_borrowers_by_client_id:
                co_borrowers_by_client_id[row.ClientId] = (
                    get_client_co_borrowers(cursor, row.ClientId)
                )

            if row.ClientId not in waived_documents_by_client_id:
                waived_documents_by_client_id[row.ClientId] = (
                    get_client_waived_documents(cursor, row.ClientId)
                )

            clients.append({
                "id": row.DocumentId or row.ClientId,
                "clientId": row.ClientId,
                "uniqueId": row.UniqueId,
                "firstName": row.FirstName,
                "middleName": row.MiddleName,
                "lastName": row.LastName,
                "name": " ".join(filter(None, [
                    row.FirstName,
                    row.MiddleName,
                    row.LastName
                ])),
                "email": row.Email,
                "phone": row.Phone,
                "leadType": format_lead_type(row.LeadType),
                "source": format_lead_type(row.Source),
                "classificationType": row.ClassificationType,
                "borrowerType": row.BorrowerType,
                "objective": row.Objective,
                "loanType": row.LoanType,
                "purpose": row.Purpose,
                "transactionType": row.TransactionType,
                "withBorrowersGuarantors": row.WithBorrowersGuarantors,
                "coBorrowers": co_borrowers_by_client_id[row.ClientId],
                "anticipatedSettlementDate": str(row.AnticipatedSettlementDate) if row.AnticipatedSettlementDate else None,
                "vedaIssues": row.VedaIssues,
                "conductIssues": row.ConductIssues,
                "clientNeedsObjectives": row.ClientNeedsObjectives,
                "applicantBackground": row.ApplicantBackground,
                "explanationOfIncome": row.ExplanationOfIncome,
                "security": row.Security,
                "loanAmount": str(row.LoanAmount) if row.LoanAmount is not None else None,
                "securityValue": str(row.SecurityValue) if row.SecurityValue is not None else None,
                "lvr": str(row.Lvr) if row.Lvr is not None else None,
                "specialNotes": row.SpecialNotes,
                "status": row.Status,
                "referrer": {
                    "firstName": row.ReferrerFirstName,
                    "middleName": row.ReferrerMiddleName,
                    "lastName": row.ReferrerLastName,
                    "phone": row.ReferrerPhone,
                    "email": row.ReferrerEmail,
                    "profession": row.ReferrerProfession,
                    "uniqueCode": row.UniqueReferrerCode,
                },
                "referrerProfession": row.ReferrerProfession,
                "uniqueReferrerCode": row.UniqueReferrerCode,
                "referrerId": row.LinkedReferrerId,
                "referralCode": row.LinkedReferralCode or row.UniqueReferrerCode,
                "hasProperty": row.HasProperty,
                "propertyType": row.PropertyType,
                "hasMultipleProperties": row.HasMultipleProperties,
                "isSelfEmployed": row.IsSelfEmployed,
                "hasTaxReturn": row.HasTaxReturn,
                "dpnIssues": row.DpnIssues,
                "dpnDetails": row.DpnDetails,
                "isClientCompliant": row.IsClientCompliant,
                "painPoint": row.PainPoint,
                "heardAboutUs": row.HeardAboutUs,
                "sbrFundingAccountManager": row.SbrFundingAccountManager,
                "documentType": row.DocumentType,
                "fileName": row.FileName,
                "fileUrl": row.BlobUrl,
                "submittedAt": str(row.UploadedAt) if row.UploadedAt else None,
                "documentStatus": row.DocumentStatus,
                "requiredDocuments": get_required_documents(row.TransactionType, row),
                "waivedDocuments": waived_documents_by_client_id[row.ClientId],
                "verifiedBy": row.VerifiedBy,
                "verifiedDate": str(row.VerifiedDate) if row.VerifiedDate else None,
                "remarks": row.Remarks,
                "progress": row.Progress,
                "completedDate": str(row.CompletedDate) if row.CompletedDate else None,
                "reminderSent": bool(row.ReminderSent) if row.ReminderSent is not None else False,
                "lastReminderDate": str(row.LastReminderDate) if row.LastReminderDate else None,
                "assignedSpecialist": row.AssignedSpecialist,
                "messageCount": int(row.MessageCount or 0),
                "latestMessageAt": (
                    str(row.LatestMessageAt)
                    if row.LatestMessageAt
                    else None
                ),
            })
            if include_accountant:
                clients[-1].update({
                    "accountantName": row.AccountantName,
                    "accountantEmail": row.AccountantEmail,
                    "accountantPhone": row.AccountantPhone,
                    "programType": row.ProgramType,
                })

        response = add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "clients": clients
            }),
            status_code=200,
            mimetype="application/json"
        ))
        response.headers["Cache-Control"] = "no-store"
        return response

    except Exception as e:
        logging.exception("Fetch clients failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e)
            }),
            status_code=500,
            mimetype="application/json"
        ))
    finally:
        close_sql_resources(cursor, conn)



@app.route(
    route="clients/{client_id:int}/accountant",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["PATCH", "POST", "OPTIONS"],
)
def admin_client_accountant(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    session = read_chat_session(req)
    if not session or session["role"] != "Admin":
        return chat_response({"message": "Please sign in as an administrator."}, 401)

    try:
        client_id = int(req.route_params["client_id"])
        body = req.get_json()
        if not isinstance(body, dict):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        return chat_response({"message": "Invalid accountant request."}, 400)

    conn = cursor = None
    try:
        conn = get_sql_connection(query_timeout=15)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT c.FirstName, c.MiddleName, c.LastName, c.Email, c.ReferrerEmail,
                r.Email AS LinkedReferrerEmail, c.Source, c.LeadType, c.ReferrerProfession,
                c.AccountantName, c.AccountantEmail
            FROM dbo.Clients c
            LEFT JOIN dbo.Referrers r ON r.Id = c.ReferrerAccountId
            WHERE c.Id = ?
        """, client_id)
        client = cursor.fetchone()
        if (
            not client or format_lead_type(client.Source or client.LeadType) != "Referral"
            or not re.fullmatch(r"liquidator\s*/\s*insolvency practitioner",
                                clean_value(client.ReferrerProfession), re.IGNORECASE)
        ):
            return chat_response({"message": "Liquidator referral not found."}, 404)

        if req.method == "PATCH":
            fields = ("accountantName", "accountantEmail", "accountantPhone")
            if any(not isinstance(body.get(field), str) for field in fields):
                return chat_response({"message": "Enter valid accountant details."}, 400)
            name, email, phone = (body[field].strip() for field in fields)
            email = email.lower()
            if not name or len(name.encode("utf-16-le")) > 400:
                return chat_response({"message": "Enter an accountant name of up to 200 characters."}, 400)
            if email and (len(email.encode("utf-16-le")) > 508 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)):
                return chat_response({"message": "Enter a valid accountant email address."}, 400)
            try:
                phone = normalize_phone_for_storage(phone, allow_blank=False)
            except ValueError:
                return chat_response({"message": "Enter a valid accountant mobile number with country code."}, 400)
            cursor.execute("""
                UPDATE dbo.Clients
                SET AccountantName = ?, AccountantEmail = ?, AccountantPhone = ?
                WHERE Id = ?
            """, name, email or None, phone, client_id)
            conn.commit()
            return chat_response(dict(zip(fields, (name, email, phone))))

        recipient = clean_value(client.AccountantEmail).lower()
        accountant_name = clean_value(client.AccountantName)
        if not accountant_name or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", recipient):
            return chat_response({"message": "Save the accountant name and a valid email before sending."}, 400)
        if body.get("recipient") != recipient:
            return chat_response({"message": "The saved address has changed. Refresh the client record before sending."}, 409)
        if recipient in {
            clean_value(client.Email).lower(),
            clean_value(client.ReferrerEmail).lower(),
            clean_value(client.LinkedReferrerEmail).lower(),
        }:
            return chat_response({"message": "The accountant email matches the client or referrer email."}, 400)
        client_name = " ".join(filter(None, (client.FirstName, client.MiddleName, client.LastName)))
    except Exception:
        logging.exception("Admin accountant request failed.")
        return chat_response({"message": "Unable to process the accountant request."}, 503)
    finally:
        close_sql_resources(cursor, conn)

    result = notify_accountant_via_ghl({"name": accountant_name, "email": recipient}, client_name, include_sms=False)
    if not result.get("success"):
        return chat_response({"message": result.get("message", "Unable to queue the accountant email.")}, 502)
    return chat_response({"message": f"Email queued for {recipient}."})


@app.route(
    route="clients/{client_id}",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["PATCH", "OPTIONS"],
)
def update_client(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None

    try:
        client_id_text = clean_value(req.route_params.get("client_id"))
        if not client_id_text.isdigit() or int(client_id_text) <= 0:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "A valid client ID is required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        try:
            data = req.get_json()
        except ValueError:
            data = None

        if not isinstance(data, dict):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "A JSON object containing the changes is required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        editable_columns = {
            "classificationType": "ClassificationType",
            "borrowerType": "BorrowerType",
            "objective": "Objective",
            "loanType": "LoanType",
            "purpose": "Purpose",
            "transactionType": "TransactionType",
            "withBorrowersGuarantors": "WithBorrowersGuarantors",
            "anticipatedSettlementDate": "AnticipatedSettlementDate",
            "vedaIssues": "VedaIssues",
            "conductIssues": "ConductIssues",
            "clientNeedsObjectives": "ClientNeedsObjectives",
            "applicantBackground": "ApplicantBackground",
            "explanationOfIncome": "ExplanationOfIncome",
            "security": "Security",
            "loanAmount": "LoanAmount",
            "securityValue": "SecurityValue",
            "lvr": "Lvr",
            "specialNotes": "SpecialNotes",
            "status": "Status",
            "assignedSpecialist": "AssignedSpecialist",
        }
        numeric_fields = {"loanAmount", "securityValue", "lvr"}
        date_fields = {"anticipatedSettlementDate"}

        assignments = []
        values = []
        updated_fields = []

        for field_name, column_name in editable_columns.items():
            if field_name not in data:
                continue

            raw_value = data.get(field_name)

            if field_name in numeric_fields:
                value_text = clean_value(raw_value).replace(",", "")
                if not value_text:
                    value = None
                else:
                    try:
                        value = float(value_text)
                    except (TypeError, ValueError):
                        return add_cors(func.HttpResponse(
                            json.dumps({
                                "success": False,
                                "message": f"{field_name} must be a valid number.",
                            }),
                            status_code=400,
                            mimetype="application/json",
                        ))
            elif field_name in date_fields:
                value_text = clean_value(raw_value)
                if not value_text:
                    value = None
                else:
                    try:
                        value = datetime.strptime(
                            value_text[:10],
                            "%Y-%m-%d",
                        ).date()
                    except ValueError:
                        return add_cors(func.HttpResponse(
                            json.dumps({
                                "success": False,
                                "message": (
                                    "anticipatedSettlementDate must use "
                                    "YYYY-MM-DD format."
                                ),
                            }),
                            status_code=400,
                            mimetype="application/json",
                        ))
            else:
                value = clean_value(raw_value)

            assignments.append(f"{column_name} = ?")
            values.append(value)
            updated_fields.append(field_name)

        if not assignments:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "No supported client fields were supplied.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        client_id = int(client_id_text)
        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT TOP 1 Id FROM Clients WHERE Id = ?",
            client_id,
        )
        if not cursor.fetchone():
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Client not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        values.append(client_id)
        cursor.execute(
            f"UPDATE Clients SET {', '.join(assignments)} WHERE Id = ?",
            values,
        )
        if any(field in data for field in ("loanAmount", "securityValue", "lvr")):
            cursor.execute("""
                UPDATE Clients
                SET Lvr = CASE
                    WHEN LoanAmount >= 0 AND SecurityValue > 0
                    THEN ROUND(CAST(LoanAmount AS FLOAT) / NULLIF(SecurityValue, 0) * 100, 2)
                    ELSE NULL
                END
                WHERE Id = ?
            """, client_id)
        conn.commit()

        cursor.execute("""
            SELECT TOP 1
                UniqueId, FirstName, MiddleName, LastName, Email, Phone,
                LeadType, Source, ClassificationType, BorrowerType,
                Objective, LoanType, Purpose, TransactionType,
                WithBorrowersGuarantors, AnticipatedSettlementDate,
                ReferrerFirstName, ReferrerMiddleName, ReferrerLastName,
                ReferrerPhone, ReferrerEmail
            FROM Clients
            WHERE Id = ?
        """, client_id)
        client = cursor.fetchone()
        document_status = get_client_document_status(cursor, client_id)

        ghl_sync = sync_client_to_ghl(
            unique_id=client.UniqueId,
            first_name=client.FirstName,
            middle_name=client.MiddleName,
            last_name=client.LastName,
            email=client.Email,
            phone=client.Phone,
            lead_type=client.LeadType,
            source=client.Source,
            classification_type=client.ClassificationType,
            borrower_type=client.BorrowerType,
            objective=client.Objective,
            loan_type=client.LoanType,
            purpose=client.Purpose,
            transaction_type=client.TransactionType,
            with_borrowers_guarantors=client.WithBorrowersGuarantors,
            anticipated_settlement_date=(
                str(client.AnticipatedSettlementDate)
                if client.AnticipatedSettlementDate
                else ""
            ),
            referrer_first_name=client.ReferrerFirstName,
            referrer_middle_name=client.ReferrerMiddleName,
            referrer_last_name=client.ReferrerLastName,
            referrer_phone=client.ReferrerPhone,
            referrer_email=client.ReferrerEmail,
            uploaded_documents=document_status["uploadedDocuments"],
            missing_documents=document_status["outstandingDocuments"],
            required_documents=document_status["requiredDocuments"],
        )

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Client details updated successfully.",
                "clientId": client_id,
                "updatedFields": updated_fields,
                "ghlSync": ghl_sync,
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass

        logging.exception("Update client failed.")
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(e),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass


def handle_client_messages(req: func.HttpRequest, route_client_id=None) -> func.HttpResponse:
    # The old notes endpoints did not authenticate the caller. Retire them so
    # chat history is available only through the signed-session /chat endpoint.
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))
    return chat_response({"success": False,
        "message": "Please refresh the portal and use the Messages dashboard."}, 410)


@app.route(
    route="client-messages",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "POST", "OPTIONS"],
)
def client_messages(req: func.HttpRequest) -> func.HttpResponse:
    return handle_client_messages(req)


@app.route(
    route="clients/{client_id}/messages",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "POST", "OPTIONS"],
)
def client_messages_legacy(req: func.HttpRequest) -> func.HttpResponse:
    return handle_client_messages(
        req,
        req.route_params.get("client_id"),
    )


@app.route(
    route="client-forgot-password",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def client_forgot_password(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        data = req.get_json()
        unique_id = clean_value(data.get("uniqueId")).upper()
        email = clean_value(data.get("email")).lower()

        generic_message = (
            "If those details match an account, a temporary login code will be sent."
        )

        if not email or (unique_id and not unique_id.startswith("CL-")):
            return add_cors(func.HttpResponse(json.dumps({
                "success": True, "message": generic_message,
            }), status_code=200, mimetype="application/json"))

        conn = get_sql_connection()
        cursor = conn.cursor()
        if unique_id:
            cursor.execute("""
                SELECT TOP 2 Id, FirstName, LastName, Email, GHLContactId
                FROM Clients
                WHERE UPPER(UniqueId) = ? AND LOWER(Email) = ?
            """, unique_id, email)
        else:
            cursor.execute("""
                SELECT TOP 2 Id, FirstName, LastName, Email, GHLContactId
                FROM Clients
                WHERE LOWER(Email) = ?
                ORDER BY Id DESC
            """, email)
        matching_clients = cursor.fetchall()
        client = matching_clients[0] if len(matching_clients) == 1 else None

        if not client:
            return add_cors(func.HttpResponse(json.dumps({
                "success": True, "message": generic_message,
            }), status_code=200, mimetype="application/json"))

        ensure_password_reset_tokens_table(cursor)
        cursor.execute("""
            SELECT COUNT(*)
            FROM dbo.ClientPasswordResetTokens
            WHERE ClientId = ? AND CreatedAt >= DATEADD(hour, -1, SYSUTCDATETIME())
        """, client.Id)
        recent_requests = int(cursor.fetchone()[0])

        if recent_requests >= 3:
            conn.commit()
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": "Too many login code requests. Please wait an hour before trying again.",
            }), status_code=429, mimetype="application/json"))

        reset_code = secrets.token_hex(4).upper()
        token_hash = hashlib.sha256(reset_code.encode("utf-8")).hexdigest()
        expires_at = datetime.utcnow() + timedelta(minutes=20)
        requested_ip = clean_value(
            req.headers.get("X-Forwarded-For") or req.headers.get("X-Client-IP")
        ).split(",")[0][:100]

        cursor.execute("""
            UPDATE dbo.ClientPasswordResetTokens
            SET UsedAt = SYSUTCDATETIME()
            WHERE ClientId = ? AND UsedAt IS NULL
        """, client.Id)
        cursor.execute("""
            INSERT INTO dbo.ClientPasswordResetTokens (
                ClientId, TokenHash, ExpiresAt, RequestedIp
            ) VALUES (?, ?, ?, ?)
        """, client.Id, token_hash, expires_at, requested_ip or None)
        cursor.execute("""
            UPDATE Clients
            SET PasswordHash = ?, MustChangePassword = 1,
                PasswordChangedDate = NULL
            WHERE Id = ?
        """, hash_client_password(reset_code), client.Id)
        try:
            send_ghl_password_reset_email(
                clean_value(client.GHLContactId),
                clean_value(client.Email),
                f"{clean_value(client.FirstName)} {clean_value(client.LastName)}".strip(),
                reset_code,
            )
        except Exception:
            conn.rollback()
            logging.exception("Failed to send password reset email through GHL.")
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": "We could not send your login code. Your password has not changed. Please try again later or contact support.",
            }), status_code=502, mimetype="application/json"))

        conn.commit()
        return add_cors(func.HttpResponse(json.dumps({
            "success": True,
            "message": generic_message,
        }), status_code=200, mimetype="application/json"))
    except ValueError:
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": "A valid JSON request body is required."
        }), status_code=400, mimetype="application/json"))
    except Exception as exc:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        logging.exception("Client forgot-password reset failed.")
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": str(exc)
        }), status_code=500, mimetype="application/json"))
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route(
    route="client-reset-password",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def client_reset_password(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None
    try:
        data = req.get_json()
        token = clean_value(data.get("token"))
        new_password = data.get("newPassword") or ""
        errors = validate_new_password(new_password)
        if not token or errors:
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": errors[0] if errors else "The reset link is invalid.",
                "errors": errors,
            }), status_code=400, mimetype="application/json"))

        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        conn = get_sql_connection()
        cursor = conn.cursor()
        ensure_password_reset_tokens_table(cursor)
        cursor.execute("""
            SELECT TOP 1 Id, ClientId
            FROM dbo.ClientPasswordResetTokens WITH (UPDLOCK, ROWLOCK)
            WHERE TokenHash = ? AND UsedAt IS NULL
              AND ExpiresAt > SYSUTCDATETIME()
        """, token_hash)
        reset = cursor.fetchone()
        if not reset:
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": "This reset link is invalid, expired, or has already been used.",
            }), status_code=400, mimetype="application/json"))

        changed_at = datetime.utcnow()
        cursor.execute("""
            UPDATE Clients
            SET PasswordHash = ?, MustChangePassword = 0,
                PasswordChangedDate = ?
            WHERE Id = ?
        """, hash_client_password(new_password), changed_at, reset.ClientId)
        cursor.execute("""
            UPDATE dbo.ClientPasswordResetTokens
            SET UsedAt = SYSUTCDATETIME()
            WHERE ClientId = ? AND UsedAt IS NULL
        """, reset.ClientId)
        conn.commit()
        return add_cors(func.HttpResponse(json.dumps({
            "success": True,
            "message": "Your password has been reset. You can now sign in.",
        }), status_code=200, mimetype="application/json"))
    except ValueError:
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": "A valid JSON request body is required."
        }), status_code=400, mimetype="application/json"))
    except Exception as exc:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        logging.exception("Client password reset failed.")
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": str(exc)
        }), status_code=500, mimetype="application/json"))
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route(
    route="client-change-password",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def client_change_password(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None

    try:
        data = req.get_json()

        unique_id = clean_value(data.get("uniqueId"))
        current_password = data.get("currentPassword") or ""
        new_password = data.get("newPassword") or ""

        if unique_id and not unique_id.upper().startswith("CL-"):
            return add_cors(func.HttpResponse(
                json.dumps({"success": False, "message": "Client password changes accept CL Client IDs only."}),
                status_code=400,
                mimetype="application/json",
            ))

        if not unique_id or not current_password or not new_password:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": (
                        "Client ID, current password, and new password are required."
                    ),
                }),
                status_code=400,
                mimetype="application/json",
            ))

        password_errors = validate_new_password(new_password)

        if password_errors:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": password_errors[0],
                    "errors": password_errors,
                }),
                status_code=400,
                mimetype="application/json",
            ))

        if hmac.compare_digest(current_password, new_password):
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": (
                        "Your new password must be different from your current password."
                    ),
                }),
                status_code=400,
                mimetype="application/json",
            ))

        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP 1
                Id,
                UniqueId,
                FirstName,
                LastName,
                Email,
                PasswordHash,
                COALESCE(MustChangePassword, 1) AS MustChangePassword,
                GHLContactId
            FROM Clients
            WHERE UniqueId = ?
        """, unique_id)

        client = cursor.fetchone()

        if not client:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Client account was not found.",
                }),
                status_code=404,
                mimetype="application/json",
            ))

        stored_hash = clean_value(client.PasswordHash)

        if stored_hash:
            current_password_valid = verify_client_password(
                current_password,
                stored_hash,
            )
        else:
            current_password_valid = hmac.compare_digest(
                current_password.casefold(),
                clean_value(client.LastName).casefold(),
            )

        if not current_password_valid:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "The current password is incorrect.",
                }),
                status_code=401,
                mimetype="application/json",
            ))

        password_hash = hash_client_password(new_password)
        changed_at = datetime.utcnow()

        cursor.execute("""
            UPDATE Clients
            SET
                PasswordHash = ?,
                MustChangePassword = 0,
                PasswordChangedDate = ?
            WHERE Id = ?
        """, (
            password_hash,
            changed_at,
            client.Id,
        ))
        ensure_password_reset_tokens_table(cursor)
        cursor.execute("""
            UPDATE dbo.ClientPasswordResetTokens
            SET UsedAt = SYSUTCDATETIME()
            WHERE ClientId = ? AND UsedAt IS NULL
        """, client.Id)

        conn.commit()

        ghl_contact_id = clean_value(client.GHLContactId)

        if ghl_contact_id:
            email_notification = retrigger_ghl_tag(
                ghl_contact_id,
                GHL_PASSWORD_CHANGED_TAG,
            )
        else:
            email_notification = {
                "success": False,
                "skipped": True,
                "message": "GHL contact ID is not available.",
            }

        logging.info(
            "Password changed for client %s. GHL result: %s",
            client.UniqueId,
            json.dumps(email_notification, default=str)[:1500],
        )

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Password changed successfully.",
                "mustChangePassword": False,
                "passwordChangedDate": changed_at.isoformat() + "Z",
                "emailNotificationSent": bool(
                    isinstance(email_notification, dict)
                    and email_notification.get("success")
                ),
                "emailNotification": email_notification,
                "emailTriggerTag": GHL_PASSWORD_CHANGED_TAG,
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except ValueError:
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": "A valid JSON request body is required.",
            }),
            status_code=400,
            mimetype="application/json",
        ))

    except Exception as exc:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass

        logging.exception("Client password change failed.")

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass


@app.route(
    route="referrers",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "OPTIONS"],
)
def get_referrers(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    search = clean_value(req.params.get("search"))
    conn = None
    cursor = None
    try:
        conn = get_sql_connection()
        cursor = conn.cursor()
        query = """
            SELECT
                r.Id AS ReferrerAccountId,
                r.ReferrerId,
                r.ReferralCode,
                r.FirstName,
                r.MiddleName,
                r.LastName,
                r.Email,
                r.Phone,
                r.Profession,
                r.IsActive,
                r.CreatedAt,
                c.Id AS ClientId,
                c.UniqueId AS ClientUniqueId,
                c.FirstName AS ClientFirstName,
                c.MiddleName AS ClientMiddleName,
                c.LastName AS ClientLastName,
                c.Status AS ClientStatus,
                COALESCE(document_counts.UploadedDocumentCount, 0)
                    AS UploadedDocumentCount,
                COALESCE(document_counts.WaivedDocumentCount, 0)
                    AS WaivedDocumentCount,
                COALESCE(document_counts.DocumentCount, 0)
                    AS DocumentCount
            FROM dbo.Referrers r
            LEFT JOIN dbo.Clients c ON c.ReferrerAccountId = r.Id
            OUTER APPLY (
                SELECT
                    (
                        SELECT COUNT(DISTINCT uploaded.DocumentType)
                        FROM dbo.Documents uploaded
                        WHERE uploaded.ClientId = c.Id
                    ) AS UploadedDocumentCount,
                    (
                        SELECT COUNT(DISTINCT waived.DocumentType)
                        FROM dbo.DocumentWaivers waived
                        WHERE waived.ClientId = c.Id
                    ) AS WaivedDocumentCount,
                    (
                        SELECT COUNT(*)
                        FROM (
                            SELECT uploaded.DocumentType
                            FROM dbo.Documents uploaded
                            WHERE uploaded.ClientId = c.Id

                            UNION

                            SELECT waived.DocumentType
                            FROM dbo.DocumentWaivers waived
                            WHERE waived.ClientId = c.Id
                        ) submitted_or_waived
                    ) AS DocumentCount
            ) document_counts
            WHERE 1 = 1
        """
        params = []
        if search:
            query += """
                AND (
                    r.ReferrerId LIKE ? OR r.ReferralCode LIKE ?
                    OR r.FirstName LIKE ? OR r.MiddleName LIKE ?
                    OR r.LastName LIKE ? OR r.Email LIKE ?
                    OR r.Phone LIKE ? OR r.Profession LIKE ?
                    OR c.UniqueId LIKE ? OR c.FirstName LIKE ?
                    OR c.MiddleName LIKE ? OR c.LastName LIKE ?
                )
            """
            like = f"%{search}%"
            params.extend([like] * 12)

        query += """
            ORDER BY r.CreatedAt DESC, r.Id DESC, c.Id DESC
        """
        cursor.execute(query, params)
        rows = cursor.fetchall()
        referrers_by_id = {}
        for row in rows:
            referrer = referrers_by_id.setdefault(row.ReferrerAccountId, {
                "id": row.ReferrerAccountId,
                "referrerId": row.ReferrerId,
                "referralCode": row.ReferralCode,
                "firstName": row.FirstName or "",
                "middleName": row.MiddleName or "",
                "lastName": row.LastName or "",
                "name": " ".join(filter(None, [
                    row.FirstName, row.MiddleName, row.LastName,
                ])),
                "email": row.Email or "",
                "phone": row.Phone or "",
                "profession": row.Profession or "",
                "isActive": bool(row.IsActive),
                "createdAt": str(row.CreatedAt) if row.CreatedAt else None,
                "referredClients": [],
            })
            if row.ClientId:
                referrer["referredClients"].append({
                    "clientId": row.ClientId,
                    "uniqueId": row.ClientUniqueId,
                    "name": " ".join(filter(None, [
                        row.ClientFirstName,
                        row.ClientMiddleName,
                        row.ClientLastName,
                    ])),
                    "status": row.ClientStatus or "Pending Team Call",
                    "uploadedDocumentCount": int(
                        row.UploadedDocumentCount or 0
                    ),
                    "waivedDocumentCount": int(
                        row.WaivedDocumentCount or 0
                    ),
                    "documentCount": int(row.DocumentCount or 0),
                })

        referrers = list(referrers_by_id.values())
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "referrers": referrers,
                "total": len(referrers),
            }),
            status_code=200,
            mimetype="application/json",
        ))
    except Exception as exc:
        logging.exception("Get referrers failed.")
        return add_cors(func.HttpResponse(
            json.dumps({"success": False, "message": str(exc)}),
            status_code=500,
            mimetype="application/json",
        ))
    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def load_referred_clients(cursor, referrer_id):
    cursor.execute("""
        SELECT
            c.Id AS ClientId,
            c.UniqueId,
            c.FirstName,
            c.MiddleName,
            c.LastName,
            c.Status AS ClientStatus,
            d.Id AS DocumentId,
            d.DocumentType,
            d.FileName,
            d.UploadedAt,
            COALESCE(d.Status, 'Pending') AS DocumentStatus
        FROM dbo.Clients c
        LEFT JOIN dbo.Documents d ON d.ClientId = c.Id
        WHERE c.ReferrerAccountId = ?
        ORDER BY c.Id DESC, d.UploadedAt DESC, d.Id DESC
    """, referrer_id)
    referral_rows = cursor.fetchall()
    referred_clients_by_id = {}
    for row in referral_rows:
        client = referred_clients_by_id.setdefault(row.ClientId, {
            "clientId": row.ClientId,
            "uniqueId": row.UniqueId,
            "name": " ".join(filter(None, [
                row.FirstName,
                row.MiddleName,
                row.LastName,
            ])),
            "status": row.ClientStatus or "Pending Team Call",
            "documents": [],
            "waivedDocuments": [],
        })
        if row.DocumentId:
            client["documents"].append({
                "id": row.DocumentId,
                "documentType": row.DocumentType,
                "documentLabel": format_document_type(row.DocumentType),
                "fileName": row.FileName,
                "uploadedAt": str(row.UploadedAt) if row.UploadedAt else None,
                "status": row.DocumentStatus,
            })

    cursor.execute("""
        SELECT
            w.ClientId,
            w.DocumentType,
            w.WaivedAt
        FROM dbo.DocumentWaivers w
        INNER JOIN dbo.Clients c ON c.Id = w.ClientId
        WHERE c.ReferrerAccountId = ?
        ORDER BY w.ClientId DESC, w.WaivedAt DESC, w.Id DESC
    """, referrer_id)
    for row in cursor.fetchall():
        client = referred_clients_by_id.get(row.ClientId)
        if not client:
            continue
        client["waivedDocuments"].append({
            "documentType": row.DocumentType,
            "documentLabel": format_document_type(row.DocumentType),
            "waivedAt": str(row.WaivedAt) if row.WaivedAt else None,
            "status": "Waived",
        })

    return list(referred_clients_by_id.values())


@app.route(
    route="referrer-login",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def referrer_login(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        data = req.get_json()
        email = clean_value(data.get("email")).strip().lower()
        referrer_id = clean_value(data.get("referrerId") or data.get("uniqueId")).upper()
        password = data.get("password") or ""
        if (not email and not referrer_id.startswith("RF-")) or not password:
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": "A valid email address and password are required.",
            }), status_code=400, mimetype="application/json"))

        conn = get_sql_connection()
        cursor = conn.cursor()
        if email:
            cursor.execute("""
                SELECT TOP 2 Id, ReferrerId, ReferralCode, FirstName, MiddleName,
                    LastName, Email, Phone, Profession, PasswordHash,
                    COALESCE(MustChangePassword, 1) AS MustChangePassword,
                    PasswordChangedDate
                FROM dbo.Referrers
                WHERE LOWER(Email) = ? AND IsActive = 1
                ORDER BY Id DESC
            """, email)
            matches = cursor.fetchall()
            referrer = matches[0] if len(matches) == 1 else None
        else:
            cursor.execute("""
                SELECT TOP 1 Id, ReferrerId, ReferralCode, FirstName, MiddleName,
                    LastName, Email, Phone, Profession, PasswordHash,
                    COALESCE(MustChangePassword, 1) AS MustChangePassword,
                    PasswordChangedDate
                FROM dbo.Referrers
                WHERE ReferrerId = ? AND IsActive = 1
            """, referrer_id)
            referrer = cursor.fetchone()

        if not referrer or not verify_client_password(password, clean_value(referrer.PasswordHash)):
            cursor.close()
            conn.close()
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": "Invalid email or password.",
            }), status_code=401, mimetype="application/json"))

        payload = {
            "id": referrer.Id,
            "role": "referrer",
            "uniqueId": referrer.ReferrerId,
            "referrerId": referrer.ReferrerId,
            "referralCode": referrer.ReferralCode,
            "firstName": referrer.FirstName,
            "middleName": referrer.MiddleName,
            "lastName": referrer.LastName,
            "email": referrer.Email,
            "phone": referrer.Phone,
            "profession": referrer.Profession,
            "mustChangePassword": bool(referrer.MustChangePassword),
            "referredClients": load_referred_clients(cursor, referrer.Id),
        }
        cursor.close()
        conn.close()
        return add_cors(func.HttpResponse(json.dumps({
            "success": True,
            "chatToken": issue_chat_token("Referrer", referrer.Id, ""),
            "referrer": payload,
            "mustChangePassword": payload["mustChangePassword"],
        }), status_code=200, mimetype="application/json"))
    except Exception as exc:
        logging.exception("Referrer login failed.")
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": str(exc)
        }), status_code=500, mimetype="application/json"))


@app.route(
    route="referrer-clients",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["GET", "OPTIONS"],
)
def referrer_clients(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    session = read_chat_session(req, allowed_roles=("Referrer",))
    if not session:
        return chat_response({"message": "Please sign in again to load your referrals."}, 401)

    conn = cursor = None
    try:
        conn = get_sql_connection(query_timeout=15)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT Id FROM dbo.Referrers
            WHERE Id = ? AND IsActive = 1 AND COALESCE(MustChangePassword, 1) = 0
                AND LOWER(TRIM(COALESCE(Profession, ''))) <> 'broker'
        """, session["id"])
        if not cursor.fetchone():
            return chat_response({"message": "Your referrer account cannot access referrals."}, 403)

        response = chat_response({"referredClients": load_referred_clients(cursor, session["id"])})
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        logging.exception("Loading referred clients failed.")
        return chat_response({"message": "Unable to load referred clients. Please try again."}, 503)
    finally:
        close_sql_resources(cursor, conn)


@app.route(
    route="referrer-change-password",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def referrer_change_password(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    try:
        data = req.get_json()
        referrer_id = clean_value(data.get("referrerId") or data.get("uniqueId")).upper()
        current_password = data.get("currentPassword") or ""
        new_password = data.get("newPassword") or ""
        errors = validate_new_password(new_password)
        if not referrer_id.startswith("RF-") or not current_password or errors:
            return add_cors(func.HttpResponse(json.dumps({
                "success": False,
                "message": errors[0] if errors else "Referrer ID and both passwords are required.",
                "errors": errors,
            }), status_code=400, mimetype="application/json"))

        conn = get_sql_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT TOP 1 Id, PasswordHash FROM dbo.Referrers
            WHERE ReferrerId = ? AND IsActive = 1
        """, referrer_id)
        referrer = cursor.fetchone()
        if not referrer or not verify_client_password(current_password, clean_value(referrer.PasswordHash)):
            cursor.close()
            conn.close()
            return add_cors(func.HttpResponse(json.dumps({
                "success": False, "message": "The current password is incorrect."
            }), status_code=401, mimetype="application/json"))

        changed_at = datetime.utcnow()
        cursor.execute("""
            UPDATE dbo.Referrers
            SET PasswordHash = ?, MustChangePassword = 0,
                PasswordChangedDate = ?, UpdatedAt = SYSUTCDATETIME()
            WHERE Id = ?
        """, hash_client_password(new_password), changed_at, referrer.Id)
        conn.commit()
        cursor.close()
        conn.close()
        return add_cors(func.HttpResponse(json.dumps({
            "success": True,
            "message": "Password changed successfully.",
            "mustChangePassword": False,
        }), status_code=200, mimetype="application/json"))
    except Exception as exc:
        logging.exception("Referrer password change failed.")
        return add_cors(func.HttpResponse(json.dumps({
            "success": False, "message": str(exc)
        }), status_code=500, mimetype="application/json"))


@app.route(
    route="client-login",
    auth_level=func.AuthLevel.ANONYMOUS,
    methods=["POST", "OPTIONS"],
)
def client_login(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))

    conn = None
    cursor = None

    try:
        data = req.get_json()

        unique_id = clean_value(data.get("uniqueId")).upper()
        email = clean_value(data.get("email")).strip().lower()
        password = data.get("password") or ""

        if not email and unique_id and not unique_id.startswith("CL-"):
            return add_cors(func.HttpResponse(
                json.dumps({"success": False, "message": "Enter a valid email address."}),
                status_code=400,
                mimetype="application/json",
            ))

        if (not email and not unique_id) or not password:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Email address and password are required.",
                }),
                status_code=400,
                mimetype="application/json",
            ))

        conn = get_sql_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP 2
                Id,
                UniqueId,
                FirstName,
                MiddleName,
                LastName,
                Email,
                Phone,
                LeadType,
                Source,
                ClassificationType,
                BorrowerType,
                Objective,
                LoanType,
                Purpose,
                TransactionType,
                WithBorrowersGuarantors,
                AnticipatedSettlementDate,
                VedaIssues,
                ConductIssues,
                ClientNeedsObjectives,
                ApplicantBackground,
                ExplanationOfIncome,
                Security,
                LoanAmount,
                SecurityValue,
                Lvr,
                SpecialNotes,
                ReferrerFirstName,
                ReferrerMiddleName,
                ReferrerLastName,
                ReferrerPhone,
                ReferrerEmail,
                ReferrerProfession,
                UniqueReferrerCode,
                HasProperty,
                PropertyType,
                HasMultipleProperties,
                IsSelfEmployed,
                HasTaxReturn,
                DpnIssues,
                DpnDetails,
                IsClientCompliant,
                PainPoint,
                HeardAboutUs,
                SbrFundingAccountManager,
                Progress,
                CompletedDate,
                ReminderSent,
                LastReminderDate,
                AssignedSpecialist,
                PasswordHash,
                COALESCE(MustChangePassword, 1) AS MustChangePassword,
                PasswordChangedDate
            FROM Clients
            WHERE (? <> '' AND LOWER(Email) = ?)
                OR (? = '' AND UniqueId = ?)
            ORDER BY Id DESC
        """, email, email, email, unique_id)

        matching_clients = cursor.fetchall()
        client = matching_clients[0] if len(matching_clients) == 1 else None

        if not client:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Invalid email or password.",
                }),
                status_code=401,
                mimetype="application/json",
            ))

        stored_hash = clean_value(client.PasswordHash)

        if stored_hash:
            password_valid = verify_client_password(password, stored_hash)
            must_change_password = bool(client.MustChangePassword)
        else:
            password_valid = hmac.compare_digest(
                password.casefold(),
                clean_value(client.LastName).casefold(),
            )
            must_change_password = True

        if password_valid and must_change_password:
            ensure_password_reset_tokens_table(cursor)
            cursor.execute("""
                SELECT TOP 1 ExpiresAt
                FROM dbo.ClientPasswordResetTokens
                WHERE ClientId = ? AND UsedAt IS NULL
                ORDER BY CreatedAt DESC
            """, client.Id)
            pending_reset = cursor.fetchone()
            if pending_reset and pending_reset.ExpiresAt <= datetime.utcnow():
                password_valid = False

        if not password_valid:
            return add_cors(func.HttpResponse(
                json.dumps({
                    "success": False,
                    "message": "Invalid email or password.",
                }),
                status_code=401,
                mimetype="application/json",
            ))

        client_co_borrowers = get_client_co_borrowers(cursor, client.Id)
        client_document_status = get_client_document_status(cursor, client.Id)

        client_payload = {
            "id": client.Id,
            "uniqueId": client.UniqueId,
            "firstName": client.FirstName,
            "middleName": client.MiddleName,
            "lastName": client.LastName,
            "email": client.Email,
            "phone": client.Phone,
            "leadType": format_lead_type(client.LeadType),
            "source": format_lead_type(client.Source),
            "classificationType": client.ClassificationType,
            "borrowerType": client.BorrowerType,
            "objective": client.Objective,
            "loanType": client.LoanType,
            "purpose": client.Purpose,
            "transactionType": client.TransactionType,
            "withBorrowersGuarantors": client.WithBorrowersGuarantors,
            "coBorrowers": client_co_borrowers,
            "anticipatedSettlementDate": (
                str(client.AnticipatedSettlementDate)
                if client.AnticipatedSettlementDate
                else None
            ),
            "vedaIssues": client.VedaIssues,
            "conductIssues": client.ConductIssues,
            "clientNeedsObjectives": client.ClientNeedsObjectives,
            "applicantBackground": client.ApplicantBackground,
            "explanationOfIncome": client.ExplanationOfIncome,
            "security": client.Security,
            "loanAmount": (
                str(client.LoanAmount)
                if client.LoanAmount is not None
                else None
            ),
            "securityValue": (
                str(client.SecurityValue)
                if client.SecurityValue is not None
                else None
            ),
            "lvr": str(client.Lvr) if client.Lvr is not None else None,
            "specialNotes": client.SpecialNotes,
            "referrer": {
                "firstName": client.ReferrerFirstName,
                "middleName": client.ReferrerMiddleName,
                "lastName": client.ReferrerLastName,
                "phone": client.ReferrerPhone,
                "email": client.ReferrerEmail,
                "profession": client.ReferrerProfession,
                "uniqueCode": client.UniqueReferrerCode,
            },
            "referrerProfession": client.ReferrerProfession,
            "uniqueReferrerCode": client.UniqueReferrerCode,
            "hasProperty": client.HasProperty,
            "propertyType": client.PropertyType,
            "hasMultipleProperties": client.HasMultipleProperties,
            "isSelfEmployed": client.IsSelfEmployed,
            "hasTaxReturn": client.HasTaxReturn,
            "dpnIssues": client.DpnIssues,
            "dpnDetails": client.DpnDetails,
            "isClientCompliant": client.IsClientCompliant,
            "painPoint": client.PainPoint,
            "heardAboutUs": client.HeardAboutUs,
            "sbrFundingAccountManager": client.SbrFundingAccountManager,
            "progress": client.Progress,
            "completedDate": (
                str(client.CompletedDate)
                if client.CompletedDate
                else None
            ),
            "reminderSent": (
                bool(client.ReminderSent)
                if client.ReminderSent is not None
                else False
            ),
            "lastReminderDate": (
                str(client.LastReminderDate)
                if client.LastReminderDate
                else None
            ),
            "assignedSpecialist": client.AssignedSpecialist,
            "requiredDocuments": client_document_status["requiredDocuments"],
            "uploadedDocuments": client_document_status["uploadedDocuments"],
            "verifiedDocuments": client_document_status["verifiedDocuments"],
            "waivedDocuments": client_document_status["waivedDocuments"],
            "missingDocuments": client_document_status["missingDocuments"],
            "outstandingDocuments": client_document_status["outstandingDocuments"],
            "unverifiedDocuments": client_document_status["unverifiedDocuments"],
            "documentStatus": client_document_status["documentStatus"],
            "documentProgress": client_document_status["progress"],
            "mustChangePassword": must_change_password,
            "passwordChangedDate": (
                str(client.PasswordChangedDate)
                if client.PasswordChangedDate
                else None
            ),
            "name": " ".join(filter(None, [
                client.FirstName,
                client.MiddleName,
                client.LastName,
            ])),
        }

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": True,
                "message": "Client login successful.",
                "chatToken": issue_chat_token("Client", int(client.Id), client_payload["name"]),
                "mustChangePassword": must_change_password,
                "client": client_payload,
            }),
            status_code=200,
            mimetype="application/json",
        ))

    except ValueError:
        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": "A valid JSON request body is required.",
            }),
            status_code=400,
            mimetype="application/json",
        ))

    except Exception as exc:
        logging.exception("Client login failed.")

        return add_cors(func.HttpResponse(
            json.dumps({
                "success": False,
                "message": str(exc),
            }),
            status_code=500,
            mimetype="application/json",
        ))

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        if conn:
            try:
                conn.close()
            except Exception:
                pass


# Chat sessions are issued only after successful login. Never trust a sender role
# or a client ID supplied by the browser without checking the signed session.
def chat_signing_key():
    key = os.getenv("CHAT_SESSION_SECRET") or os.getenv("SQL_PASSWORD")
    if not key:
        raise RuntimeError("Chat session signing is not configured.")
    return hashlib.sha256(("sbr-chat-session-v1:" + key).encode()).digest()


def issue_chat_token(role, user_id, name):
    payload = json.dumps({"role": role, "id": user_id, "name": name,
                          "exp": int(time.time()) + 28800}, separators=(",", ":"))
    encoded = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    signature = hmac.new(chat_signing_key(), encoded.encode(), hashlib.sha256).hexdigest()
    return encoded + "." + signature


def read_chat_session(req, allowed_roles=("Admin", "Client")):
    try:
        scheme, token = req.headers.get("Authorization", "").split(" ", 1)
        encoded, signature = token.split(".", 1)
        expected = hmac.new(chat_signing_key(), encoded.encode(), hashlib.sha256).hexdigest()
        if scheme != "Bearer" or not hmac.compare_digest(signature, expected):
            return None
        session = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        if session["exp"] <= time.time() or session["role"] not in allowed_roles:
            return None
        if not isinstance(session["id"], int) or session["id"] <= 0:
            return None
        return session
    except (ValueError, KeyError, TypeError):
        return None


def chat_response(body, status=200):
    return add_cors(func.HttpResponse(json.dumps(body), status_code=status,
                                      mimetype="application/json"))


@app.route(route="chat", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "POST", "OPTIONS"])
def chat(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))
    conn = cursor = None
    try:
        session = read_chat_session(req)
        if not session:
            return chat_response({"success": False, "message": "Your messaging session expired. Please log in again."}, 401)
        data = req.get_json() if req.method == "POST" else {}
        if not isinstance(data, dict) or ("message" in data and not isinstance(data["message"], str)):
            return chat_response({"success": False, "message": "Invalid chat request."}, 400)
        requested_id = data.get("clientId") or req.params.get("clientId")
        client_id = int(requested_id) if requested_id else None
        if session["role"] == "Client":
            if client_id is not None and client_id != session["id"]:
                return chat_response({"success": False, "message": "Access denied."}, 403)
            client_id = session["id"]
        message = str(data.get("message") or "").strip()
        if req.method == "POST" and (not client_id or not message or len(message) > 2000):
            return chat_response({"success": False, "message": "Choose a conversation and enter 1–2,000 characters."}, 400)
        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()
        if client_id is None:
            cursor.execute("""
                SELECT c.Id, c.UniqueId,
                    LTRIM(RTRIM(CONCAT(c.FirstName, ' ', c.MiddleName, ' ', c.LastName))) AS Name,
                    latest.MessageText, latest.CreatedAt, latest.Id AS LastMessageId,
                    latest.SenderType
                FROM dbo.Clients c
                OUTER APPLY (SELECT TOP 1 Id, MessageText, CreatedAt, SenderType
                    FROM dbo.ClientMessages WHERE ClientId = c.Id
                    ORDER BY CreatedAt DESC, Id DESC) latest
                ORDER BY latest.CreatedAt DESC, c.Id DESC
            """)
            conversations = [{"id": r.Id, "uniqueId": r.UniqueId, "name": r.Name,
                "preview": r.MessageText or "Start a conversation",
                "lastMessageId": r.LastMessageId or 0, "senderType": r.SenderType or "",
                "updatedAt": r.CreatedAt.replace(tzinfo=timezone.utc).isoformat() if r.CreatedAt else None}
                for r in cursor.fetchall()]
            return chat_response({"success": True, "conversations": conversations})
        cursor.execute("SELECT Id FROM dbo.Clients WHERE Id = ?", client_id)
        if not cursor.fetchone():
            return chat_response({"success": False, "message": "Client not found."}, 404)
        if req.method == "POST":
            cursor.execute("""
                INSERT INTO dbo.ClientMessages (ClientId, SenderType, SenderName, MessageText)
                OUTPUT INSERTED.Id, INSERTED.ClientId, INSERTED.SenderType,
                    INSERTED.SenderName, INSERTED.MessageText, INSERTED.CreatedAt
                VALUES (?, ?, ?, ?)
            """, client_id, session["role"], session["name"], message)
            created = client_message_to_dict(cursor.fetchone())
            conn.commit()
            return chat_response({"success": True, "clientMessage": created}, 201)
        cursor.execute("""
            SELECT Id, ClientId, SenderType, SenderName, MessageText, CreatedAt
            FROM dbo.ClientMessages WHERE ClientId = ? ORDER BY CreatedAt ASC, Id ASC
        """, client_id)
        return chat_response({"success": True, "messages": [client_message_to_dict(r) for r in cursor.fetchall()]})
    except (ValueError, TypeError):
        return chat_response({"success": False, "message": "Invalid chat request."}, 400)
    except Exception:
        logging.exception("Chat request failed.")
        return chat_response({"success": False, "message": "Messages are temporarily unavailable. Please try again."}, 500)
    finally:
        close_sql_resources(cursor, conn)


def ensure_chat_reads(cursor):
    cursor.execute("""
        IF OBJECT_ID(N'dbo.ChatReadState', N'U') IS NULL
        BEGIN
            DECLARE @lockResult int;
            EXEC @lockResult = sp_getapplock @Resource='ChatReadStateSetup',
                @LockMode='Exclusive', @LockOwner='Transaction', @LockTimeout=10000;
            IF @lockResult < 0 THROW 50001, 'Unable to initialize chat read state.', 1;
            IF OBJECT_ID(N'dbo.ChatReadState', N'U') IS NULL
            CREATE TABLE dbo.ChatReadState (
                ReaderRole nvarchar(16) NOT NULL,
                ReaderId int NOT NULL,
                ClientId int NOT NULL,
                LastReadId bigint NOT NULL DEFAULT 0,
                CONSTRAINT PK_ChatReadState PRIMARY KEY (ReaderRole, ReaderId, ClientId)
            );
        END
    """)


@app.route(route="chat/notifications", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "PATCH", "OPTIONS"])
def chat_notifications(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == "OPTIONS":
        return add_cors(func.HttpResponse("", status_code=204))
    conn = cursor = None
    try:
        session = read_chat_session(req)
        if not session:
            return chat_response({"success": False, "message": "Please sign in again to receive message alerts."}, 401)
        role, reader_id = session["role"], session["id"]
        incoming = "Client" if role == "Admin" else "Admin"
        data = req.get_json() if req.method == "PATCH" else {}
        if not isinstance(data, dict):
            return chat_response({"success": False, "message": "Invalid request."}, 400)
        if req.method == "PATCH":
            client_id, last_id = int(data.get("clientId", 0)), int(data.get("lastMessageId", 0))
            if client_id <= 0 or last_id <= 0:
                return chat_response({"success": False, "message": "Invalid message reference."}, 400)
            if role == "Client" and client_id != reader_id:
                return chat_response({"success": False, "message": "Access denied."}, 403)
        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()
        ensure_chat_reads(cursor)
        conn.commit()
        if req.method == "PATCH":
            cursor.execute("SELECT Id FROM dbo.ClientMessages WHERE Id = ? AND ClientId = ? AND SenderType = ?", last_id, client_id, incoming)
            if not cursor.fetchone():
                return chat_response({"success": False, "message": "Message not found."}, 404)
            cursor.execute("""
                MERGE dbo.ChatReadState WITH (HOLDLOCK) AS target
                USING (SELECT ? AS ReaderRole, ? AS ReaderId, ? AS ClientId, ? AS LastReadId) AS source
                ON target.ReaderRole=source.ReaderRole AND target.ReaderId=source.ReaderId AND target.ClientId=source.ClientId
                WHEN MATCHED AND target.LastReadId < source.LastReadId THEN UPDATE SET LastReadId=source.LastReadId
                WHEN NOT MATCHED THEN INSERT (ReaderRole, ReaderId, ClientId, LastReadId)
                    VALUES (source.ReaderRole, source.ReaderId, source.ClientId, source.LastReadId);
            """, role, reader_id, client_id, last_id)
            conn.commit()
            return chat_response({"success": True})
        cursor.execute("""
            SELECT m.ClientId, COUNT(*) AS UnreadCount, MAX(m.Id) AS LastMessageId,
                MAX(m.CreatedAt) AS UpdatedAt,
                LTRIM(RTRIM(CONCAT(c.FirstName, ' ', c.MiddleName, ' ', c.LastName))) AS Name
            FROM dbo.ClientMessages m
            JOIN dbo.Clients c ON c.Id=m.ClientId
            LEFT JOIN dbo.ChatReadState r ON r.ClientId=m.ClientId AND r.ReaderRole=? AND r.ReaderId=?
            WHERE m.SenderType=? AND m.Id > COALESCE(r.LastReadId,0)
                AND (?='Admin' OR m.ClientId=?)
            GROUP BY m.ClientId, c.FirstName, c.MiddleName, c.LastName
            ORDER BY MAX(m.Id) DESC
        """, role, reader_id, incoming, role, reader_id)
        items = [{"clientId": r.ClientId, "name": r.Name if role == "Admin" else "SBR Funding Team",
                  "unreadCount": r.UnreadCount, "lastMessageId": r.LastMessageId,
                  "updatedAt": r.UpdatedAt.replace(tzinfo=timezone.utc).isoformat()} for r in cursor.fetchall()]
        return chat_response({"success": True, "notifications": items,
                              "unreadCount": sum(item["unreadCount"] for item in items)})
    except (ValueError, TypeError):
        return chat_response({"success": False, "message": "Invalid request."}, 400)
    except Exception:
        logging.exception("Chat notifications failed")
        return chat_response({"success": False, "message": "Message alerts are temporarily unavailable."}, 500)
    finally:
        close_sql_resources(cursor, conn)


# Completed privacy documents are immutable snapshots of the submission and signatures.
def ensure_privacy_documents_table(cursor):
    cursor.execute("""
        IF OBJECT_ID('dbo.ClientPrivacyDocuments', 'U') IS NULL
        BEGIN
            DECLARE @lockResult int;
            EXEC @lockResult = sp_getapplock @Resource='sbr-privacy-schema-v1',
                @LockMode='Exclusive', @LockOwner='Transaction', @LockTimeout=10000;
            IF @lockResult < 0 THROW 50001, 'Privacy schema lock unavailable', 1;
            IF OBJECT_ID('dbo.ClientPrivacyDocuments', 'U') IS NULL
                CREATE TABLE dbo.ClientPrivacyDocuments (
                    ClientId int NOT NULL PRIMARY KEY REFERENCES dbo.Clients(Id),
                    DocumentId uniqueidentifier NOT NULL UNIQUE,
                    TemplateVersion int NOT NULL,
                    DocumentJson nvarchar(max) NOT NULL,
                    SignedAt datetime2 NOT NULL DEFAULT SYSUTCDATETIME()
                );
        END
    """)


def privacy_submission(cursor, client_id):
    cursor.execute("""SELECT UniqueId, FirstName, MiddleName, LastName,
        SubmittedAt, WithBorrowersGuarantors FROM dbo.Clients WHERE Id=?""", client_id)
    row = cursor.fetchone()
    if row is None:
        return None
    name = ' '.join(str(v).strip() for v in (row.FirstName, row.MiddleName, row.LastName) if v and str(v).strip())
    borrowers = [{'id': 'borrower', 'name': name}]
    if str(row.WithBorrowersGuarantors or '').strip().lower() == 'yes':
        cursor.execute("""SELECT Id, FirstName, MiddleName, LastName
            FROM dbo.ClientCoBorrowers WHERE ClientId=? ORDER BY SortOrder, Id""", client_id)
        for co in cursor.fetchall():
            co_name = ' '.join(str(v).strip() for v in (co.FirstName, co.MiddleName, co.LastName) if v and str(v).strip())
            if not co_name:
                raise ValueError('A co-borrower name is missing. Please contact the team to update your submission.')
            borrowers.append({'id': 'co-' + str(co.Id), 'name': co_name})
        if len(borrowers) == 1:
            raise ValueError('Your submission indicates co-borrowers but their details are missing. Please contact the team.')
    if not name or not row.SubmittedAt:
        raise ValueError('Your submission name or date is missing. Please contact the team.')
    # The document displays the recorded submission calendar date, without a timezone shift.
    submission = {'uniqueId': row.UniqueId, 'submittedAt': row.SubmittedAt.date().isoformat(), 'borrowers': borrowers}
    revision = hashlib.sha256(json.dumps(submission, sort_keys=True).encode()).hexdigest()
    return {'submission': submission, 'revision': revision, 'templateVersion': 1}


def privacy_signatures(data, borrowers, signed_at):
    entries = data.get('signatures')
    if not isinstance(entries, dict) or set(entries) != {b['id'] for b in borrowers}:
        raise ValueError('Every listed borrower must provide their own signature.')
    result = {}
    for borrower in borrowers:
        entry = entries[borrower['id']]
        if not isinstance(entry, dict) or entry.get('consent') is not True:
            raise ValueError('Every borrower must confirm their consent.')
        image = entry.get('image')
        if not isinstance(image, str) or not image.startswith('data:image/png;base64,') or len(image) > 300000:
            raise ValueError('Invalid signature image.')
        try:
            raw = base64.b64decode(image.split(',', 1)[1], validate=True)
        except ValueError:
            raise ValueError('Invalid signature image.')
        if (len(raw) < 50 or raw[:8] != b'\x89PNG\r\n\x1a\n' or raw[12:16] != b'IHDR'
                or int.from_bytes(raw[16:20], 'big') != 900 or int.from_bytes(raw[20:24], 'big') != 300):
            raise ValueError('Invalid signature image dimensions.')
        result[borrower['id']] = {'image': image, 'signedAt': signed_at, 'consent': True}
    return result


@app.route(route="privacy-document", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "POST", "OPTIONS"])
def privacy_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == 'OPTIONS':
        return add_cors(func.HttpResponse('', status_code=204))
    session = read_chat_session(req)
    if not session or session['role'] != 'Client':
        return chat_response({'message': 'Please sign in to your client portal.'}, 401)
    conn = cursor = None
    try:
        data = req.get_json() if req.method == 'POST' else {}
        if not isinstance(data, dict):
            return chat_response({'message': 'Invalid request.'}, 400)
        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()
        ensure_privacy_documents_table(cursor)
        conn.commit()
        # Serialize signing with updates to the parent submission and concurrent submissions.
        cursor.execute('SELECT Id FROM dbo.Clients WITH (UPDLOCK, HOLDLOCK) WHERE Id=?', session['id'])
        if not cursor.fetchone():
            return chat_response({'message': 'Client submission not found.'}, 404)
        cursor.execute('SELECT DocumentJson FROM dbo.ClientPrivacyDocuments WHERE ClientId=?', session['id'])
        saved = cursor.fetchone()
        if saved:
            return chat_response(json.loads(saved[0]))
        document = privacy_submission(cursor, session['id'])
        if req.method == 'GET':
            return chat_response(document)
        if data.get('revision') != document['revision'] or data.get('templateVersion') != 1:
            return chat_response({'message': 'Your submission has changed. Reload the document before signing.'}, 409)
        signed_at = datetime.now(timezone.utc).isoformat()
        document.update(id=str(uuid.uuid4()), signedAt=signed_at,
            signatures=privacy_signatures(data, document['submission']['borrowers'], signed_at))
        cursor.execute("""INSERT INTO dbo.ClientPrivacyDocuments
            (ClientId, DocumentId, TemplateVersion, DocumentJson) VALUES (?, ?, ?, ?)""",
            session['id'], document['id'], 1, json.dumps(document))
        submission = document['submission']
        client_name = submission['borrowers'][0]['name']
        create_admin_notification(cursor, client_id=session['id'],
            unique_id=submission['uniqueId'], client_name=client_name,
            title='Privacy Authority Signed',
            message=f"{client_name}'s Privacy Statement and Authority has been signed by all listed borrowers.",
            notification_type='privacy', document_type='Privacy Authority',
            source='Client Portal', redirect_to=f"/dashboard/privacy-authority/{session['id']}")
        conn.commit()
        return chat_response(document)
    except ValueError as exc:
        return chat_response({'message': str(exc)}, 400)
    except Exception:
        logging.exception('Privacy document request failed.')
        return chat_response({'message': 'The document could not be loaded or saved. Please try again.'}, 503)
    finally:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        close_sql_resources(cursor, conn)

@app.route(route="privacy-document-admin", auth_level=func.AuthLevel.ANONYMOUS, methods=["GET", "OPTIONS"])
def admin_privacy_document(req: func.HttpRequest) -> func.HttpResponse:
    if req.method == 'OPTIONS':
        return add_cors(func.HttpResponse('', status_code=204))
    session = read_chat_session(req)
    if not session or session['role'] != 'Admin':
        return chat_response({'message': 'Please sign in as an administrator.'}, 401)
    conn = cursor = None
    try:
        client_arg = req.params.get('clientId')
        client_id = int(client_arg) if client_arg is not None else None
        if client_id is not None and client_id <= 0:
            raise ValueError('Invalid client ID.')
        conn = get_sql_connection(query_timeout=30)
        cursor = conn.cursor()
        ensure_privacy_documents_table(cursor)
        conn.commit()
        if client_id is None:
            cursor.execute('SELECT ClientId, SignedAt FROM dbo.ClientPrivacyDocuments')
            return chat_response({'documents': [{'clientId': r.ClientId, 'signedAt': r.SignedAt.isoformat()+'Z'} for r in cursor.fetchall()]})
        cursor.execute('SELECT DocumentJson FROM dbo.ClientPrivacyDocuments WHERE ClientId=?', client_id)
        saved = cursor.fetchone()
        if saved:
            return chat_response(json.loads(saved[0]))
        document = privacy_submission(cursor, client_id)
        if document is None:
            return chat_response({'message': 'Client submission not found.'}, 404)
        return chat_response(document)
    except (ValueError, TypeError):
        return chat_response({'message': 'The client details are invalid or incomplete. Please review the submission.'}, 400)
    except Exception:
        logging.exception('Admin privacy document request failed.')
        return chat_response({'message': 'Unable to load the privacy document. Please try again.'}, 503)
    finally:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        close_sql_resources(cursor, conn)


# Server-to-server SMS integration; sending remains disabled by default.
from sms_integration import (
    register_sms,
    schedule_submission_sms,
    schedule_document_sms,
    phone_number,
    send_sms,
    blocked_contact,
)
register_sms(app, get_sql_connection, get_client_document_status, get_ghl_headers)
