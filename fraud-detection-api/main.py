from fastapi import FastAPI, HTTPException, UploadFile, File
from typing import List, Dict
import time
from datetime import datetime
import json
import logging
import sys

from models import Transaction, FraudAssessment
from rules import evaluate_transaction_rules
from ml import ml_engine
from pydantic import BaseModel
from ingestion import parse_file_to_transactions, pull_data_from_sql

logger = logging.getLogger("APIMain")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter('%(message)s'))
if not logger.handlers:
    logger.addHandler(handler)

app = FastAPI(
    title="Enterprise Fraud Detection API",
    description="Real-time multi-engine fraud detection scoring and data ingestion API.",
    version="1.0.0"
)

def calculate_final_assessment(tx: Transaction, rules_result: dict, ml_result: dict) -> FraudAssessment:
    """Aggregates scores from engines to produce final assessment."""
    # Simple weighted average for the stub. Rules get slightly higher weight for determinism.
    final_score = (rules_result["score"] * 0.6) + (ml_result["score"] * 0.4)

    all_triggers = rules_result["triggers"] + ml_result["triggers"]

    if final_score >= 0.8:
        level = "CRITICAL"
    elif final_score >= 0.5:
        level = "HIGH"
    elif final_score >= 0.2:
        level = "MEDIUM"
    else:
        level = "LOW"

    return FraudAssessment(
        transaction_id=tx.transaction_id,
        risk_score=final_score,
        risk_level=level,
        triggers=all_triggers,
        assessed_at=datetime.utcnow()
    )


@app.post("/api/v1/analyze", response_model=FraudAssessment)
async def analyze_transaction(transaction: Transaction):
    """
    Analyzes a single real-time transaction for fraud.
    """
    start_time = time.time()

    try:
        # Run Rule Engine
        rules_result = evaluate_transaction_rules(transaction)

        # Run ML Engine
        ml_result = ml_engine.predict_anomaly(transaction)

        # Aggregate Results
        assessment = calculate_final_assessment(transaction, rules_result, ml_result)

        processing_time = (time.time() - start_time) * 1000
        logger.info(json.dumps({
            "event": "TransactionAnalyzed",
            "transaction_id": transaction.transaction_id,
            "risk_level": assessment.risk_level,
            "processing_time_ms": round(processing_time, 2)
        }))

        return assessment

    except Exception as e:
        logger.error(json.dumps({"event": "APIError", "error": str(e), "endpoint": "/api/v1/analyze"}))
        raise HTTPException(status_code=500, detail="Internal server error during analysis")


@app.post("/api/v1/ingest/file")
async def ingest_file(file: UploadFile = File(...)):
    """
    Batch ingests transactions from an uploaded CSV/Excel file, scores them, and returns summary.
    """
    start_time = time.time()
    try:
        contents = await file.read()
        transactions = parse_file_to_transactions(contents, file.filename)

        results = []
        for tx in transactions:
            r_res = evaluate_transaction_rules(tx)
            m_res = ml_engine.predict_anomaly(tx)
            assessment = calculate_final_assessment(tx, r_res, m_res)
            results.append(assessment)

        processing_time = (time.time() - start_time) * 1000

        # Aggregate statistics
        level_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for res in results:
            level_counts[res.risk_level] += 1

        logger.info(json.dumps({
            "event": "BatchIngestionCompleted",
            "filename": file.filename,
            "total_processed": len(transactions),
            "level_counts": level_counts,
            "processing_time_ms": round(processing_time, 2)
        }))

        return {
            "message": f"Successfully processed {len(transactions)} transactions.",
            "statistics": level_counts,
            # Returning top 10 highest risk items for preview
            "top_risks": sorted(
                [r.dict() for r in results],
                key=lambda x: x["risk_score"],
                reverse=True
            )[:10]
        }

    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logger.error(json.dumps({"event": "APIError", "error": str(e), "endpoint": "/api/v1/ingest/file"}))
        raise HTTPException(status_code=500, detail="Failed to process uploaded file.")

class SQLIngestRequest(BaseModel):
    connection_string: str
    query: str

@app.post("/api/v1/ingest/sql")
async def ingest_sql(request: SQLIngestRequest):
    """
    Batch ingests transactions from an SQL database using the provided query and scores them.
    """
    start_time = time.time()
    try:
        transactions = pull_data_from_sql(request.connection_string, request.query)

        results = []
        for tx in transactions:
            r_res = evaluate_transaction_rules(tx)
            m_res = ml_engine.predict_anomaly(tx)
            assessment = calculate_final_assessment(tx, r_res, m_res)
            results.append(assessment)

        processing_time = (time.time() - start_time) * 1000

        level_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for res in results:
            level_counts[res.risk_level] += 1

        logger.info(json.dumps({
            "event": "SQLBatchIngestionCompleted",
            "total_processed": len(transactions),
            "level_counts": level_counts,
            "processing_time_ms": round(processing_time, 2)
        }))

        return {
            "message": f"Successfully processed {len(transactions)} transactions from SQL.",
            "statistics": level_counts,
            "top_risks": sorted(
                [r.dict() for r in results],
                key=lambda x: x["risk_score"],
                reverse=True
            )[:10]
        }

    except Exception as e:
        logger.error(json.dumps({"event": "APIError", "error": str(e), "endpoint": "/api/v1/ingest/sql"}))
        raise HTTPException(status_code=500, detail="Failed to process data from SQL source.")
