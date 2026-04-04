import pandas as pd
import json
import logging
import sys
from io import BytesIO
from typing import List
from models import Transaction
import uuid
from datetime import datetime

logger = logging.getLogger("DataIngestion")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter('%(message)s'))
if not logger.handlers:
    logger.addHandler(handler)

import sqlite3
import sqlalchemy

def pull_data_from_sql(connection_string: str, query: str) -> List[Transaction]:
    """
    Pulls data from a SQL database using pandas read_sql and maps it to Transaction models.
    Supports various SQL databases via SQLAlchemy connection strings (e.g., sqlite:///, postgresql://).
    """
    try:
        # For this prototype, we use pandas read_sql to execute the query and fetch data
        # SQLAlchemy handles the engine creation internally when passed a connection string
        df = pd.read_sql(query, connection_string)

        # Basic data normalization
        df.columns = [str(c).lower().strip() for c in df.columns]

        transactions = []
        for index, row in df.iterrows():
            try:
                tx_id = str(row.get("transaction_id", uuid.uuid4()))
                amount = float(row.get("amount", 0.0))
                currency = str(row.get("currency", "USD")).upper()
                sender = str(row.get("sender_id", f"sql_sender_{index}"))
                receiver = str(row.get("receiver_id", f"sql_receiver_{index}"))

                location = str(row.get("location", ""))
                location = location if location and location != "nan" else None

                raw_time = row.get("timestamp", None)
                if pd.isna(raw_time) or raw_time is None:
                    ts = datetime.utcnow()
                else:
                    ts = pd.to_datetime(raw_time).to_pydatetime()

                tx = Transaction(
                    transaction_id=tx_id,
                    amount=amount,
                    currency=currency,
                    sender_id=sender,
                    receiver_id=receiver,
                    location=location,
                    timestamp=ts
                )
                transactions.append(tx)

            except Exception as row_e:
                logger.warning(json.dumps({"event": "SQLRowParseWarning", "row_index": index, "error": str(row_e)}))
                continue

        logger.info(json.dumps({
            "event": "SQLIngestionComplete",
            "parsed_records": len(transactions),
            "total_rows": len(df)
        }))
        return transactions

    except Exception as e:
        logger.error(json.dumps({"event": "SQLIngestionFailed", "error": str(e)}))
        raise e


def parse_file_to_transactions(file_contents: bytes, filename: str) -> List[Transaction]:
    """
    Parses a CSV or Excel file containing transaction records.
    Maps rows to Pydantic Transaction models with fault tolerance.
    """
    transactions = []

    try:
        # Determine file type
        if filename.endswith(".csv"):
            df = pd.read_csv(BytesIO(file_contents))
        elif filename.endswith((".xls", ".xlsx")):
            df = pd.read_excel(BytesIO(file_contents))
        else:
            raise ValueError(f"Unsupported file format for {filename}")

        # Basic data normalization (lowercasing columns to ensure mapping)
        df.columns = [str(c).lower().strip() for c in df.columns]

        # We need mapping logic. Assuming the source data has columns that vaguely match our model.
        # Fallbacks to default values if columns are missing.
        for index, row in df.iterrows():
            try:
                # Attempt to extract or generate required fields
                tx_id = str(row.get("transaction_id", uuid.uuid4()))
                amount = float(row.get("amount", 0.0))
                currency = str(row.get("currency", "USD")).upper()
                sender = str(row.get("sender_id", f"unknown_sender_{index}"))
                receiver = str(row.get("receiver_id", f"unknown_receiver_{index}"))

                # Optional fields
                location = str(row.get("location", ""))
                location = location if location and location != "nan" else None

                # Timestamp handling
                raw_time = row.get("timestamp", None)
                if pd.isna(raw_time) or raw_time is None:
                    ts = datetime.utcnow()
                else:
                    ts = pd.to_datetime(raw_time).to_pydatetime()

                tx = Transaction(
                    transaction_id=tx_id,
                    amount=amount,
                    currency=currency,
                    sender_id=sender,
                    receiver_id=receiver,
                    location=location,
                    timestamp=ts
                )
                transactions.append(tx)

            except Exception as row_e:
                logger.warning(json.dumps({
                    "event": "RowParseWarning",
                    "row_index": index,
                    "error": str(row_e)
                }))
                continue # Skip bad rows, continue processing

        logger.info(json.dumps({
            "event": "FileIngestionComplete",
            "filename": filename,
            "parsed_records": len(transactions),
            "total_rows": len(df)
        }))

        return transactions

    except Exception as e:
        logger.error(json.dumps({
            "event": "FileIngestionFailed",
            "filename": filename,
            "error": str(e)
        }))
        raise e
