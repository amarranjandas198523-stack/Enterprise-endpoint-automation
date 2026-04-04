import json
import logging
import sys
from datetime import datetime
from models import Transaction

# Set up structured JSON logging
logger = logging.getLogger("RuleEngine")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter('%(message)s'))
if not logger.handlers:
    logger.addHandler(handler)

HIGH_RISK_LOCATIONS = {"Russia", "North Korea", "Syria", "Iran", "Cuba"}
VELOCITY_LIMIT = 50000.0  # Amount threshold for immediate review

def evaluate_transaction_rules(tx: Transaction) -> dict:
    """
    Evaluates deterministic rules for a transaction.
    Returns a dictionary with a calculated risk score addition and a list of triggers.
    """
    risk_score = 0.0
    triggers = []

    # 1. Location Rule
    if tx.location and tx.location in HIGH_RISK_LOCATIONS:
        risk_score += 0.6
        triggers.append(f"High-risk location detected: {tx.location}")

    # 2. Amount Velocity Rule
    if tx.amount > VELOCITY_LIMIT:
        risk_score += 0.4
        triggers.append(f"High transaction amount: {tx.amount} {tx.currency}")

    # 3. Off-hours or unusually even amounts (examples)
    if tx.amount % 1000 == 0 and tx.amount > 1000:
        risk_score += 0.1
        triggers.append("Suspiciously even transaction amount")

    # Ensure max score from rules caps out reasonably (e.g. 1.0)
    risk_score = min(risk_score, 1.0)

    log_payload = {
        "event": "RuleEvaluation",
        "transaction_id": tx.transaction_id,
        "rules_triggered": triggers,
        "rule_risk_score": risk_score,
        "timestamp": datetime.utcnow().isoformat()
    }
    logger.info(json.dumps(log_payload))

    return {"score": risk_score, "triggers": triggers}
