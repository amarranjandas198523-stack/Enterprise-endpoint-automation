import json
import logging
import sys
from datetime import datetime
from sklearn.ensemble import IsolationForest
import numpy as np
import pandas as pd
from models import Transaction

logger = logging.getLogger("MLEngine")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter('%(message)s'))
if not logger.handlers:
    logger.addHandler(handler)

class FraudMLEngine:
    def __init__(self):
        # We initialize a mock IsolationForest for the stub
        # In a real enterprise system, this would load a pre-trained model
        try:
            self.model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
            # Fit on some dummy baseline data to allow immediate predictions
            dummy_data = np.random.normal(loc=100, scale=20, size=(1000, 1))
            self.model.fit(dummy_data)
            logger.info(json.dumps({"event": "ModelInitialized", "status": "Success", "model": "IsolationForest"}))
        except Exception as e:
            logger.error(json.dumps({"event": "ModelInitializationFailed", "error": str(e)}))
            self.model = None

    def predict_anomaly(self, tx: Transaction) -> dict:
        """
        Predicts whether a transaction is an anomaly using the ML model.
        Returns a dictionary with an ML-based risk score and triggers.
        """
        if self.model is None:
            # Failsafe if model is down
            return {"score": 0.0, "triggers": ["ML Model Unavailable"]}

        try:
            # For the stub, we just use the amount as the feature
            # Real models would use one-hot encoding, embeddings, etc.
            X = np.array([[tx.amount]])

            # predict() returns 1 for normal, -1 for anomaly
            # decision_function() returns anomaly score. Lower is more anomalous.
            prediction = self.model.predict(X)[0]
            anomaly_score_raw = self.model.decision_function(X)[0]

            # Convert raw score to a risk probability (0.0 to 1.0)
            # In isolation forest, lower (negative) is anomalous.
            # This mapping is a simple stub approximation.
            normalized_risk = 0.0
            triggers = []

            if prediction == -1:
                normalized_risk = 0.8
                triggers.append(f"ML Anomaly detected (score: {anomaly_score_raw:.2f})")
            elif anomaly_score_raw < 0.1:
                 # Near the threshold
                 normalized_risk = 0.3
                 triggers.append(f"Minor ML anomaly signals detected")

            log_payload = {
                "event": "MLPrediction",
                "transaction_id": tx.transaction_id,
                "ml_risk_score": normalized_risk,
                "raw_anomaly_score": anomaly_score_raw,
                "timestamp": datetime.utcnow().isoformat()
            }
            logger.info(json.dumps(log_payload))

            return {"score": normalized_risk, "triggers": triggers}

        except Exception as e:
            logger.error(json.dumps({"event": "MLPredictionFailed", "transaction_id": tx.transaction_id, "error": str(e)}))
            return {"score": 0.0, "triggers": ["ML Prediction Failed"]}

# Singleton instance for easy importing
ml_engine = FraudMLEngine()
