import unittest
import sys
import os
from datetime import datetime

# Dynamically add path to ensure imports work in tests
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from models import Transaction
from rules import evaluate_transaction_rules
from ml import FraudMLEngine

class TestEngines(unittest.TestCase):

    def setUp(self):
        self.ml = FraudMLEngine()

    def test_rules_engine_velocity(self):
        tx = Transaction(
            transaction_id="tx_1",
            amount=60000.0,
            currency="USD",
            sender_id="a",
            receiver_id="b",
            location="Canada",
            timestamp=datetime.utcnow()
        )
        res = evaluate_transaction_rules(tx)
        self.assertTrue(res["score"] > 0)
        self.assertTrue(any("High transaction amount" in t for t in res["triggers"]))

    def test_rules_engine_location(self):
        tx = Transaction(
            transaction_id="tx_2",
            amount=10.0,
            currency="USD",
            sender_id="a",
            receiver_id="b",
            location="Syria",
            timestamp=datetime.utcnow()
        )
        res = evaluate_transaction_rules(tx)
        self.assertTrue(res["score"] >= 0.6)
        self.assertTrue(any("High-risk location" in t for t in res["triggers"]))

    def test_ml_engine_structure(self):
        tx = Transaction(
            transaction_id="tx_3",
            amount=50.0,
            currency="USD",
            sender_id="a",
            receiver_id="b",
            location="USA",
            timestamp=datetime.utcnow()
        )
        res = self.ml.predict_anomaly(tx)
        self.assertIn("score", res)
        self.assertIn("triggers", res)
        self.assertTrue(isinstance(res["score"], float))

if __name__ == '__main__':
    unittest.main()
