import unittest
from fastapi.testclient import TestClient
import sys
import os

# Dynamically add path to ensure imports work in tests
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from main import app

class TestAPIEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_analyze_endpoint_normal_transaction(self):
        payload = {
            "transaction_id": "test-123",
            "amount": 50.0,
            "currency": "USD",
            "sender_id": "sender1",
            "receiver_id": "recv1",
            "location": "USA",
            "timestamp": "2023-10-01T10:00:00Z"
        }
        response = self.client.post("/api/v1/analyze", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["transaction_id"], "test-123")
        self.assertIn(data["risk_level"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        # Should be relatively low risk based on our stubs
        self.assertTrue(data["risk_score"] < 0.8)

    def test_analyze_endpoint_high_risk_transaction(self):
        payload = {
            "transaction_id": "test-456",
            "amount": 100000.0,  # Hits velocity rule
            "currency": "USD",
            "sender_id": "sender1",
            "receiver_id": "recv1",
            "location": "North Korea", # Hits location rule
            "timestamp": "2023-10-01T10:00:00Z"
        }
        response = self.client.post("/api/v1/analyze", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        # High amount + restricted location should yield a very high score
        self.assertEqual(data["risk_level"], "CRITICAL")
        self.assertTrue(data["risk_score"] >= 0.8)

if __name__ == '__main__':
    unittest.main()
