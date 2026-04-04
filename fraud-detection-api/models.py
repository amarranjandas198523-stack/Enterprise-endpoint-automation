from pydantic import BaseModel, Field
from datetime import datetime
from typing import List, Optional

class Transaction(BaseModel):
    transaction_id: str = Field(..., description="Unique identifier for the transaction")
    amount: float = Field(..., description="Transaction amount")
    currency: str = Field(..., description="Currency code (e.g., USD, EUR)")
    sender_id: str = Field(..., description="ID of the sender")
    receiver_id: str = Field(..., description="ID of the receiver")
    location: Optional[str] = Field(None, description="Location of the transaction")
    timestamp: datetime = Field(..., description="Time of the transaction")

class FraudAssessment(BaseModel):
    transaction_id: str = Field(..., description="Unique identifier for the transaction")
    risk_score: float = Field(..., description="Calculated risk score (0.0 to 1.0)")
    risk_level: str = Field(..., description="Risk level: LOW, MEDIUM, HIGH, CRITICAL")
    triggers: List[str] = Field(default_factory=list, description="List of rule/model triggers")
    assessed_at: datetime = Field(default_factory=datetime.utcnow, description="Time of assessment")
