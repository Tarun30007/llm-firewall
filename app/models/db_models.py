from sqlalchemy import Column, Integer, String, Float

from app.database import Base


class ScanLog(Base):

    __tablename__ = "scan_logs"

    id = Column(Integer, primary_key=True, index=True)

    message = Column(String)

    sanitized_message = Column(String)

    action = Column(String)

    risk_score = Column(Integer)

    entropy = Column(Float)

    regex_findings = Column(String)

    encoding_findings = Column(String)

    unicode_findings = Column(String)