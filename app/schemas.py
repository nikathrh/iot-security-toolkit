from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime

class FindingOut(BaseModel):
    id: int
    device_ip: str
    port: int
    service: Optional[str] = None
    banner: Optional[str] = None

    class Config:
        orm_mode = True

class ScanCreate(BaseModel):
    targets: List[str]

class ScanOut(BaseModel):
    id: int
    started_at: datetime
    status: str
    note: Optional[str] = None
    findings: List[FindingOut] = []

    class Config:
        orm_mode = True
