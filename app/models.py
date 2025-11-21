# ==================================================
# app/models.py
# ==================================================
from sqlalchemy import Column, Integer, String, ForeignKey, JSON, DateTime, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from .db import Base

# ==================================================
# USER TABLE
# ==================================================
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False)
    password = Column(String(128), nullable=False)
    email = Column(String, unique=True, nullable=True)
    role = Column(String(20), default="user") # 'admin' or 'user'

    # Relationship
    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<User(username={self.username}, role={self.role})>"


# ==================================================
# SCAN TABLE
# ==================================================
class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    device_name = Column(String(100), nullable=True)  # ✅ NEW FIELD
    status = Column(String(50), default="pending")
    note = Column(String(255), nullable=True)
    findings = Column(JSON, nullable=True)  # Stores scan result dictionary
    date = Column(DateTime, default=datetime.now)

    # Relationships
    user = relationship("User", back_populates="scans")
    findings_rel = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Scan(id={self.id}, device_name={self.device_name}, status={self.status}, note={self.note})>"


# ==================================================
# DEVICE TABLE
# ==================================================
class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(64), index=True, nullable=False)
    device_type = Column(String(64), nullable=True)
    mac_address = Column(String(64), nullable=True)
    vendor = Column(String(128), nullable=True)

    # Relationships
    findings = relationship("Finding", back_populates="device", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Device(ip={self.ip_address}, vendor={self.vendor})>"


# ==================================================
# FINDING TABLE
# ==================================================
class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False)
    port = Column(Integer, nullable=False)
    service = Column(String(64), nullable=True)
    banner = Column(Text, nullable=True)

    # Relationships
    scan = relationship("Scan", back_populates="findings_rel")
    device = relationship("Device", back_populates="findings")

    def __repr__(self):
        return f"<Finding(port={self.port}, service={self.service})>"
