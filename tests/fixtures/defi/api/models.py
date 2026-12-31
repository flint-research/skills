from sqlalchemy import Column, String

from .base import Base, db


class Customer(Base):
    email = Column(String)
    phone_number = Column(String)
