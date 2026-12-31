from fastapi import Depends, FastAPI

from .auth import current_user
from .models import db

app = FastAPI()


@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: str, user=Depends(current_user)):
    return db.invoices.get(invoice_id)
