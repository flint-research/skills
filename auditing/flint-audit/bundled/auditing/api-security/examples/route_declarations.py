"""Synthetic route registrations for offline source review."""

from fastapi import FastAPI

app = FastAPI()


@app.get("/health")
def health():
    return {"status": "up"}


@app.get("/tasks/{task_id}")
def read_task(task_id: str):
    raise NotImplementedError("Offline route declaration fixture")


@app.patch("/tasks/{task_id}")
def update_task(task_id: str):
    raise NotImplementedError("Offline route declaration fixture")
