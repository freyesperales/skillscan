from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from analyzer.engine import analyze_prompt, analyze_mcp

app = FastAPI(title="SkillScan")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class ScanRequest(BaseModel):
    text: str
    input_type: str = "prompt"  # "prompt" | "mcp"


@app.get("/", response_class=HTMLResponse)
async def index():
    return Path("static/index.html").read_text(encoding="utf-8")


@app.post("/api/scan")
async def scan(req: ScanRequest):
    text = req.text.strip()
    if not text:
        return {"error": "No content provided"}

    if req.input_type == "mcp":
        result = analyze_mcp(text)
    else:
        result = analyze_prompt(text)

    return result
