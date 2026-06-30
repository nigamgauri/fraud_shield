# FraudShield AI

**Real-time multi-agent fraud detection for India's digital economy**

Built for ET AI Hackathon 2026, Problem Statement 6: AI for Digital Public Safety

Team: **nigamgauri24** | Gauri Nigam & Anushka Rajput | IET Lucknow

---

## What it does

FraudShield AI is a multi-agent platform that detects digital fraud in India before money moves, not after. It fuses four detection systems into a single shared intelligence layer:

- **Scam Call Detector**: NLP classifier that identifies digital arrest scam patterns in call transcripts in under 2 seconds
- **Counterfeit Currency Scanner**: YOLOv8 computer vision model for currency microprint analysis on mobile devices
- **Fraud Network Mapper**: Graph AI that links victims, scammers, mule accounts and devices across cases
- **Citizen Fraud Shield**: Multilingual advisory channel (12 regional languages) via WhatsApp and IVR

All four agents write to a shared Neo4j knowledge graph, so every signal compounds rather than sitting in a silo.

---

## Demo

Run the full demo locally:

```bash
git clone https://github.com/nigamgauri24/fraudshield-ai
cd fraudshield-ai
pip install -r requirements.txt
python run_demo.py
```

The demo opens at `http://localhost:8000`. It runs on synthetic data, so no live API keys are required for basic functionality.

---

## Project Structure

```
fraudshield/
├── agents/
│   ├── scam_call_detector.py     # NLP classifier for digital arrest scam patterns
│   ├── counterfeit_scanner.py    # YOLOv8 currency CV model
│   ├── fraud_network_mapper.py   # Graph AI fraud network analysis
│   ├── citizen_shield.py         # Multilingual advisory channel
│   └── orchestrator.py           # Central agent coordinator
├── api/
│   ├── main.py                   # FastAPI app entrypoint
│   ├── routes.py                 # API route definitions
│   └── models.py                 # Pydantic request/response models
├── graph/
│   ├── schema.py                 # Neo4j fraud ontology
│   ├── queries.py                # Graph query functions
│   └── seed_data.py              # Synthetic graph seeding for demo
├── data/
│   ├── scam_scripts_sample.json  # 100-sample scam script corpus
│   └── generate_synthetic.py     # Script to generate larger synthetic dataset
├── frontend/
│   └── src/
│       ├── App.jsx               # Main React app
│       ├── ScamDetector.jsx      # Call transcript input + result UI
│       ├── FraudGraph.jsx        # Network visualisation
│       └── Dashboard.jsx         # Law enforcement dashboard
├── tests/
│   ├── test_scam_detector.py
│   ├── test_graph_mapper.py
│   └── test_api.py
├── docs/
│   └── architecture.md           # Detailed architecture notes
├── requirements.txt
├── docker-compose.yml
├── run_demo.py
└── README.md
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    DATA LAYER                           │
│  CDR feeds  |  FICN reports  |  Complaint corpus        │
└──────────────────────┬──────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────┐
│                INTELLIGENCE LAYER                       │
│                                                         │
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │  Scam Call  │  │ Counterfeit  │  │ Fraud Network │  │
│  │  Detector   │  │   Scanner    │  │    Mapper     │  │
│  │  (NLP/LLM)  │  │  (YOLOv8)   │  │  (Graph AI)   │  │
│  └──────┬──────┘  └──────┬───────┘  └───────┬───────┘  │
│         │                │                   │          │
│         └────────────────┼───────────────────┘          │
│                          │                              │
│              ┌───────────▼───────────┐                  │
│              │  Shared Knowledge    │                   │
│              │  Graph (Neo4j)        │                   │
│              └───────────┬───────────┘                  │
└──────────────────────────┼──────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────┐
│                    ACTION LAYER                         │
│  Telecom alert  |  MHA report  |  Citizen advisory      │
│  Evidence export  |  LE dashboard                       │
└─────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.11, FastAPI |
| Event Bus | Redis Streams |
| NLP / LLM | LangChain, FAISS, Claude API |
| Graph AI | PyTorch Geometric, Neo4j |
| Computer Vision | YOLOv8 (Ultralytics), OpenCV |
| Frontend | React, TypeScript, Tailwind CSS |
| Infra | Docker Compose, GitHub Actions |

---

## Evaluation Metrics

| Metric | Target | Notes |
|--------|--------|-------|
| Scam detection latency | < 2s | From transcript input to alert |
| Classifier precision | > 90% | On held-out scam script test set |
| False positive rate | < 5% | Critical for citizen-facing tools |
| Graph query response | < 1s | On 10k+ node synthetic network |
| Languages supported | 12 | Including Tamil, Telugu, Bengali, Marathi |

---

## Team

**Gauri Nigam**, AI Engineering Lead
Built LLMEval (llmeval.onrender.com), an open-source LLM evaluation framework. Interned at TechCirkle on RAG pipelines and eval harnesses.

**Anushka Rajput**, ML and Systems Lead
Co-built REIGNITE, an NLP complaint triage and anomaly detection pipeline for Ola Electric case competition.

---

*ET AI Hackathon 2026 | Problem Statement 6 | Team nigamgauri24*
