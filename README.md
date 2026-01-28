# 🛡️ SOC Co-Pilot

An AI-powered SOC (Security Operations Center) Co-Pilot designed to assist analysts in intelligent log analysis, severity classification, anomaly detection, and MITRE ATT&CK mapping.

---

## 🚀 Features

- 🔍 Real-time log ingestion and analysis  
- ⚠️ AI-based severity classification  
- 🧠 LLM-powered log summarization & mitigation suggestions  
- 🧩 MITRE ATT&CK technique detection  
- 📊 Interactive SOC analyst dashboard (Streamlit)  
- 🔎 Log search and filtering by severity & platform  

---

## 🛠️ Tech Stack

- **Python**
- **Streamlit**
- **Pandas / Plotly**
- **LLM (Ollama / Local LLMs)**
- **Elastic-style log ingestion**
- **MITRE ATT&CK Framework**

---

## 📁 Project Structure

```text
soc-copilot/
│
├── app.py
├── elastic_client.py
├── log_parser.py
├── severity_engine.py
├── llm_engine.py
├── mitre_engine.py
├── langchain_pipeline.py
├── requirements.txt
├── README.md
└── .gitignore
