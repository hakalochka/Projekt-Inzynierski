#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
set -a; source "$HOME/.panel.env"; set +a
source "$HOME/panel-venv/bin/activate"
exec streamlit run app.py --server.address 127.0.0.1 --server.port 8501
