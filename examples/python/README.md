# Sample Python Hardened Service

This sample application demonstrates pipeline compatibility for **Python**:
- Port: `8000` (detected from Dockerfile `EXPOSE 8000`)
- Security: Non-root UID/GID `10001:10001`
- Lockfile: `requirements.txt`
- Probes: `GET /health`

## Variants
- `app.py`: GREEN (clean, passes SAST and SCA)
- `app.red.py.fixture`: RED (contains `shell=True` and `eval(...)`, triggers rules `python-subprocess-shell-true` and `python-no-eval`)
