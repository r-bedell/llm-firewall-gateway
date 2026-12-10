# Start from a small official Linux image with Python 3.12
FROM python:3.12-slim

# Don't write .pyc files; print logs immediately instead of buffering
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Security: create a normal user so the app doesn't run as root.
# If an attacker ever broke into the container, root would give them
# far more control.
RUN useradd --create-home appuser \
    && mkdir -p /app/logs \
    && chown appuser /app/logs

# Install the CPU-only build of PyTorch first. The default build includes
# GPU drivers and is several GB bigger, and this server has no GPU.
COPY requirements.txt .
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m spacy download en_core_web_lg

# Everything from here runs as the normal user
USER appuser

# Download the DeBERTa model now, while building, so the container
# starts fast and works without internet access.
RUN python -c "from transformers import pipeline; pipeline('text-classification', model='ProtectAI/deberta-v3-base-prompt-injection-v2')"

# Copy the code last. Code changes most often, and Docker reuses
# earlier steps from cache, so rebuilds stay fast.
COPY --chown=appuser app ./app
COPY --chown=appuser policy.yaml .

EXPOSE 8000

# Docker checks this to know if the app is healthy
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

# 0.0.0.0 = accept connections from outside the container (127.0.0.1 would only allow inside)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]