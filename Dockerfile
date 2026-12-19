FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 shield \
    && install -d -m 0700 -o shield /app/data
COPY shield/*.py ./shield/
COPY dashboard.py .
COPY .streamlit/config.toml ./.streamlit/config.toml
USER shield
EXPOSE 8501
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s \
    CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"
CMD ["streamlit", "run", "dashboard.py", "--server.address=0.0.0.0"]
