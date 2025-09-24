FROM kalilinux/kali-rolling

ENV PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UVICORN_WORKERS=1 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Update system and install python + additional tools
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-pip git curl unzip nano vim \
      nmap nikto dnsutils \
      dnsrecon dnsenum subfinder whatweb httpx ffuf nuclei && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Create and use a dedicated virtual environment
RUN python3 -m venv /opt/venv
ENV VIRTUAL_ENV=/opt/venv
ENV PATH=/opt/venv/bin:$PATH

# Copy requirements and install into venv
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy app source
COPY . .

# Ensure runtime directories exist
RUN mkdir -p results static templates tools

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]


