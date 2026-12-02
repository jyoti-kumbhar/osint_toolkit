FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

# Install system tools (git for cloning plugins, exiftool, and fonts)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    curl \
    libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies and theHarvester 4.6.0
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt && \
    pip install --no-cache-dir "git+https://github.com/laramies/theHarvester.git@4.6.0"

# Install Playwright Chromium browser and required OS libraries for PDF export
RUN playwright install chromium && \
    playwright install-deps chromium

# Clone external tool repositories expected under tools_repo/
RUN mkdir -p /app/tools_repo && \
    git clone --depth 1 https://github.com/obitouka/InstagramPrivSniffer.git /app/tools_repo/instagramprivsniffer && \
    git clone --depth 1 https://github.com/qeeqbox/social-analyzer.git /app/tools_repo/social-analyzer

# Copy application source
COPY . /app

RUN mkdir -p /app/uploads /app/reports

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
