# Use official slim Python 3.12 base image
FROM python:3.12-slim

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080

# Set working directory
WORKDIR /app

# Install system dependencies (curl for health checks)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create a non-privileged system user and group
RUN groupadd -r appgroup && useradd -r -g appgroup appuser

# Copy requirements.txt first to leverage layer cache
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code and model configurations
COPY . .

# Ensure runtime empty directories exist and set appropriate permissions
RUN mkdir -p temp_uploads datasets training_profiles && \
    chown -R appuser:appgroup /app

# Switch to the non-root user
USER appuser

# Expose default application port
EXPOSE 8080

# Start application using uvicorn binding to 0.0.0.0 and dynamic port
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}"]
