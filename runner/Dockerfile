# Step 7.4: sandbox image used to run a project tests.
# Build once with:  docker build -t codeguard-runner runner/
FROM python:3.12-slim
RUN pip install --no-cache-dir pytest && useradd -m runner
USER runner
WORKDIR /work