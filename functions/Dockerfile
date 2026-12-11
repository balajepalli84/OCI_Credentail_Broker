# One image for both functions (cb-api, cb-sweeper). Build from the repo root:
#   cd frontend && npm ci && npm run build && cd ..
#   docker build -f functions/Dockerfile -t <region>.ocir.io/<ns>/cred-broker/fn:1.0.0 .
FROM fnproject/python:3.11-dev AS build
WORKDIR /function
COPY backend/requirements-runtime.txt ./requirements-backend.txt
COPY functions/requirements.txt ./requirements-function.txt
RUN pip3 install --target /python/ --no-cache-dir -r requirements-backend.txt -r requirements-function.txt

FROM fnproject/python:3.11
WORKDIR /function
COPY --from=build /python /python
COPY backend/app /function/app
COPY functions/func.py /function/func.py
RUN rm -rf /function/app/static/.gitkeep && chmod -R o+r /function
ENV PYTHONPATH=/function:/python PYTHONDONTWRITEBYTECODE=1 CB_MODE=oci CB_RUNTIME=function
ENTRYPOINT ["/python/bin/fdk", "/function/func.py", "handler"]
