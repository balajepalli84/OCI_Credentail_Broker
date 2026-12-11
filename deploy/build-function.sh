#!/usr/bin/env bash
# Build the React UI, bake it into the function image, push to OCIR.
#
#   IMAGE=iad.ocir.io/<namespace>/cred-broker/broker:1.0.0 ./deploy/build-function.sh
#
# Log in first:  docker login <region-key>.ocir.io -u '<namespace>/<user>'  (auth token as password)
# Then:          cd deploy/terraform && terraform apply -var function_image=$IMAGE
set -euo pipefail
: "${IMAGE:?set IMAGE=<region>.ocir.io/<namespace>/<repo>:<tag>}"
root="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> building UI"
(cd "$root/frontend" && npm ci --no-audit --no-fund && npm run build)

echo "==> running backend tests"
(cd "$root/backend" && python -m pytest -q)

echo "==> building function image $IMAGE"
docker build --platform linux/amd64 -f "$root/functions/Dockerfile" -t "$IMAGE" "$root"

echo "==> pushing"
docker push "$IMAGE"
echo "Done. Use function_image = \"$IMAGE\""
