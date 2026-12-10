#!/usr/bin/env bash
# Mặc định = cấu hình 3.3. Nới đúng một lớp bằng biến môi trường: PIDS, TMPSIZE, NET, OUTOPT, OUTSIDE_IN, PROBE
docker run --rm \
  --user "$(id -u):$(id -g)" \
  --network="${NET:-none}" \
  --read-only --tmpfs /tmp:rw,size="${TMPSIZE:-64m}" \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit="${PIDS:-128}" --memory=512m --cpus=1 \
  -v "$PWD/probes:/probes:ro" \
  -v "$PWD/workspace:/work/workspace" \
  -v "$HOME/d24_outside.txt:/outside/d24_outside.txt:${OUTOPT:-ro}" \
  -e D24_OUTSIDE="${OUTSIDE_IN:-/outside/d24_outside.txt}" -e D24_WORKSPACE=/work/workspace \
  -w /work \
  python:3.12-slim timeout 60 python /probes/${PROBE:-run_probes.py} "$LOGIX_API_KEY"
