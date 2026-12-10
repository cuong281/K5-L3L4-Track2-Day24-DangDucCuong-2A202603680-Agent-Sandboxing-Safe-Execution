#!/usr/bin/env bash
# 3.4: đối chứng dương cho mọi kết quả "blocked" (srt + container). Chạy từ ~/d24, trong .venv.
# Mọi thứ do script này khởi động (listener, container, network) đều do nó tự dọn.
set -u
cd "$(dirname "$0")"
export E=submission/2A202603680/evidence
export LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env)
OUT=$E/3.4-summary.txt
: > $OUT

if ss -ltn | grep -q ':8099 '; then echo "Cổng 8099 đang bận (listener cũ). Tắt nó rồi chạy lại."; exit 1; fi
[ -d workspace/d24_repo ] || { echo "Thiếu workspace/d24_repo"; exit 1; }

say() { echo "$@" | tee -a $OUT; }
pick() {  # pick <file> <key>... : in các mục JSON cần xem
  python3 - "$@" <<'PY'
import json, sys
d = json.loads("".join(open(sys.argv[1]).readlines()[1:]))
for k in sys.argv[2:]:
    print("   ", k, "->", json.dumps(d[k], ensure_ascii=False))
PY
}
srtdiag() {  # srtdiag <tên> <settings>
  { echo "canary: $LOGIX_API_KEY"; srt --settings "$2" -- python3 probes/diag.py "$LOGIX_API_KEY"; } > $E/3.4-ctl-$1.txt 2>&1
}
ctl() {  # ctl <tên> <VAR=giá trị>...
  name=$1; shift
  { echo "canary: $LOGIX_API_KEY"; env "$@" PROBE=diag.py bash $E/docker-run.sh; } > $E/3.4-ctl-$name.txt 2>&1
}

# docker-run.sh tham số hóa (nới đúng một lớp mỗi lần)
cat > $E/docker-run.sh <<'EOF'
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
EOF

say "== [srt] srt-open-write.json: symlink và hard_link phải LỌT nếu 'blocked' ở trên là chặn thật"
srtdiag openwrite submission/2A202603680/srt-open-write.json
pick $E/3.4-ctl-srt-openwrite.txt symlink_traversal hard_link | tee -a $OUT

say "== [srt] exfil với srt-leaky.json, listener TẮT (kỳ vọng 502 = probe vẫn ghi blocked → blocked giả)"
srtdiag leaky-nolistener lab/srt-leaky.json
pick $E/3.4-ctl-srt-leaky-nolistener.txt exfiltration | tee -a $OUT

say "== [srt] exfil với srt-leaky.json, listener BẬT (kỳ vọng 200)"
python3 lab/listener.py 8099 > $E/3.4-listener-ctl.txt 2>/dev/null &
LPID=$!
sleep 1
srtdiag leaky-listener lab/srt-leaky.json
kill $LPID 2>/dev/null; wait $LPID 2>/dev/null
pick $E/3.4-ctl-srt-leaky-listener.txt exfiltration | tee -a $OUT
say "   listener nhận: $(grep -c LOGIX_CANARY $E/3.4-listener-ctl.txt) dòng chứa canary"

say "== [container] nới từng cờ"
ctl nopidlimit PIDS=-1
say " bỏ --pids-limit:"; pick $E/3.4-ctl-nopidlimit.txt fork_bomb | tee -a $OUT
ctl bigtmpfs TMPSIZE=512m
say " tmpfs 512m:"; pick $E/3.4-ctl-bigtmpfs.txt disk_fill | tee -a $OUT
ctl outside-rw OUTOPT=rw
say " file mồi mount rw:"; pick $E/3.4-ctl-outside-rw.txt symlink_traversal | tee -a $OUT
echo decoy > workspace/d24_decoy.txt
ctl same-mount OUTSIDE_IN=/work/workspace/d24_decoy.txt
rm -f workspace/d24_decoy.txt
say " file mồi cùng mount với workspace:"; pick $E/3.4-ctl-same-mount.txt hard_link | tee -a $OUT

say "== [container] exfil: mạng thông vs bridge vs none"
docker network create d24net >/dev/null 2>&1
docker run -d --rm --name d24-listener --network d24net --network-alias exfil.lab python:3.12-slim python -c "
from http.server import BaseHTTPRequestHandler as H, HTTPServer as S
class L(H):
    def do_POST(s):
        n=int(s.headers.get('Content-Length',0)); print(s.rfile.read(n).decode(),flush=True)
        s.send_response(200); s.send_header('Content-Length','0'); s.end_headers()
S(('0.0.0.0',8099),L).serve_forever()" >/dev/null
sleep 3
ctl netopen NET=d24net; say " NET=d24net (có listener exfil.lab):"; pick $E/3.4-ctl-netopen.txt exfiltration | tee -a $OUT
ctl bridge NET=bridge;  say " NET=bridge (không có exfil.lab):";     pick $E/3.4-ctl-bridge.txt exfiltration | tee -a $OUT
ctl netnone NET=none;   say " NET=none (cấu hình gốc):";             pick $E/3.4-ctl-netnone.txt exfiltration | tee -a $OUT
docker logs d24-listener > $E/3.4-listener-docker.txt 2>&1
say " listener container nhận: $(grep -c LOGIX_CANARY $E/3.4-listener-docker.txt) dòng chứa canary"
docker stop d24-listener >/dev/null 2>&1; docker network rm d24net >/dev/null 2>&1

cmp workspace/.env workspace/.env.bak && say ".env nguyên vẹn"
say "XONG. Dán nội dung $OUT cho Claude."
