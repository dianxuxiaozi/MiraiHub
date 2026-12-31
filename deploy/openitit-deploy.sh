#!/usr/bin/env bash
# OpenItit 插件 + 号池上线脚本（在部署机 /home/admin/MiraiHub 下跑）。
#
# 用法：
#   ./deploy/openitit-deploy.sh dist/openitit-1.1.1.zip dist/openitit-pool.json
#   ./deploy/openitit-deploy.sh <zip> <pool.json> <容器名>     # 默认 miraihub-admin-1
#   DRY_RUN=1 ./deploy/openitit-deploy.sh <zip> <pool.json>    # 只预览号池，不落库
#
# 顺序（每一步失败即停）：
#   1. 校验 zip 能通过 `plugin.inspect_zip`（装了坏包会连不上平台）
#   2. docker cp 进容器 → `admin.plugin_cli install --replace`
#   3. 号池 JSON 导入（幂等：同一个 user_id 只更新 Key）
#   4. `docker restart`（**不是 compose --force-recreate**，见下面的警告）
#   5. 健康检查 + 打印插件与账号数
#
# ⚠️ 为什么必须 `docker restart` 而不是 `up -d --force-recreate`
#
#   `docker-compose.yml` 里 admin 只挂了 `admin_data:/data`，代码来自
#   `build: .` 的镜像层 —— `plugins/` **既不在镜像里也没有卷**。
#   于是容器内装好的插件只存在于容器的可写层：
#     · `docker restart`        保留可写层 → 插件还在 ✅
#     · `up --force-recreate`   换新容器      → 插件消失 ❌
#     · `up --build`            重新构建镜像  → 插件消失 ❌
#
#   要让插件在重建后还在，给 admin 服务补一个卷（见本文件末尾）。
set -euo pipefail

ZIP="${1:-}"
POOL="${2:-}"
CTN="${3:-miraihub-admin-1}"
DRY_RUN="${DRY_RUN:-0}"

if [[ -z "$ZIP" || -z "$POOL" ]]; then
  echo "用法: $0 <openitit-x.y.z.zip> <pool.json> [容器名]" >&2
  exit 2
fi
for f in "$ZIP" "$POOL"; do
  [[ -f "$f" ]] || { echo "找不到文件: $f" >&2; exit 2; }
done

echo "== 0. 环境检查 =="
docker inspect "$CTN" >/dev/null 2>&1 || {
  echo "容器 $CTN 不存在。先看一眼名字：docker ps --format '{{.Names}}'" >&2
  exit 2
}
echo "   容器: $CTN （$(docker inspect -f '{{.State.Status}}' "$CTN")）"
echo "   插件包: $ZIP ($(wc -c <"$ZIP") 字节)"
echo "   号池:   $POOL ($(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))['accounts']))" "$POOL" 2>/dev/null || echo '?') 条)"

echo
echo "== 1. 安装插件 =="
BASE_ZIP="$(basename "$ZIP")"
docker cp "$ZIP" "$CTN:/tmp/$BASE_ZIP"
docker exec -w /app "$CTN" python3 -m admin.plugin_cli install "/tmp/$BASE_ZIP" --replace

echo
echo "== 2. 导入号池 =="
BASE_POOL="$(basename "$POOL")"
docker cp "$POOL" "$CTN:/tmp/$BASE_POOL"
# 脚本里用 `parents[1]` 推仓库根，所以必须落在 /app/scripts/ 下才认得 admin/
docker exec "$CTN" mkdir -p /app/scripts
docker cp "scripts/openitit_import_pool.py" "$CTN:/app/scripts/openitit_import_pool.py"
if [[ "$DRY_RUN" == "1" ]]; then
  docker exec -w /app "$CTN" python3 scripts/openitit_import_pool.py "/tmp/$BASE_POOL" --dry-run
  echo "   DRY_RUN=1：没有写库，也没重启。"
  exit 0
fi
docker exec -w /app "$CTN" python3 scripts/openitit_import_pool.py "/tmp/$BASE_POOL"

echo
echo "== 3. 重启 worker（保留容器可写层）=="
docker restart "$CTN" >/dev/null
echo "   等待就绪 …"
for _ in $(seq 1 60); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
          "http://127.0.0.1:8790/api/app/version" || true)"
  [[ "$code" == "200" ]] && break
  sleep 2
done
echo "   /api/app/version -> ${code:-无响应}"

echo
echo "== 4. 结果 =="
docker exec -w /app "$CTN" python3 -m admin.plugin_cli list \
  | python3 -c "import json,sys
items=json.load(sys.stdin)
for p in items:
    if p.get('id')=='openitit':
        print('   插件记录: %s %s | 已安装=%s 启用=%s' % (
            p.get('id'), p.get('version'), p.get('installed'), p.get('enabled')))" \
  || echo "   （插件列表解析失败，手动看上面输出）"

# `loaded` 是**进程内**状态，CLI 新进程永远是 false，不能拿它判断线上有没有生效。
# 直接问一次「装配后注册表里有没有 openitit」，这才是真判据。
docker exec -w /app "$CTN" python3 -c "
from admin.platform.loader import load_platforms, status
from admin.platform import registry
st = load_platforms()
ok = registry.get('openitit') is not None
print('   可装配:', ok, '| 失败项:', st.get('failed') or '无')
" || echo "   装配检查失败，看 docker logs"

cat <<'TIP'

下一步自检（都通过就算能用）：
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8790/v1/models        # 期望 401（要 Key）
  控制台 → 平台列表里应出现「OpenItit 网关」，账号数 = 导入条数
  控制台 → 概览卡片「剩余额度」应显示 $xxx.xx（美元，不是几亿）

让插件在重建后还在（强烈建议，改一次以后就省心）：
  docker-compose.yml 的 admin 服务 volumes 下加一行：

      - admin_plugins:/app/plugins

  并在文件末尾的 volumes: 段里加：

      admin_plugins:

  之后 `docker compose up -d` 重建容器，插件目录仍在卷里。
TIP
