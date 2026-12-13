#!/bin/zsh
set -eu
cd "${0:A:h}"
if [[ ! -x .venv/bin/python || ! -r frontend/dist/index.html ]]; then
    echo '请先按 README 安装依赖并构建前端。'
    exit 1
fi
mode="${1:-remote}"
if .venv/bin/python -m tools.demo "$mode"; then
    exit 0
fi
if [[ "$mode" != local ]]; then
    echo '云端未通过预检。输入 L 启动隔离的本机 MCP 计算，其他按键退出。'
    read -r choice
    [[ "$choice" = L ]] && exec .venv/bin/python -m tools.demo local
fi
exit 1
