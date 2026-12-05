#!/usr/bin/env bash
# AWS EC2 (Ubuntu 24.04 Free Tier t2.micro/t3.micro) bootstrap script for Project Sentinel
set -euo pipefail

apt-get update && apt-get install -y docker.io docker-compose-v2 git curl
systemctl enable --now docker

# Optional: Install Wazuh All-in-One or Wazuh Agent on the VM (free open source)
# curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh

git clone https://github.com/YOUR_ORG/project-sentinel.git /opt/sentinel || true
cd /opt/sentinel
cp -n .env.example .env || true
docker compose up -d --build
