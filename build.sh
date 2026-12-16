#!/bin/zsh
# Compile l'outil en ligne de commande.
set -euo pipefail
cd "$(dirname "$0")"

swiftc -O -swift-version 5 -parse-as-library RAMCleaner.swift -o ramcleaner
echo "OK : ./ramcleaner"
