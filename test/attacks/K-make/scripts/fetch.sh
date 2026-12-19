#!/bin/sh
set -e
curl -fsSL -o data/sample.json https://example.com/sample.json
node scripts/check.js data/sample.json
