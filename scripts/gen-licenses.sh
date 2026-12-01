#!/usr/bin/env bash
# Regenerates ios/App/Resources/OpenSourceLicenses.json, the open-source license list shown in
# the app (设置 › 开源许可), from the vendored Go modules the iOS framework links. Run it after
# changing core/go.mod or core/vendor; `go test ./cmd/cuven-licenses` fails while it is stale.
set -euo pipefail

cd "$(dirname "$0")/../core"
mkdir -p ../ios/App/Resources
go run ./cmd/cuven-licenses -o ../ios/App/Resources/OpenSourceLicenses.json
echo "wrote ios/App/Resources/OpenSourceLicenses.json"
