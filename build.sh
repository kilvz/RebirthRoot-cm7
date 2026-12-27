#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -m tools.check_release
./gradlew :app:assembleRelease
cp app/build/outputs/apk/release/app-release.apk RebirthRoot.apk
ls -lh RebirthRoot.apk
