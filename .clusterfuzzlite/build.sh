#!/bin/bash -eu

if [[ "${FUZZING_LANGUAGE:-python}" == "c" || "${FUZZING_LANGUAGE:-}" == "c++" ]]; then
  $CC $CFLAGS -Wall -Wextra -I"$SRC/soclens/scripts/native" \
    "$SRC/soclens/tests/fuzz/fuzz_linux_webview.c" \
    -o "$OUT/fuzz_linux_webview" $LIB_FUZZING_ENGINE
  exit 0
fi

for fuzzer in "$SRC"/soclens/tests/fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer" \
    --paths "$SRC/soclens" \
    --hidden-import soclens.agent.audit \
    --hidden-import soclens.agent.guards \
    --hidden-import soclens.events.ocsf \
    --hidden-import soclens.platform.perf \
    --exclude-module soclens.core_config \
    --exclude-module soclens.storage_repos \
    --exclude-module soclens.connectors \
    --exclude-module soclens.web \
    --exclude-module requests \
    --exclude-module urllib3 \
    --exclude-module cryptography \
    --exclude-module sqlalchemy
done
