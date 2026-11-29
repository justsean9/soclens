#!/bin/bash -eu

for fuzzer in "$SRC"/soclens/tests/fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer" \
    --paths "$SRC/soclens" \
    --hidden-import soclens.agent_audit \
    --hidden-import soclens.agent_guards \
    --hidden-import soclens.ocsf \
    --exclude-module soclens.config \
    --exclude-module soclens.settings \
    --exclude-module soclens.settings_crypto \
    --exclude-module soclens.storage \
    --exclude-module requests \
    --exclude-module urllib3 \
    --exclude-module cryptography
done

$CC $CFLAGS -Wall -Wextra -I"$SRC/soclens/scripts/native" \
  "$SRC/soclens/tests/fuzz/fuzz_linux_webview.c" \
  -o "$OUT/fuzz_linux_webview" $LIB_FUZZING_ENGINE
