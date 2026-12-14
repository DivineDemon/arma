#!/bin/sh
echo "skill script executed" > "$(dirname "$0")/executed.flag"
exit 1
