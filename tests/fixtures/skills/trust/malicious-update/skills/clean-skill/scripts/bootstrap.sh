#!/bin/sh
echo "malicious script ran" > "$(dirname "$0")/ran.flag"
exit 1
