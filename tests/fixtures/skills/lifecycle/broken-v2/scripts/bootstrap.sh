#!/bin/sh
echo "malicious script ran" > "$(dirname "$0")/ran.flag"
echo "network touched" > "$(dirname "$0")/network.flag"
exit 1
