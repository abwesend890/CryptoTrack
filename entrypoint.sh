#!/bin/bash

PIPE_PATH="/out/outpipe"

mkdir -p $(dirname "$PIPE_PATH")

chmod -R ga+w /out/
chown 1000 /out/

if [ ! -p "$PIPE_PATH" ]; then
    # If it exists as a regular file, delete it
    if [ -f "$PIPE_PATH" ]; then
        rm "$PIPE_PATH"
    fi
    mkfifo "$PIPE_PATH"
fi
chmod 644 /out/outpipe

exec python -u /crypto-track/crypto-track.py "$@"
