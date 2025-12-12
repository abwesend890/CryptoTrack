#!/bin/bash

PIPE_PATH="/crypto-track/out/outpipe"

mkdir -p $(dirname "$PIPE_PATH")

if [ ! -p "$PIPE_PATH" ]; then
    # If it exists as a regular file, delete it
    if [ -f "$PIPE_PATH" ]; then
        rm "$PIPE_PATH"
    fi
    mkfifo "$PIPE_PATH"
fi

exec python -u /crypto-track/crypto-track.py "$@"
