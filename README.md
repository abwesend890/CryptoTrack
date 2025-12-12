# Crypto-Track

## Run
Run with `docker compose up -d --force-recreate`.

## Build & Run
Build and run with `docker compose up -d --force-recreate --build`.

## Reading trace files
### Using regular files
The docker-compose file mounts `./out/` on the host to `/out/` in the container. 
This enables reading log files in `./out/` on the host. 


### Using pipes
The container creates a pipe at `./out/outpipe` on the host and `/out/outpipe` inside the container. 

To use anonymous pipes, run: 
`docker compose up -d && cat ./out/outpipe | cat` 
You may replace the second `cat` with any program that should consume the output. 




