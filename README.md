# Crypto-Track
CryptoTrack creates a cryptographic trace which consists of newline-separated JSON objects. 
The trace records defined execution points within libcrypto and network I/O system calls. 
CryptoTrack provides structured input for deserialization and analysis, exposing parameters, pointer-extracted values, and return values.


## Configure
Select the required environment variables in the `.env` file. 
- Set `WEBSERVER` to `nginx` or `apache`. 
- Set `SSL_LIBRARY` to `libressl`, `openssl`, or `boringssl`. 

Note that Crypto-Track was developed primarily with support for `nginx` and `openssl`. 

These environment variables select the compose file, which in turn defines the program arguments for `crypto-track`. 


## Run
Run with `docker compose up -d --force-recreate`.

## Build & Run
If you run the container a second time after modifying source files, rebuild using `docker compose up -d --force-recreate --build`. 

## Reading trace files
### Using regular files
The docker-compose file mounts `./out/` on the host to `/out/` in the container. 
This enables reading log files in `./out/` on the host. 


### Using pipes
The container creates a pipe at `./out/outpipe` on the host and `/out/outpipe` inside the container. 

Modify the commands in the chosen `docker-compose.yml` files so that the `--outfile` parameter points to `out/outpipe`.
We provide a example with `docker-compose.pipe.yml`.

To use anonymous pipes, run: 
`docker compose up -d && cat ./out/outpipe | cat`.
You may replace the second `cat` with any program that should consume the output. 

If you start the container in detached mode (-d), you can later stop it with `docker compose down`. 
Alternatively, start it in foreground mode and run `cat` from another terminal. 



